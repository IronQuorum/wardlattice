"""Timeline-derived metrics preserve censoring, reopen clocks and tenant scope."""
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest

from defense.engine import ContractError
from defense.incident_cases import IncidentCases
from defense.incident_metrics import dashboard, render_html
from scripts.run_incident_dashboard import main

TENANT = "fixture-tenant"
START = "2026-12-26T12:00:00Z"
AT = "2026-12-26T12:05:00Z"


class IncidentDashboardTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = IncidentCases.initialize(Path(temp.name) / "cases.sqlite", TENANT)
        for case in ("case-a", "case-b"):
            self.store.create({"tenant_id": TENANT, "case_id": case, "request_id": "create-" + case,
                               "actor_id": "analyst", "at": START, "severity": "medium",
                               "summary": "Synthetic case detail", "evidence": []})
        for revision, (status, at) in enumerate((
            ("triaged", "2026-12-26T12:00:30Z"), ("investigating", "2026-12-26T12:01:00Z"),
            ("resolved", "2026-12-26T12:01:30Z"), ("investigating", "2026-12-26T12:04:30Z"),
        ), 1):
            self.store.transition({"tenant_id": TENANT, "case_id": "case-a",
                                   "request_id": f"step-{revision}", "actor_id": "analyst",
                                   "expected_revision": revision, "status": status, "at": at,
                                   "rationale": "Synthetic review",
                                   "evidence": [{"kind": "disposition", "digest": "b" * 64}]
                                   if status == "resolved" else []})
        self.policy = {"record_type": "incident_sla_policy", "contract_version": "1.0",
                       "tenant_id": TENANT, "policy_id": "fixture-sla",
                       "targets": {s: {"first_triage_seconds": 60, "resolution_seconds": 120}
                                   for s in ("low", "medium", "high", "critical")}}

    def test_means_use_completed_samples_and_reopen_gets_separate_resolve_clock(self):
        result = dashboard(self.store, self.policy, START, AT)
        metrics = result["metrics"]
        self.assertEqual(metrics["included_cases"], 2)
        self.assertEqual(metrics["time_to_first_triage"], {"completed": 1, "mean_seconds": 30, "median_seconds": 30})
        self.assertEqual(metrics["time_to_first_resolution"]["mean_seconds"], 90)
        self.assertEqual(metrics["first_triage_sla"], {"met": 1, "breached": 1})
        self.assertEqual(metrics["current_resolution_sla"], {"pending": 1, "breached": 1})
        self.assertEqual(metrics["cases_reopened"], 1)
        self.assertEqual(metrics["mean_time_to_detect"]["status"], "unavailable")
        self.assertEqual(result["cases"][0]["current_resolution_sla"]["elapsed_seconds"], 30)
        self.assertFalse(result["live_authorization"])

    def test_as_of_cutoff_censors_future_transitions_and_keeps_current_store(self):
        before = self.store.inspect("case-a")
        result = dashboard(self.store, self.policy, START, "2026-12-26T12:02:00Z")
        first = result["cases"][0]
        self.assertEqual(first["case_revision"], 4)
        self.assertEqual(first["status"], "resolved")
        self.assertEqual(first["current_resolution_sla"]["status"], "met")
        self.assertEqual(result["metrics"]["cases_reopened"], 0)
        self.assertEqual(self.store.inspect("case-a"), before)

    def test_out_of_scope_policy_bad_thresholds_and_empty_window(self):
        with self.assertRaisesRegex(ContractError, "scope"):
            dashboard(self.store, self.policy | {"tenant_id": "another"}, START, AT)
        self.policy["targets"]["high"]["first_triage_seconds"] = True
        with self.assertRaisesRegex(ContractError, "threshold"):
            dashboard(self.store, self.policy, START, AT)
        self.policy["targets"]["high"]["first_triage_seconds"] = 60
        result = dashboard(self.store, self.policy, "2026-12-26T12:02:00Z", AT)
        self.assertEqual(result["cases"], [])
        self.assertIsNone(result["metrics"]["time_to_first_triage"]["mean_seconds"])

    def test_html_is_self_contained_and_escapes_report_strings(self):
        result = dashboard(self.store, self.policy, START, AT)
        result["cases"][0]["case_id"] = "<script>text</script>"
        output = render_html(result)
        self.assertIn("&lt;script&gt;text&lt;/script&gt;", output)
        self.assertNotIn("<script>", output)
        self.assertNotIn("Synthetic case detail", output)

    def test_cli_json_and_html_read_the_same_case_scope(self):
        policy = self.store.path.with_suffix(".json")
        policy.write_text(json.dumps(self.policy), encoding="utf-8")
        args = ["--database", str(self.store.path), "--tenant", TENANT, "--policy", str(policy),
                "--window-start", START, "--at", AT]
        with redirect_stdout(StringIO()) as raw:
            self.assertEqual(main(args), 0)
        report = json.loads(raw.getvalue())
        with redirect_stdout(StringIO()) as html:
            self.assertEqual(main(args + ["--format", "html"]), 0)
        self.assertEqual(html.getvalue().rstrip(), render_html(report).rstrip())
