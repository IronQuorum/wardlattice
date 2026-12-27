"""Recompute incident triage from synthetic local source evidence."""
from base64 import b64encode
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from defense.discovery import reconcile
from defense.engine import ContractError, digest
from defense.incident_cases import IncidentCases
from defense.incident_correlation import materialize
from defense.incident_triage import triage
from defense.incident_validation import validate_scenario
from defense.incident_evidence_graph import evidence_graph
from scripts.run_incident_evidence_graph import main as evidence_cli
from scripts.run_incident_hunt import main as hunt_cli
from scripts.run_incident_playbook import main as playbook_cli
from scripts.run_incident_triage import main
from scripts.run_mdr_fixture_exchange import main as exchange_cli

ROOT = Path(__file__).resolve().parents[1] / "defense"
DISCOVERY_AT = "2026-12-25T12:00:30Z"
AT = "2026-12-25T12:06:00Z"


def read(path):
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


class IncidentTriageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.bundle = read("discovery_examples/current.json")
        self.profile = read("discovery_examples/profile.json")
        graph = reconcile(self.bundle, self.profile, DISCOVERY_AT)
        self.tenant = graph["tenant_id"]
        self.asset = next(node for node in graph["assets"] if node["key"]["kind"] == "workload")
        self.policy = {"record_type": "incident_correlation_policy", "contract_version": "1.0",
                       "tenant_id": self.tenant, "policy_id": "triage-fixture-correlation",
                       "discovery_profile_digest": digest(self.profile), "actor_id": "correlation-service",
                       "max_graph_age_seconds": 600, "max_alert_age_seconds": 900, "window_seconds": 300,
                       "minimum_alerts": 2, "minimum_independence_groups": 2, "opening_severity": "high",
                       "bindings": [{"source_binding_id": f"source-{i}", "independence_group": f"group-{i}",
                                     "detector_id": "fixture-detector", "signal": "fixture-signal", "family": "fixture",
                                     "mappings": [{"subject": "fixture-workload", "asset": self.asset["key"]}]}
                                    for i in (1, 2)]}
        self.alerts = {"record_type": "incident_alert_references", "contract_version": "1.0",
                       "tenant_id": self.tenant, "graph_id": graph["graph_id"],
                       "records": [{"alert_id": f"ref-{i}", "source_binding_id": f"source-{i}",
                                    "detector_id": "fixture-detector", "signal": "fixture-signal",
                                    "subject": "fixture-workload", "observed_at": DISCOVERY_AT,
                                    "evidence_digest": str(i) * 64} for i in (1, 2)]}
        self.cases = IncidentCases.initialize(Path(temp.name) / "cases.sqlite", self.tenant)
        written = materialize(self.cases, self.bundle, self.profile, DISCOVERY_AT, self.policy, self.alerts, AT)
        self.case_id = written["case_creations"][0]["case_id"]
        self.identity_policy = read("application_examples/policy.json")
        self.identity_claims = read("application_examples/claims.json")
        self.context_policy = read("context_examples/policy.json")
        self.context_claims = read("context_examples/claims.json")

    def result(self, renderer=triage, **changes):
        args = dict(cases=self.cases, case_id=self.case_id, bundle=self.bundle, discovery_profile=self.profile,
                    discovery_at=DISCOVERY_AT, correlation_policy=self.policy, alerts=self.alerts,
                    identity_policy=self.identity_policy, identity_claims=self.identity_claims,
                    context_policy=self.context_policy, context_claims=self.context_claims, evaluated_at=AT)
        return renderer(**(args | changes))

    def test_report_recomputes_inventory_and_preserves_case(self):
        state = self.cases.inspect(self.case_id)
        result = self.result()
        self.assertEqual(result, self.result())
        self.assertEqual(result["case_anchor"], state["anchor"])
        self.assertEqual(result["asset_id"], self.asset["asset_id"])
        self.assertIsNotNone(result["application_id"])
        self.assertEqual(result["review_priority"], "prompt_review")
        self.assertIn("high_opening_severity", result["priority_reasons"])
        self.assertEqual(len(result["source_alerts"]), 2)
        self.assertTrue(result["scenario_ids"])
        self.assertTrue(result["direct_relationships"])
        self.assertIn("review_source_evidence_and_timing", result["review_tasks"])
        self.assertFalse(result["compromise_established"])
        self.assertEqual(self.cases.inspect(self.case_id), state)

    def test_missing_alert_group_or_changed_case_seed_fails_closed(self):
        with self.assertRaisesRegex(ContractError, "correlation_missing"):
            self.result(alerts=self.alerts | {"records": self.alerts["records"][:1]})
        with self.assertRaisesRegex(ContractError, "correlation_mismatch"):
            self.result(correlation_policy=self.policy | {"opening_severity": "low"})

    def test_does_not_reuse_unbound_context(self):
        with self.assertRaisesRegex(ContractError, "context_graph_binding"):
            self.result(context_claims=self.context_claims | {"graph_id": "other-graph"})

    def test_closed_case_routes_retrospective_review_only(self):
        for revision, status in enumerate(("triaged", "investigating", "resolved", "closed"), 1):
            evidence = [{"kind": "disposition", "digest": "d" * 64}] if status == "resolved" else []
            self.cases.transition({"tenant_id": self.tenant, "case_id": self.case_id,
                                   "request_id": "step-" + status, "actor_id": "human-reviewer",
                                   "expected_revision": revision, "status": status, "at": AT,
                                   "rationale": "Synthetic review", "evidence": evidence})
        result = self.result()
        self.assertEqual(result["case_status"], "closed")
        self.assertEqual(result["review_priority"], "retrospective")
        self.assertEqual(result["review_tasks"], ["review_case_disposition"])

    def test_cli_produces_the_same_read_only_brief(self):
        root = self.cases.path.parent
        policy, alerts = root / "policy.json", root / "alerts.json"
        policy.write_text(json.dumps(self.policy), encoding="utf-8")
        alerts.write_text(json.dumps(self.alerts), encoding="utf-8")
        opts = {"database": self.cases.path, "tenant": self.tenant, "case": self.case_id,
                "bundle": ROOT / "discovery_examples/current.json", "profile": ROOT / "discovery_examples/profile.json",
                "correlation-policy": policy, "alerts": alerts, "discovery-at": DISCOVERY_AT, "at": AT,
                "identity-policy": ROOT / "application_examples/policy.json",
                "identity-claims": ROOT / "application_examples/claims.json",
                "context-policy": ROOT / "context_examples/policy.json",
                "context-claims": ROOT / "context_examples/claims.json"}
        with redirect_stdout(StringIO()) as output:
            self.assertEqual(main([arg for k, v in opts.items() for arg in ("--" + k, str(v))]), 0)
        self.assertEqual(json.loads(output.getvalue()), self.result())
        with redirect_stdout(StringIO()) as evidence:
            self.assertEqual(evidence_cli([arg for k, v in opts.items() for arg in ("--" + k, str(v))]), 0)
        self.assertEqual(json.loads(evidence.getvalue()), self.result(renderer=evidence_graph))

    def test_evidence_graph_keeps_observations_and_case_actions_distinct(self):
        request = {"tenant_id": self.tenant, "case_id": self.case_id, "request_id": "triage-1",
                   "actor_id": "human-reviewer", "expected_revision": 1, "status": "triaged",
                   "at": AT, "rationale": "Review notes omitted from evidence output",
                   "evidence": [{"kind": "investigation", "digest": "e" * 64}]}
        self.cases.transition(request)
        result = self.result(renderer=evidence_graph)
        self.assertEqual(result, self.result(renderer=evidence_graph))
        self.assertEqual(result["case_anchor"], self.cases.inspect(self.case_id)["anchor"])
        self.assertEqual([event["kind"] for event in result["timeline"]],
                         ["source_observation", "source_observation", "case_journal", "case_journal"])
        self.assertEqual([event["revision"] for event in result["timeline"][-2:]], [1, 2])
        kinds = {edge["relationship"] for edge in result["edges"]}
        self.assertTrue({"previous_journal_event", "references_evidence", "recorded_investigation_reference",
                         "references_correlation"} <= kinds)
        self.assertNotIn(request["rationale"], json.dumps(result))
        self.assertFalse(result["live_authorization"])

    def test_case_anchor_change_rejects_mixed_revision_graph(self):
        first = self.cases.inspect(self.case_id)
        self.cases.transition({"tenant_id": self.tenant, "case_id": self.case_id, "request_id": "change",
                               "actor_id": "human-reviewer", "expected_revision": 1, "status": "triaged",
                               "at": AT, "rationale": "Synthetic change", "evidence": []})
        second = self.cases.inspect(self.case_id)
        with patch.object(self.cases, "inspect", side_effect=[first, second]):
            with self.assertRaisesRegex(ContractError, "case_changed"):
                self.result(renderer=evidence_graph)

    def test_hunt_cli_scopes_matches_to_verified_incident_evidence(self):
        root = self.cases.path.parent
        case = self.cases.inspect(self.case_id)
        graph = self.result(renderer=evidence_graph)
        observed = graph["timeline"][0]["at"]
        objects = {
            "correlation-policy": self.policy, "alerts": self.alerts,
            "hunt-policy": {"record_type": "incident_hunt_policy", "contract_version": "1.0",
                            "tenant_id": self.tenant, "policy_id": "fixture-hunt-policy", "max_window_seconds": 900,
                            "templates": [{"template_id": "activity-review", "source_binding_ids": ["source-1"],
                                           "predicates": {"activity_class": ["review-category"]}, "max_results": 10}]},
            "hunt-request": {"tenant_id": self.tenant, "case_id": self.case_id, "case_anchor": case["anchor"],
                             "template_id": "activity-review", "window_start": "2026-12-25T12:00:00Z",
                             "window_end": "2026-12-25T12:05:00Z"},
            "telemetry": {"record_type": "incident_hunt_telemetry", "contract_version": "1.0",
                          "tenant_id": self.tenant, "graph_id": graph["discovery_graph_id"],
                          "records": [{"record_id": "fixture-hunt-event", "source_binding_id": "source-1",
                                       "asset_id": self.asset["asset_id"], "observed_at": observed,
                                       "evidence_digest": "e" * 64,
                                       "attributes": {"activity_class": "review-category"}}]},
        }
        opts = {"database": self.cases.path, "tenant": self.tenant, "case": self.case_id,
                "bundle": ROOT / "discovery_examples/current.json", "profile": ROOT / "discovery_examples/profile.json",
                "discovery-at": DISCOVERY_AT, "at": AT,
                "identity-policy": ROOT / "application_examples/policy.json",
                "identity-claims": ROOT / "application_examples/claims.json",
                "context-policy": ROOT / "context_examples/policy.json",
                "context-claims": ROOT / "context_examples/claims.json"}
        for name, value in objects.items():
            path = root / f"{name}.json"
            path.write_text(json.dumps(value), encoding="utf-8")
            opts[name] = path
        with redirect_stdout(StringIO()) as hunt_result:
            self.assertEqual(hunt_cli([arg for k, v in opts.items() for arg in ("--" + k, str(v))]), 0)
        result = json.loads(hunt_result.getvalue())
        self.assertEqual(result["evidence_graph_digest"], graph["evidence_graph_digest"])
        self.assertEqual(result["total_matches"], 1)
        self.assertEqual(result["matches"][0]["record_id"], "fixture-hunt-event")
        self.assertEqual(self.cases.inspect(self.case_id), case)

    def test_playbook_cli_dry_run_and_reversal_use_current_case_anchor(self):
        root = self.cases.path.parent
        case = self.cases.inspect(self.case_id)
        playbook = {"record_type": "incident_review_playbook", "contract_version": "1.0",
                    "tenant_id": self.tenant, "playbook_id": "fixture-playbook", "version": "1.0.0",
                    "steps": [{"step_id": "review", "action": "prepare_evidence_review",
                               "depends_on": [], "requires_node_kinds": ["source_alert"]}]}
        initial = {"record_type": "incident_playbook_simulation_state", "contract_version": "1.0",
                   "tenant_id": self.tenant, "case_id": self.case_id, "case_anchor": case["anchor"], "markers": []}
        inputs = {"correlation-policy": self.policy, "alerts": self.alerts, "playbook": playbook, "initial": initial,
                  "playbook-policy": {"record_type": "incident_playbook_policy", "contract_version": "1.0",
                                      "tenant_id": self.tenant, "policy_id": "fixture-playbook-policy",
                                      "approved_playbooks": [digest(playbook)]}}
        opts = {"database": self.cases.path, "tenant": self.tenant, "case": self.case_id,
                "bundle": ROOT / "discovery_examples/current.json", "profile": ROOT / "discovery_examples/profile.json",
                "discovery-at": DISCOVERY_AT, "at": AT,
                "identity-policy": ROOT / "application_examples/policy.json",
                "identity-claims": ROOT / "application_examples/claims.json",
                "context-policy": ROOT / "context_examples/policy.json",
                "context-claims": ROOT / "context_examples/claims.json"}
        for name, value in inputs.items():
            path = root / f"{name}.json"
            path.write_text(json.dumps(value), encoding="utf-8")
            opts[name] = path
        args = [arg for k, v in opts.items() for arg in ("--" + k, str(v))]
        with redirect_stdout(StringIO()) as output:
            self.assertEqual(playbook_cli(["dry-run", *args]), 0)
        simulated = json.loads(output.getvalue())
        self.assertEqual(simulated["steps"][0]["status"], "simulated")
        receipt, current = root / "receipt.json", root / "current.json"
        receipt.write_text(json.dumps(simulated), encoding="utf-8")
        current.write_text(json.dumps(simulated["after"]), encoding="utf-8")
        with redirect_stdout(StringIO()) as output:
            self.assertEqual(playbook_cli(["rollback", *args, "--receipt", str(receipt),
                                           "--current", str(current)]), 0)
        self.assertEqual(json.loads(output.getvalue())["after"], initial)
        self.assertEqual(self.cases.inspect(self.case_id), case)

    def test_mdr_provider_cli_separates_internal_binding_from_package(self):
        root = self.cases.path.parent
        case = self.cases.inspect(self.case_id)
        key = Ed25519PrivateKey.generate()
        records = {
            "correlation-policy": self.policy, "alerts": self.alerts,
            "provider-policy": {"record_type": "mdr_exchange_policy", "contract_version": "1.0",
                                "mode": "offline_fixture", "tenant_id": self.tenant, "policy_id": "fixture",
                                "max_package_seconds": 120,
                                "providers": [{"provider_id": "fixture-provider", "key_id": "fixture",
                                               "public_key": b64encode(key.public_key().public_bytes_raw()).decode("ascii")}]},
            "handoff-request": {"tenant_id": self.tenant, "case_id": self.case_id, "case_anchor": case["anchor"],
                                "provider_id": "fixture-provider", "handoff_id": "handoff-" + "1" * 32,
                                "issued_at": AT, "expires_at": "2026-12-25T12:07:00Z"},
        }
        opts = {"database": self.cases.path, "tenant": self.tenant, "case": self.case_id,
                "bundle": ROOT / "discovery_examples/current.json", "profile": ROOT / "discovery_examples/profile.json",
                "discovery-at": DISCOVERY_AT, "at": AT, "exchange-at": AT,
                "identity-policy": ROOT / "application_examples/policy.json",
                "identity-claims": ROOT / "application_examples/claims.json",
                "context-policy": ROOT / "context_examples/policy.json",
                "context-claims": ROOT / "context_examples/claims.json"}
        for name, value in records.items():
            path = root / f"{name}.json"
            path.write_text(json.dumps(value), encoding="utf-8")
            opts[name] = path
        args = [arg for key, val in opts.items() for arg in ("--" + key, str(val))]
        with redirect_stdout(StringIO()) as complete:
            self.assertEqual(exchange_cli(["prepare", *args]), 0)
        with redirect_stdout(StringIO()) as outward:
            self.assertEqual(exchange_cli(["provider-package", *args]), 0)
        result = json.loads(complete.getvalue())
        self.assertEqual(result["provider_package"], json.loads(outward.getvalue()))
        self.assertEqual(result["internal_binding"]["case_id"], self.case_id)
        self.assertNotIn(self.case_id, outward.getvalue())

    def test_synthetic_scenario_validates_case_replay_and_preserves_existing_store(self):
        before = self.cases.inspect(self.case_id)
        inputs = (self.bundle, self.profile, DISCOVERY_AT, self.policy, self.alerts, self.identity_policy,
                  self.identity_claims, self.context_policy, self.context_claims, AT)
        scenario = {"record_type": "incident_validation_scenario", "contract_version": "1.0",
                    "mode": "synthetic_fixture", "tenant_id": self.tenant, "scenario_id": "fixture-validation",
                    "expected_case_count": 1, "expected_unmatched_reasons": [], "expected_simulated_steps": 1}
        playbook = {"record_type": "incident_review_playbook", "contract_version": "1.0",
                    "tenant_id": self.tenant, "playbook_id": "local-mock", "version": "1.0.0",
                    "steps": [{"step_id": "review", "action": "prepare_evidence_review",
                               "depends_on": [], "requires_node_kinds": ["source_alert"]}]}
        policy = {"record_type": "incident_playbook_policy", "contract_version": "1.0", "tenant_id": self.tenant,
                  "policy_id": "fixture-playbook", "approved_playbooks": [digest(playbook)]}
        result = validate_scenario(inputs, scenario, policy, playbook)
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["case_count"], 1)
        self.assertEqual(result["case_creation_replay"], "verified")
        self.assertTrue(result["case_checks"][0]["case_preserved"])
        self.assertEqual(self.cases.inspect(self.case_id), before)
        with self.assertRaisesRegex(ContractError, "step_count"):
            validate_scenario(inputs, scenario | {"expected_simulated_steps": 2}, policy, playbook)
        single = list(inputs)
        single[4] = self.alerts | {"records": self.alerts["records"][:1]}
        denied = validate_scenario(tuple(single), scenario | {"expected_case_count": 0,
                                                               "expected_simulated_steps": 0}, policy, playbook)
        self.assertEqual(denied["case_checks"], [])
        with self.assertRaisesRegex(ContractError, "fixture_only"):
            validate_scenario(inputs, scenario | {"mode": "live"}, policy, playbook)
