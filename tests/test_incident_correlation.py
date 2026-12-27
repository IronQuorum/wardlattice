"""Correlate synthetic alert references without manufacturing evidence or duplicate cases."""
from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest

from defense.discovery import reconcile
from defense.engine import ContractError, digest
from defense.incident_cases import IncidentCases
from defense.incident_correlation import correlate, materialize
from scripts.run_incident_correlation import main

FIXTURES = Path(__file__).resolve().parents[1] / "defense/discovery_examples"
OBSERVED = "2026-12-25T12:00:30Z"
AT = "2026-12-25T12:06:00Z"


def load(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class IncidentCorrelationTests(unittest.TestCase):
    def setUp(self):
        self.bundle = load("current.json")
        self.profile = load("profile.json")
        graph = reconcile(self.bundle, self.profile, OBSERVED)
        self.tenant = graph["tenant_id"]
        asset = next(node["key"] for node in graph["assets"] if node["key"]["kind"] == "workload")
        self.policy = {"record_type": "incident_correlation_policy", "contract_version": "1.0",
                       "tenant_id": self.tenant, "policy_id": "fixture-correlation",
                       "discovery_profile_digest": digest(self.profile), "actor_id": "correlation-service",
                       "max_graph_age_seconds": 600, "max_alert_age_seconds": 900, "window_seconds": 300,
                       "minimum_alerts": 2, "minimum_independence_groups": 2, "opening_severity": "medium",
                       "bindings": [{"source_binding_id": source, "independence_group": group,
                                     "detector_id": "fixture-detector", "signal": "alert-observed",
                                     "family": "unexpected-activity",
                                     "mappings": [{"subject": "synthetic-workload", "asset": asset}]}
                                    for source, group in (("source-a", "group-a"), ("source-b", "group-b"),
                                                          ("source-alias", "group-a"))]}
        self.alerts = {"record_type": "incident_alert_references", "contract_version": "1.0",
                       "tenant_id": self.tenant, "graph_id": graph["graph_id"],
                       "records": [self.alert("notice-a", "source-a", "a"), self.alert("notice-b", "source-b", "b")]}

    @staticmethod
    def alert(alert_id, source, hex_digit, **extra):
        return {"alert_id": alert_id, "source_binding_id": source, "detector_id": "fixture-detector",
                "signal": "alert-observed", "subject": "synthetic-workload", "observed_at": OBSERVED,
                "evidence_digest": hex_digit * 64, **extra}

    def inputs(self, alerts=None, policy=None, at=AT):
        return (self.bundle, self.profile, OBSERVED, policy or self.policy, alerts or self.alerts, at)

    def test_closed_window_group_with_independent_sources(self):
        plan = correlate(*self.inputs())
        self.assertFalse(plan["live_authorization"])
        self.assertEqual(len(plan["groups"]), 1)
        group = plan["groups"][0]
        self.assertEqual(group["status"], "case_candidate")
        self.assertEqual(group["independence_groups"], ["group-a", "group-b"])
        self.assertEqual(group["unique_alert_count"], 2)
        self.assertEqual(group["window_end"], "2026-12-25T12:05:00Z")
        reordered = self.alerts | {"records": list(reversed(self.alerts["records"]))}
        self.assertEqual(correlate(*self.inputs(reordered)), plan)

    def test_same_source_family_alias_and_reused_evidence_do_not_count_twice(self):
        source_alias = self.alert("notice-alias", "source-alias", "c")
        one = self.alerts | {"records": [self.alerts["records"][0], source_alias]}
        group = correlate(*self.inputs(one))["groups"][0]
        self.assertEqual(group["status"], "insufficient_independent_alerts")
        self.assertIsNone(group["case_creation"])
        duplicate = self.alerts | {"records": [self.alerts["records"][0], self.alert("alias", "source-b", "a")]}
        group = correlate(*self.inputs(duplicate))["groups"][0]
        self.assertEqual(group["unique_alert_count"], 1)
        self.assertEqual(group["status"], "insufficient_independent_alerts")

    def test_unmatched_stale_open_and_out_of_scope_references(self):
        alerts = self.alerts | {"records": [
            self.alert("unknown", "source-a", "c", subject="other-workload"),
            self.alert("stale", "source-a", "a", observed_at="2026-12-25T11:35:00Z"),
            self.alert("open", "source-a", "b", observed_at="2026-12-25T12:06:00Z"),
            self.alert("unconfigured", "unknown", "d")]}
        plan = correlate(*self.inputs(alerts))
        self.assertEqual(plan["groups"], [])
        self.assertEqual({row["reason"] for row in plan["unmatched_alerts"]},
                         {"unresolved_asset", "stale_alert", "window_open", "unconfigured_binding"})
        with self.assertRaisesRegex(ContractError, "scope"):
            correlate(*self.inputs(self.alerts | {"graph_id": "wrong"}))

    def test_conflicting_duplicate_and_future_alert_fail_closed(self):
        alert = self.alerts["records"][0]
        duplicate = self.alerts | {"records": [alert, alert | {"evidence_digest": "c" * 64}]}
        with self.assertRaisesRegex(ContractError, "conflicting"):
            correlate(*self.inputs(duplicate))
        future = self.alerts | {"records": [alert | {"observed_at": "2026-12-25T12:10:00Z"}]}
        with self.assertRaisesRegex(ContractError, "future"):
            correlate(*self.inputs(future))
        policy = deepcopy(self.policy)
        policy["bindings"][0]["mappings"][0]["asset"]["tenant_id"] = "other-tenant"
        with self.assertRaisesRegex(ContractError, "scope"):
            correlate(*self.inputs(policy=policy))

    def test_case_materialization_is_stable_when_additional_alerts_arrive(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = IncidentCases.initialize(Path(tmp) / "cases.sqlite", self.tenant)
            initial = materialize(store, *self.inputs())
            self.assertEqual(len(initial["case_creations"]), 1)
            updated = self.alerts | {"records": self.alerts["records"] + [self.alert("notice-c", "source-b", "c")]}
            repeated = materialize(store, *self.inputs(updated))
            self.assertEqual(initial["case_creations"], repeated["case_creations"])
            self.assertEqual(repeated["plan"]["groups"][0]["unique_alert_count"], 3)
            self.assertEqual(len(store.list()["cases"]), 1)

    def test_cli_plans_then_explicitly_creates_a_case(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "policy.json").write_text(json.dumps(self.policy), encoding="utf-8")
            (root / "alerts.json").write_text(json.dumps(self.alerts), encoding="utf-8")
            db = root / "cases.sqlite"
            store = IncidentCases.initialize(db, self.tenant)
            args = ["--bundle", str(FIXTURES / "current.json"), "--profile", str(FIXTURES / "profile.json"),
                    "--discovery-at", OBSERVED, "--policy", str(root / "policy.json"),
                    "--alerts", str(root / "alerts.json"), "--at", AT]
            with redirect_stdout(StringIO()) as planned:
                self.assertEqual(main(args), 0)
            self.assertEqual(store.list()["cases"], [])
            with redirect_stdout(StringIO()) as applied:
                self.assertEqual(main(args + ["--database", str(db), "--tenant", self.tenant]), 0)
            self.assertEqual(json.loads(planned.getvalue()), json.loads(applied.getvalue())["plan"])
            self.assertEqual(len(store.list()["cases"]), 1)
