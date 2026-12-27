"""Hunt templates match only bounded, scoped offline activity records."""
import unittest
from unittest.mock import patch

from defense.engine import ContractError
from defense.incident_hunt import hunt

TENANT = "fixture-tenant"
CASE = "fixture-case"
ASSET = "fixture-asset"
START = "2026-12-25T12:00:00Z"
END = "2026-12-25T12:15:00Z"
AT = "2026-12-25T12:20:00Z"


class IncidentHuntTests(unittest.TestCase):
    def setUp(self):
        self.graph = {"tenant_id": TENANT, "case_anchor": "a" * 64, "evaluated_at": AT,
                      "discovery_graph_id": "b" * 64, "evidence_graph_digest": "c" * 64,
                      "nodes": [{"kind": "case", "status": "investigating"}, {"kind": "asset", "asset_id": ASSET}]}
        self.policy = {"record_type": "incident_hunt_policy", "contract_version": "1.0",
                       "tenant_id": TENANT, "policy_id": "fixture-hunt-policy", "max_window_seconds": 900,
                       "templates": [{"template_id": "review-category", "source_binding_ids": ["source-a"],
                                      "predicates": {"activity_class": ["export"], "outcome": ["denied"]},
                                      "max_results": 1}]}
        self.request = {"tenant_id": TENANT, "case_id": CASE, "case_anchor": self.graph["case_anchor"],
                        "template_id": "review-category", "window_start": START, "window_end": END}
        self.record = {"record_id": "event-one", "source_binding_id": "source-a", "asset_id": ASSET,
                       "observed_at": "2026-12-25T12:05:00Z", "evidence_digest": "d" * 64,
                       "attributes": {"outcome": "denied", "activity_class": "export"}}
        self.telemetry = {"record_type": "incident_hunt_telemetry", "contract_version": "1.0", "tenant_id": TENANT,
                          "graph_id": self.graph["discovery_graph_id"], "records": [self.record]}

    def run_hunt(self, request=None, telemetry=None):
        with patch("defense.incident_hunt.evidence_graph", return_value=self.graph):
            return hunt(None, CASE, (), self.policy, request or self.request, telemetry or self.telemetry)

    def test_exact_predicates_and_cap_with_explicit_missing_fields(self):
        records = [self.record, self.record, self.record | {"record_id": "event-two", "evidence_digest": "e" * 64},
                   self.record | {"record_id": "missing", "attributes": {"activity_class": "export"}},
                   self.record | {"record_id": "nonmatch", "attributes": {"activity_class": "read", "outcome": "success"}}]
        report = self.run_hunt(telemetry=self.telemetry | {"records": records})
        self.assertEqual(report["total_matches"], 2)
        self.assertEqual(report["matches"][0]["record_id"], "event-one")
        self.assertEqual(report["records_skipped"], {"duplicates": 1, "insufficient_fields": 1, "nonmatching": 1})
        self.assertTrue(report["truncated"])
        self.assertFalse(report["live_authorization"])

    def test_invalid_scope_window_hunt_template_and_conflicts_fail_closed(self):
        for patch_values in ({"asset_id": "another-asset"}, {"source_binding_id": "another-source"},
                             {"observed_at": END}, {"attributes": {"payload": "unapproved"}}):
            with self.subTest(patch_values=patch_values), self.assertRaises(ContractError):
                self.run_hunt(telemetry=self.telemetry | {"records": [self.record | patch_values]})
        for patch_values in ({"case_anchor": "different"}, {"template_id": "unknown"},
                             {"window_end": "2026-12-25T12:16:00Z"}):
            with self.subTest(patch_values=patch_values), self.assertRaises(ContractError):
                self.run_hunt(request=self.request | patch_values)
        with self.assertRaisesRegex(ContractError, "conflicting"):
            self.run_hunt(telemetry=self.telemetry | {"records": [self.record,
                                                                  self.record | {"evidence_digest": "e" * 64}]})

    def test_closed_case_and_duplicate_hunt_source_policy_denied(self):
        self.graph["nodes"][0]["status"] = "closed"
        with self.assertRaisesRegex(ContractError, "not_active"):
            self.run_hunt()
        self.graph["nodes"][0]["status"] = "open"
        self.policy["templates"][0]["source_binding_ids"].append("source-a")
        with self.assertRaisesRegex(ContractError, "template"):
            self.run_hunt()
