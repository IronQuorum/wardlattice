from copy import deepcopy
import unittest

from defense.engine import ContractError, digest
from defense.soc_validation_exchange import export_sarif, verify_sarif_readback


def fixture_lab_report():
    checks = [{"case_id": "internal-test-case", "case_anchor": "a" * 64, "triage_digest": "b" * 64,
               "evidence_graph_digest": "c" * 64, "simulation_digest": "d" * 64, "rollback_digest": "e" * 64,
               "simulated_steps": 0, "case_preserved": True}]
    run = {"record_type": "incident_validation_report", "contract_version": "1.0", "mode": "synthetic_fixture",
           "tenant_id": "tenant-a", "scenario_id": "synthetic-case", "status": "passed",
           "correlation_digest": "f" * 64, "case_count": 1, "unmatched_reasons": [], "case_checks": checks,
           "case_creation_replay": "verified", "live_authorization": False}
    run["validation_digest"] = digest(run)
    report = {"record_type": "soc_fixture_lab_report", "contract_version": "1.0", "mode": "synthetic_fixture",
              "tenant_id": "tenant-a", "case_id": "case-a", "case_anchor": "a" * 64, "run_id": "run-a",
              "plan_digest": "d" * 64, "fixture_digest": "e" * 64, "evaluated_at": "2026-12-27T12:00:00Z",
              "agent_id": "agent-a", "agent_revision": 2, "owner_revision": 1, "approval_digest": "b" * 64,
              "isolation_review_digest": "c" * 64, "validation": run,
              "live_authorization": False}
    report["report_digest"] = digest(report)
    return report


class ValidationExchangeTests(unittest.TestCase):
    def test_export_minimizes_metadata_and_verifies_roundtrip(self):
        report = fixture_lab_report()
        document = export_sarif(report)
        self.assertIn("$schema", document)
        self.assertEqual(document["version"], "2.1.0")
        self.assertEqual(len(document["runs"][0]["results"]), 2)
        self.assertNotIn("internal-test-case", str(document))
        self.assertNotIn("tenant-a", str(document))
        self.assertFalse(verify_sarif_readback(report, deepcopy(document))["live_authorization"])

    def test_scope_and_readback_tampering_fail(self):
        report = fixture_lab_report()
        exported = export_sarif(report)
        exported["runs"][0]["results"][0]["properties"]["caseCount"] = True
        with self.assertRaisesRegex(ContractError, "readback_mismatch"):
            verify_sarif_readback(report, exported)
        report["validation"]["tenant_id"] = "tenant-b"
        with self.assertRaises(ContractError):
            export_sarif(report)
