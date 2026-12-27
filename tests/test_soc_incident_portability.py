from pathlib import Path
import tempfile
import unittest

from defense.engine import ContractError
from defense.incident_cases import IncidentCases
from defense.soc_incident_portability import prepare_export, verify_readback

TENANT = "tenant-a"
CASE = "case-a"
EXCHANGE = "exchange-" + "a" * 32


class IncidentPortabilityTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = IncidentCases.initialize(Path(temp.name) / "cases.sqlite", TENANT)
        self.store.create({"tenant_id": TENANT, "case_id": CASE, "request_id": "create-a",
                           "actor_id": "analyst", "at": "2026-12-27T12:00:00Z", "severity": "medium",
                           "summary": "Private case summary", "evidence": []})
        self.prepared = prepare_export(self.store, CASE, EXCHANGE)
        self.binding = self.prepared["binding"]
        self.readback = self.prepared["package"] | {"record_type": "incident_portable_readback",
                                                    "package_digest": self.binding["package_digest"]}

    def test_export_excludes_internal_case_identity_and_readback_preserves_state(self):
        self.assertNotIn(CASE, str(self.prepared["package"]))
        self.assertNotIn("Private case summary", str(self.prepared["package"]))
        before = self.store.inspect(CASE)
        report = verify_readback(self.store, CASE, EXCHANGE, self.binding, self.readback)
        self.assertTrue(report["projection_matches"])
        self.assertEqual(before, self.store.inspect(CASE))

    def test_mismatched_readback_and_new_case_revision_deny(self):
        invalid = self.readback | {"projection": self.readback["projection"] | {"revision": True}}
        with self.assertRaisesRegex(ContractError, "projection_mismatch"):
            verify_readback(self.store, CASE, EXCHANGE, self.binding, invalid)
        self.store.transition({"tenant_id": TENANT, "case_id": CASE, "request_id": "triage-a", "actor_id": "analyst",
                               "expected_revision": 1, "status": "triaged", "at": "2026-12-27T12:01:00Z",
                               "rationale": "Reviewed", "evidence": []})
        with self.assertRaisesRegex(ContractError, "source_changed"):
            verify_readback(self.store, CASE, EXCHANGE, self.binding, self.readback)
