from hashlib import sha256
from pathlib import Path
import tempfile
import unittest

from defense.engine import ContractError
from defense.incident_cases import IncidentCases
from defense.soc_recovery import rehearse_restore

CAPTURED = "2026-12-27T12:00:00Z"
INCIDENT = "2026-12-27T12:01:00Z"
AT = "2026-12-27T12:02:00Z"


class SocRecoveryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = IncidentCases.initialize(Path(temp.name) / "source.sqlite", "tenant-a")
        self.store.create({"tenant_id": "tenant-a", "case_id": "case-a", "request_id": "create-a",
                           "actor_id": "analyst", "at": CAPTURED, "severity": "medium",
                           "summary": "Backup fixture", "evidence": []})
        self.snapshot = self.store.path.read_bytes()
        self.manifest = {"record_type": "case_backup_manifest", "contract_version": "1.0", "tenant_id": "tenant-a",
                         "captured_at": CAPTURED, "sqlite_sha256": sha256(self.snapshot).hexdigest(),
                         "case_anchors": {"case-a": self.store.inspect("case-a")["anchor"]}}
        self.policy = {"tenant_id": "tenant-a", "max_data_loss_seconds": 59, "max_restore_millis": 600000}

    def test_restores_exact_journal_and_reports_missing_rpo_target(self):
        report = rehearse_restore(self.snapshot, self.manifest, self.policy, INCIDENT, AT)
        self.assertEqual(report["verified_cases"], 1)
        self.assertEqual(report["snapshot_age_seconds"], 60)
        self.assertFalse(report["recovery_point_target_met"])
        self.assertTrue(report["local_restore_target_met"])
        self.assertEqual(self.store.path.read_bytes(), self.snapshot)

    def test_digest_case_anchor_and_tenant_mismatch_deny(self):
        for snapshot, manifest, policy in (
            (self.snapshot + b"x", self.manifest, self.policy),
            (self.snapshot, self.manifest | {"case_anchors": {"case-a": "0" * 64}}, self.policy),
            (self.snapshot, self.manifest | {"tenant_id": "tenant-b"}, self.policy | {"tenant_id": "tenant-b"}),
        ):
            with self.subTest(manifest=manifest), self.assertRaises(ContractError):
                rehearse_restore(snapshot, manifest, policy, INCIDENT, AT)
