import unittest

from defense.engine import ContractError, digest
from defense.soc_responsibility import CONTROLS, review_responsibility


class SocResponsibilityTests(unittest.TestCase):
    def setUp(self):
        self.ownership = {"record_type": "soc_ownership_review", "tenant_id": "tenant-a", "case_id": "case-1",
                          "operating_mode": "co_managed", "review_required": False}
        self.ownership["review_digest"] = digest(self.ownership)
        self.agreement = {"record_type": "soc_responsibility_agreement", "contract_version": "1.0",
                          "tenant_id": "tenant-a", "agreement_id": "contract-1", "operating_mode": "co_managed",
                          "ownership_review_digest": self.ownership["review_digest"],
                          "controls": [{"control": cid, "accountable": "tenant", "operator": "platform",
                                        "verifier": "tenant", "evidence_ref": "fixture-proof"}
                                       for cid in sorted(CONTROLS)]}

    def test_complete_matrix_requires_no_config_review(self):
        result = review_responsibility(self.ownership, self.agreement)
        self.assertFalse(result["review_required"])
        self.assertFalse(result["live_authorization"])

    def test_missing_proof_unassigned_control_and_same_verifier_are_reported(self):
        self.agreement["controls"].pop()
        entry = self.agreement["controls"][0]
        entry.update(evidence_ref=None, verifier=entry["operator"])
        report = review_responsibility(self.ownership, self.agreement)
        self.assertTrue(report["review_required"])
        self.assertIn("responsibility_unassigned", {gap for row in report["controls"] for gap in row["gaps"]})
        self.assertIn("verification_not_independent",
                      {gap for row in report["controls"] for gap in row["gaps"]})
        with self.assertRaises(ContractError):
            review_responsibility(self.ownership, self.agreement | {"tenant_id": "tenant-b"})
