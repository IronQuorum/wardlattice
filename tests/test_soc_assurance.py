import unittest
from unittest.mock import Mock, patch

from defense.engine import ContractError
from defense.soc_assurance import REQUIRED, assure


class SocAssuranceTests(unittest.TestCase):
    def suite(self):
        return {"record_type": "soc_isolation_assurance_suite", "contract_version": "1.0",
                "mode": "synthetic_fixture", "tenant_id": "tenant-a", "suite_id": "test-suite",
                "cases": [{"case_id": f"test-{i}", "request": {}, "evidence": {}, "checked_at": "now",
                           "expected": state} for i, state in enumerate(sorted(REQUIRED))]}

    def test_required_denials_and_positive_branch_are_all_exercised(self):
        suite = self.suite()
        responses = [({"review_digest": "a"} if row["expected"] == "verified" else ContractError(row["expected"]))
                     for row in suite["cases"]]
        with patch("defense.soc_assurance.assess_isolation", side_effect=responses):
            report = assure(Mock(tenant_id="tenant-a"), Mock(tenant_id="tenant-a"), {}, suite)
        self.assertEqual(report["status"], "passed")
        self.assertEqual(len(report["cases"]), 5)
        self.assertFalse(report["live_authorization"])

    def test_missing_cases_and_unexpected_success_fail(self):
        suite = self.suite()
        suite["cases"].pop()
        with patch("defense.soc_assurance.assess_isolation", return_value={"review_digest": "a"}):
            report = assure(Mock(tenant_id="tenant-a"), Mock(tenant_id="tenant-a"), {}, suite)
        self.assertEqual(report["status"], "failed")
        self.assertTrue(report["missing_expectations"])
        self.assertTrue(any(not item["passed"] for item in report["cases"]))
