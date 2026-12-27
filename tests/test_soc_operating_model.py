import unittest
from unittest.mock import Mock

from defense.engine import ContractError
from defense.soc_operating_model import review_operating_model


class SocOwnershipTests(unittest.TestCase):
    def setup_records(self):
        participants = Mock(tenant_id="tenant-a")
        participants.inspect.side_effect = lambda pid: {
            "participant": {"kind": "agent" if pid == "agent-a" else "human"},
            "effective_status": "active"}
        cases = Mock(tenant_id="tenant-a")
        cases.inspect.return_value = {"anchor": "a" * 64, "state": {"assignment": {"lead_id": "lead"}}}
        model = {"record_type": "soc_operating_model", "contract_version": "1.0", "tenant_id": "tenant-a",
                 "model_id": "soc-a", "mode": "co_managed",
                 "assignments": [{"role": role, "participant_id": pid} for role, pid in (
                     ("case_lead", "lead"), ("evidence_custodian", "custodian"),
                     ("response_reviewer", "independent"), ("escalation_owner", "escalation"))]}
        return participants, cases, model

    def test_configured_roles_bind_to_case_without_granting_authority(self):
        participants, cases, model = self.setup_records()
        result = review_operating_model(participants, cases, model, "case-1")
        self.assertFalse(result["review_required"])
        self.assertFalse(result["live_authorization"])
        self.assertEqual(result["case_anchor"], "a" * 64)

    def test_conflict_missing_and_ineligible_roles_are_visible(self):
        participants, cases, model = self.setup_records()
        model["assignments"][2]["participant_id"] = "lead"
        model["assignments"][1]["participant_id"] = "agent-a"
        model["assignments"].pop()
        result = review_operating_model(participants, cases, model, "case-1")
        self.assertTrue(result["review_required"])
        self.assertEqual({row["status"] for row in result["roles"]},
                         {"configured", "unassigned", "ineligible_participant", "reviewer_not_independent"})
        with self.assertRaises(ContractError):
            review_operating_model(participants, cases, model | {"tenant_id": "tenant-b"}, "case-1")
