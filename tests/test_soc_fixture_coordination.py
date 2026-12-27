import unittest
from unittest.mock import Mock, patch

from defense.engine import ContractError, digest
from defense.soc_fixture_coordination import coordinate_reviews
from test_soc_validation_exchange import fixture_lab_report

AT = "2026-12-27T12:00:30Z"
START = "2026-12-27T12:00:00Z"


class FixtureCoordinationTests(unittest.TestCase):
    def setUp(self):
        self.cases = Mock(tenant_id="tenant-a")
        self.cases.inspect.return_value = {"anchor": "a" * 64}
        self.people = Mock(tenant_id="tenant-a")
        self.people.inspect.return_value = {"effective_status": "active",
                                           "participant": {"kind": "agent", "revision": 2, "owner_revision": 1}}
        self.threats = {"tenant_id": "tenant-a", "scenarios": [{"scenario_id": "defensive-fixture-scenario"}]}
        self.enterContext(patch("defense.soc_fixture_coordination.model", return_value=self.threats))
        base = {"scenario_id": "defensive-fixture-scenario", "agent_id": "agent-a", "lab_plan_digest": "d" * 64}
        self.plan = {"record_type": "soc_fixture_coordination_plan", "contract_version": "1.0",
                     "tenant_id": "tenant-a", "case_id": "case-a", "case_anchor": "a" * 64,
                     "threat_model_digest": digest(self.threats),
                     "steps": [base | {"step_id": "one", "run_id": "run-a", "depends_on": []},
                               base | {"step_id": "two", "run_id": "run-b", "depends_on": ["one"]}]}
        self.policy = {"tenant_id": "tenant-a", "enabled": True,
                       "approved_plan_digest": digest(self.plan), "max_evidence_age_seconds": 60}

    def coordinate(self, reports):
        return coordinate_reviews(self.people, self.cases, (START,), self.policy, self.plan, reports, AT)

    def test_read_board_blocks_dependency_and_verifies_pinned_evidence(self):
        before = self.coordinate({})
        self.assertEqual([item["status"] for item in before["steps"]], ["awaiting_evidence", "prerequisite_pending"])
        first, second = fixture_lab_report(), fixture_lab_report()
        second["run_id"] = "run-b"
        second["evaluated_at"] = AT
        second.pop("report_digest")
        second["report_digest"] = digest(second)
        result = self.coordinate({"one": first, "two": second})
        self.assertEqual(result["status"], "reviewed")
        self.assertFalse(result["live_authorization"])

    def test_early_evidence_and_revoked_actor_deny(self):
        with self.assertRaisesRegex(ContractError, "before_prerequisite"):
            self.coordinate({"two": fixture_lab_report()})
        self.people.inspect.return_value["effective_status"] = "revoked"
        with self.assertRaisesRegex(ContractError, "actor_changed"):
            self.coordinate({"one": fixture_lab_report()})
