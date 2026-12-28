"""Exercise the signed SOC role workflows with the real incident engines."""

from copy import deepcopy
import unittest

from defense.engine import ContractError, digest
from defense.soc_agents import run_agent
from scripts.run_synthetic_soc_agents import (
    EXPIRES,
    NOW,
    execute_fixture,
    fixture_hunt,
    fixture_playbook,
    fixture_task,
    run_demo,
    synthetic_agent_case,
)


class SocAgentTests(unittest.TestCase):
    def test_five_roles_return_scoped_results_without_case_mutation(self):
        demo = run_demo()
        agents = demo["agents"]
        self.assertEqual(set(agents), {"triage", "investigation", "hunting", "response", "recovery"})
        self.assertTrue(demo["case_unchanged"])
        for role, receipt in agents.items():
            with self.subTest(role=role):
                unsigned = {key: value for key, value in receipt.items() if key != "result_digest"}
                self.assertEqual(receipt["result_digest"], digest(unsigned))
                self.assertEqual(receipt["case_id"], demo["case_id"])
                self.assertEqual(receipt["role"], role)
                self.assertFalse(receipt["live_authorization"])
        self.assertGreater(len(agents["triage"]["result"]["review_tasks"]), 0)
        self.assertGreater(len(agents["investigation"]["result"]["timeline"]), 0)
        self.assertEqual(agents["hunting"]["result"]["total_matches"], 1)
        self.assertEqual(agents["response"]["result"]["steps"][0]["status"], "simulated")
        self.assertIsNotNone(agents["response"]["approval_digest"])
        self.assertEqual(agents["recovery"]["result"]["status"], "matching_readback")

    def test_tampering_cross_role_access_and_expiry_are_denied(self):
        with synthetic_agent_case() as fixture:
            task, authorization = fixture_task(fixture, "triage", {})
            altered = deepcopy(task)
            altered["evidence"]["evaluated_at"] = NOW
            with self.assertRaisesRegex(ContractError, "request_binding_mismatch"):
                execute_fixture(fixture, altered, authorization)
            with self.assertRaisesRegex(ContractError, "role_not_assigned"):
                execute_fixture(fixture, *fixture_task(fixture, "triage", {}, actor_role="hunting"))
            with self.assertRaisesRegex(ContractError, "expired"):
                execute_fixture(fixture, task, authorization, at=EXPIRES)

    def test_response_requires_approval_even_with_a_permissive_policy(self):
        with synthetic_agent_case() as fixture:
            inputs = fixture_playbook(fixture)
            with self.assertRaisesRegex(ContractError, "response_approval_required"):
                execute_fixture(fixture, *fixture_task(fixture, "response", inputs, approve=False))
            fixture["autonomy"]["rules"][1]["mode"] = "within_scope"
            fixture["policy"]["autonomy_policy_digest"] = digest(fixture["autonomy"])
            with self.assertRaisesRegex(ContractError, "response_approval_required"):
                execute_fixture(fixture, *fixture_task(fixture, "response", inputs))

    def test_hunt_scope_and_failed_recovery_stay_explicit(self):
        with synthetic_agent_case() as fixture:
            graph = execute_fixture(fixture, *fixture_task(fixture, "investigation", {}))["result"]
            inputs = fixture_hunt(graph)
            inputs["telemetry"]["records"][0]["asset_id"] = "fixture-out-of-scope"
            with self.assertRaisesRegex(ContractError, "record_outside_scope"):
                execute_fixture(fixture, *fixture_task(fixture, "hunting", inputs))

            playbook = fixture_playbook(fixture)
            simulation = execute_fixture(fixture, *fixture_task(fixture, "response", playbook))["result"]
            inputs = playbook | {
                "simulation": simulation, "applied_state": simulation["after"], "observed_state": simulation["after"],
            }
            result = execute_fixture(fixture, *fixture_task(fixture, "recovery", inputs))["result"]
            self.assertEqual(result["status"], "review_required")
            self.assertNotEqual(result["expected_state_digest"], result["observed_state_digest"])

    def test_expired_result_is_withheld_after_processing(self):
        with synthetic_agent_case() as fixture:
            task, authorization = fixture_task(fixture, "triage", {})
            clock = iter((NOW, EXPIRES)).__next__
            with self.assertRaisesRegex(ContractError, "expired"):
                run_agent(fixture["cases"], fixture["participants"], fixture["policy"],
                          fixture["capability"], fixture["autonomy"], task, authorization, clock=clock)


if __name__ == "__main__":
    unittest.main()
