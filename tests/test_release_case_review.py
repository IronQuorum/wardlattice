"""Test the release-to-case path using real fixture signatures and journals."""
from copy import deepcopy
import unittest

from defense.engine import ContractError
from defense.incident_evidence_graph import evidence_graph
from defense.release_case_review import attach_release_impact
from scripts.run_synthetic_release_case import LEAD, NOW, REVIEWER, _authority, synthetic_case_review


class ReleaseCaseReviewTests(unittest.TestCase):
    def test_independent_approval_attaches_digest_once_and_exposes_owner_in_graph(self):
        with synthetic_case_review() as inputs:
            cases, _, _, triage_inputs, plan, *_ = inputs
            case_id = plan["case_id"]
            before = cases.inspect(case_id)
            result = attach_release_impact(*inputs, NOW)
            self.assertEqual(result["previous_anchor"], before["anchor"])
            self.assertEqual(result["owner_id"], LEAD)
            self.assertEqual(result["impact_digest"], plan["impact_digest"])
            self.assertFalse(result["causation_established"])
            self.assertEqual(result, attach_release_impact(*inputs, NOW))
            after = cases.inspect(case_id)
            self.assertEqual(after["state"]["status"], before["state"]["status"])
            self.assertEqual(after["state"]["revision"], before["state"]["revision"] + 1)
            graph = evidence_graph(cases, case_id, **(triage_inputs | {"evaluated_at": NOW}))
            reference = next(node for node in graph["nodes"] if node["kind"] == "release_impact_report")
            self.assertEqual(reference["owner_id"], LEAD)
            self.assertEqual(reference["digest"], plan["impact_digest"])
            self.assertFalse(reference["causation_established"])
            altered = deepcopy(inputs[-1])
            altered["approval"]["signature"] = "different"
            with self.assertRaisesRegex(ContractError, "request_id_conflict"):
                attach_release_impact(*inputs[:-1], altered, NOW)

    def test_other_human_and_changed_case_anchor_cannot_record(self):
        with synthetic_case_review() as inputs:
            cases, _, _, _, plan, *_ = inputs
            case_id = plan["case_id"]
            initial = cases.inspect(case_id)
            caps, autonomy, wrong_actor = _authority(plan, actor=REVIEWER, reviewer=LEAD)
            with self.assertRaisesRegex(ContractError, "lead_and_approval"):
                attach_release_impact(*inputs[:5], caps, autonomy, wrong_actor, NOW)
            self.assertEqual(cases.inspect(case_id), initial)
            cases.transition({"tenant_id": cases.tenant_id, "case_id": case_id, "request_id": "fixture-triaged",
                              "actor_id": LEAD, "at": "2026-12-25T12:01:05Z", "evidence": [],
                              "expected_revision": initial["state"]["revision"], "status": "triaged",
                              "rationale": "Reviewed the initial alerts"})
            with self.assertRaisesRegex(ContractError, "plan_changed"):
                attach_release_impact(*inputs, NOW)
            self.assertFalse(any(row["kind"] == "release_impact" for row in cases.inspect(case_id)["history"]))
