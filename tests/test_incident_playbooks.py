"""Prove simulation ordering and exact reversible readback for local artifacts."""
from copy import deepcopy
import unittest
from unittest.mock import patch

from defense.engine import ContractError, digest
from defense.incident_playbooks import dry_run, rollback


class IncidentPlaybookTests(unittest.TestCase):
    def setUp(self):
        self.graph = {"tenant_id": "fixture-tenant", "case_id": "fixture-case", "case_anchor": "a" * 64,
                      "evidence_graph_digest": "b" * 64, "nodes": [{"kind": "case", "status": "investigating"},
                                                                  {"kind": "source_alert"}]}
        self.playbook = {"record_type": "incident_review_playbook", "contract_version": "1.0",
                         "tenant_id": self.graph["tenant_id"], "playbook_id": "fixture-review", "version": "1.0.0",
                         "steps": [
                            {"step_id": "review-alert", "action": "prepare_evidence_review",
                             "depends_on": [], "requires_node_kinds": ["source_alert"]},
                            {"step_id": "review-change", "action": "prepare_change_review",
                             "depends_on": ["review-alert"], "requires_node_kinds": ["case"]},
                            {"step_id": "owner-handoff", "action": "prepare_owner_handoff",
                             "depends_on": ["review-change"], "requires_node_kinds": ["application"]},
                            {"step_id": "handoff-review", "action": "prepare_evidence_review",
                             "depends_on": ["owner-handoff"], "requires_node_kinds": ["case"]},
                         ]}
        self.policy = {"record_type": "incident_playbook_policy", "contract_version": "1.0",
                       "tenant_id": self.graph["tenant_id"], "policy_id": "fixture-playbook-policy",
                       "approved_playbooks": [digest(self.playbook)]}
        self.initial = {"record_type": "incident_playbook_simulation_state", "contract_version": "1.0",
                        "tenant_id": self.graph["tenant_id"], "case_id": self.graph["case_id"],
                        "case_anchor": self.graph["case_anchor"], "markers": []}

    def simulate(self, playbook=None, policy=None):
        with patch("defense.incident_playbooks.evidence_graph", return_value=self.graph):
            return dry_run(None, self.graph["case_id"], (), policy or self.policy, playbook or self.playbook, self.initial)

    def revert(self, receipt, current):
        with patch("defense.incident_playbooks.evidence_graph", return_value=self.graph):
            return rollback(None, self.graph["case_id"], (), self.policy, self.playbook, self.initial, receipt, current)

    def test_dry_run_preserves_order_and_propagates_dependency_failure(self):
        receipt = self.simulate()
        self.assertEqual(receipt, self.simulate())
        self.assertEqual([step["status"] for step in receipt["steps"]],
                         ["simulated", "simulated", "blocked", "blocked"])
        self.assertEqual(receipt["steps"][2]["missing_evidence_kinds"], ["application"])
        self.assertEqual(receipt["steps"][3]["blocked_dependencies"], ["owner-handoff"])
        self.assertEqual(self.initial["markers"], [])
        self.assertFalse(receipt["live_authorization"])

    def test_rollback_verifies_the_exact_state_and_receipt(self):
        receipt = self.simulate()
        restored = self.revert(receipt, receipt["after"])
        self.assertEqual(restored["after"], self.initial)
        self.assertEqual(restored["removed_marker_ids"],
                         [m["marker_id"] for m in reversed(receipt["after"]["markers"])])
        with self.assertRaisesRegex(ContractError, "rollback_binding"):
            self.revert(receipt | {"simulation_digest": "0" * 64}, receipt["after"])
        changed = deepcopy(receipt["after"])
        changed["markers"].reverse()
        with self.assertRaisesRegex(ContractError, "rollback_binding"):
            self.revert(receipt, changed)

    def test_changed_template_version_scope_and_unknown_steps_fail_closed(self):
        self.assertRaisesRegex(ContractError, "not_approved", self.simulate,
                               self.playbook | {"version": "1.0.1"})
        for changes in ({"action": "run_shell"}, {"depends_on": ["handoff-review"]},
                        {"requires_node_kinds": ["unknown-kind"]}):
            modified = deepcopy(self.playbook)
            modified["steps"][0].update(changes)
            with self.subTest(changes=changes), self.assertRaises(ContractError):
                self.simulate(modified, self.policy | {"approved_playbooks": [digest(modified)]})
        self.graph["case_anchor"] = "c" * 64
        with self.assertRaisesRegex(ContractError, "scope"):
            self.simulate()
