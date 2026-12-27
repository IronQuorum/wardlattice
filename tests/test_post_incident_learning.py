"""Independent review gates preserve closed cases and keep learning candidates advisory."""
from base64 import b64encode
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from defense.engine import ContractError, digest
from defense.incident_cases import IncidentCases
from defense.incident_participants import ParticipantRegistry
from defense.post_incident_learning import review
from defense.signed_approval import POST_INCIDENT_REVIEW_DOMAIN, signing_message

TENANT = "fixture-tenant"
AT = "2026-12-26T12:05:00Z"
CLOSED = "2026-12-26T12:04:00Z"
CASE = "case-1"
SCENARIO = "threat-" + "a" * 64
DISPOSITION = "d" * 64


class PostIncidentTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.cases = IncidentCases.initialize(root / "cases.sqlite", TENANT)
        created = self.cases.create({"tenant_id": TENANT, "case_id": CASE, "request_id": "create",
                                     "actor_id": "case-analyst", "at": "2026-12-26T12:00:00Z",
                                     "severity": "medium", "summary": "Synthetic case", "evidence": []})
        graph = {"record_type": "incident_evidence_graph", "contract_version": "1.0",
                 "tenant_id": TENANT, "case_id": CASE, "case_revision": 1, "case_anchor": created["anchor"],
                 "evaluated_at": "2026-12-26T12:00:30Z",
                 "nodes": [{"node_id": "hypothesis-node", "kind": "hypothesis", "scenario_id": SCENARIO}],
                 "edges": [], "timeline": []}
        self.graph = {**graph, "evidence_graph_digest": digest(graph)}
        for revision, state in enumerate(("triaged", "investigating", "resolved", "closed"), 1):
            self.cases.transition({"tenant_id": TENANT, "case_id": CASE, "request_id": "step-" + state,
                                   "actor_id": "case-analyst", "at": CLOSED, "expected_revision": revision,
                                   "status": state, "rationale": "Synthetic disposition",
                                   "evidence": [{"kind": "disposition", "digest": DISPOSITION}]
                                   if state == "resolved" else []})
        self.participants = ParticipantRegistry.initialize(root / "participants.sqlite", TENANT)
        for human in ("case-analyst", "independent-reviewer"):
            self.participants.register({"tenant_id": TENANT, "participant_id": human, "kind": "human",
                                        "issuer": "fixture-issuer", "subject": human, "owner_id": None,
                                        "managed_by": "fixture-admin", "at": CLOSED})
        self.key = Ed25519PrivateKey.generate()
        self.policy = {"record_type": "post_incident_policy", "contract_version": "1.0", "tenant_id": TENANT,
                       "policy_id": "fixture-post-incident", "max_review_seconds": 300,
                       "reviewers": [{"key_id": "fixture-reviewer", "reviewer_id": "independent-reviewer",
                                      "public_key": b64encode(self.key.public_key().public_bytes_raw()).decode("ascii"),
                                      "topics": ["review_threat_hypothesis", "review_baseline_holdout"]}]}

    def signed(self, policy=None, **changes):
        payload = {"record_type": "post_incident_review", "contract_version": "1.0", "tenant_id": TENANT,
                   "review_id": "fixture-review-1", "policy_digest": digest(policy or self.policy), "case_id": CASE,
                   "case_anchor": self.cases.inspect(CASE)["anchor"], "evidence_graph_digest": self.graph["evidence_graph_digest"],
                   "disposition_digest": DISPOSITION, "reviewer_id": "independent-reviewer", "reviewer_revision": 1,
                   "topics": [{"topic": "review_threat_hypothesis", "scenario_id": SCENARIO},
                              {"topic": "review_baseline_holdout", "scenario_id": None}],
                   "issued_at": CLOSED, "expires_at": "2026-12-26T12:06:00Z", **changes}
        signature = self.key.sign(signing_message(POST_INCIDENT_REVIEW_DOMAIN, payload))
        return {"key_id": "fixture-reviewer", "payload": payload, "signature": b64encode(signature).decode("ascii")}

    def result(self, signed=None, policy=None, graph=None, at=AT):
        return review(self.cases, self.participants, CASE, policy or self.policy, graph or self.graph,
                      signed or self.signed(), at)

    def test_exact_archived_graph_and_closed_disposition_yield_review_candidates(self):
        initial = self.cases.inspect(CASE)
        report = self.result()
        self.assertEqual(report, self.result())
        self.assertEqual(len(report["candidates"]), 2)
        self.assertEqual(report["candidates"][0]["scenario_id"], SCENARIO)
        self.assertTrue(all(item["requires_separate_review"] and not item["training_eligible"]
                            and not item["automatic_update"] for item in report["candidates"]))
        self.assertEqual(self.cases.inspect(CASE), initial)

    def test_tampered_graph_wrong_binding_and_non_case_hypothesis_rejected(self):
        with self.assertRaisesRegex(ContractError, "evidence_digest"):
            self.result(graph=self.graph | {"nodes": []})
        for change in ({"case_anchor": "0" * 64}, {"evidence_graph_digest": "0" * 64},
                       {"disposition_digest": "0" * 64}, {"reviewer_revision": True},
                       {"topics": [{"topic": "review_threat_hypothesis", "scenario_id": "threat-" + "e" * 64}]}):
            with self.subTest(change=change), self.assertRaises(ContractError):
                self.result(self.signed(**change))

    def test_case_actor_cannot_approve_and_reopening_blocks_review(self):
        policy = deepcopy(self.policy)
        policy["reviewers"][0]["reviewer_id"] = "case-analyst"
        with self.assertRaisesRegex(ContractError, "not_independent"):
            self.result(self.signed(policy, reviewer_id="case-analyst"), policy=policy)
        self.cases.transition({"tenant_id": TENANT, "case_id": CASE, "request_id": "reopen",
                               "actor_id": "case-analyst", "at": AT, "expected_revision": 5,
                               "status": "investigating", "rationale": "Synthetic reopen", "evidence": []})
        with self.assertRaisesRegex(ContractError, "not_closed"):
            self.result()
