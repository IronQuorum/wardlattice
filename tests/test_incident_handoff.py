"""Handoff uses scoped verification receipts and the case revision guard."""
from base64 import b64encode
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from defense.engine import ContractError, digest
from defense.incident_capabilities import AUDIENCE
from defense.signed_approval import CASE_CAPABILITY_DOMAIN, CASE_IDENTITY_DOMAIN, signing_message
from defense.incident_cases import IncidentCases
from defense.incident_handoff import accept, takeover
from defense.incident_participants import ParticipantRegistry

TENANT = "fixture-tenant"
AT = "2026-12-26T12:00:00Z"
UNTIL = "2026-12-26T12:03:00Z"
CASE = "case-1"


class IncidentHandoffTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.cases = IncidentCases.initialize(Path(root.name) / "cases.sqlite", TENANT)
        self.cases.create({"tenant_id": TENANT, "case_id": CASE, "request_id": "create",
                           "actor_id": "human-1", "at": AT, "severity": "medium",
                           "summary": "Review synthetic alerts", "evidence": []})
        self.participants = ParticipantRegistry.initialize(Path(root.name) / "participants.sqlite", TENANT)
        for pid, kind, owner in (("human-1", "human", None), ("human-2", "human", None),
                                 ("agent-1", "agent", "human-1")):
            self.participants.register({"tenant_id": TENANT, "participant_id": pid, "kind": kind,
                                        "issuer": "fixture-issuer", "subject": "subject-" + pid, "owner_id": owner,
                                        "managed_by": "fixture-admin", "at": AT})

    def proposal(self, mode, sender, recipient):
        case = self.cases.inspect(CASE)
        return {"record_type": "incident_handoff", "contract_version": "1.0", "tenant_id": TENANT,
                "case_id": CASE, "case_anchor": case["anchor"], "case_revision": case["state"]["revision"],
                "handoff_id": f"handoff-{case['state']['revision']}", "mode": mode,
                "sender_id": sender, "recipient_id": recipient, "issued_at": AT, "expires_at": UNTIL}

    @staticmethod
    def token(proposal, capability, actor):
        return {"request": {"case_id": CASE, "case_revision": proposal["case_revision"],
                            "request_id": f"request-{proposal['case_revision']}-{capability}",
                            "capability": capability, "payload_digest": digest(proposal)},
                "identity": {"actor": actor}, "grant": {}}

    @staticmethod
    def verification(participants, cases, policy, request, identity, grant, at):
        return {"participant_id": identity["actor"], "receipt_digest": digest([request, identity, at])}

    def accept(self, proposal, actor=None):
        sender, recipient = proposal["sender_id"], proposal["recipient_id"]
        with patch("defense.incident_handoff.verify_use", side_effect=self.verification):
            return accept(self.cases, self.participants, {}, proposal,
                          self.token(proposal, "case.handoff.offer", sender),
                          self.token(proposal, "case.handoff.accept", actor or recipient), AT)

    def take(self, proposal):
        with patch("defense.incident_handoff.verify_use", side_effect=self.verification):
            return takeover(self.cases, self.participants, {}, proposal,
                            self.token(proposal, "case.handoff.takeover", proposal["recipient_id"]), AT)

    def test_human_lead_agent_delegate_then_human_shift(self):
        first = self.take(self.proposal("takeover", "human-1", "human-1"))
        self.assertEqual(first["assignment"], {"lead_id": "human-1", "delegate_id": None})
        delegated = self.accept(self.proposal("delegate_review", "human-1", "agent-1"))
        self.assertEqual(delegated["assignment"], {"lead_id": "human-1", "delegate_id": "agent-1"})
        shifted = self.accept(self.proposal("shift", "human-1", "human-2"))
        self.assertEqual(shifted["assignment"], {"lead_id": "human-2", "delegate_id": None})
        case = self.cases.inspect(CASE)
        self.assertEqual(case["state"]["status"], "open")
        self.assertEqual(case["state"]["revision"], 4)
        self.assertEqual(case["history"][-1]["kind"], "handoff")
        self.assertFalse(shifted["live_authorization"])

    def test_stale_case_unbound_actor_and_agent_takeover_denied(self):
        initial = self.cases.inspect(CASE)
        proposal = self.proposal("shift", "human-1", "human-2")
        with self.assertRaisesRegex(ContractError, "actor"):
            self.accept(proposal, actor="human-1")
        with self.assertRaisesRegex(ContractError, "human"):
            self.take(self.proposal("takeover", "agent-1", "agent-1"))
        self.assertEqual(self.cases.inspect(CASE), initial)
        self.take(self.proposal("takeover", "human-1", "human-1"))
        with self.assertRaisesRegex(ContractError, "case_binding"):
            self.accept(proposal)

    def test_agent_bound_to_owner_and_only_lead_can_delegate(self):
        self.take(self.proposal("takeover", "human-2", "human-2"))
        with self.assertRaisesRegex(ContractError, "owner_mismatch"):
            self.accept(self.proposal("delegate_review", "human-2", "agent-1"))
        with self.assertRaisesRegex(ContractError, "sender_not_lead"):
            self.accept(self.proposal("delegate_review", "human-1", "agent-1"))
        self.assertEqual(self.cases.inspect(CASE)["state"]["assignment"]["lead_id"], "human-2")

    def test_signed_takeover_and_two_party_shift_end_to_end(self):
        broker = Ed25519PrivateKey.generate()
        authority = Ed25519PrivateKey.generate()
        def public(key):
            return b64encode(key.public_key().public_bytes_raw()).decode("ascii")
        policy = {"record_type": "incident_capability_policy", "contract_version": "1.0",
                  "tenant_id": TENANT, "policy_id": "fixture-handoff-policy", "max_assertion_age_seconds": 60,
                  "identity_keys": [{"key_id": "broker", "issuer": "fixture-issuer", "public_key": public(broker),
                                     "kind": "human"}],
                  "capability_keys": [{"key_id": "authority", "authority_id": "policy-admin",
                                       "public_key": public(authority), "kind": "human",
                                       "capabilities": ["case.handoff.offer", "case.handoff.accept",
                                                        "case.handoff.takeover"]}]}

        def signed(key, kid, domain, payload):
            signature = key.sign(signing_message(domain, payload))
            return {"key_id": kid, "payload": payload, "signature": b64encode(signature).decode("ascii")}

        def proof(proposal, pid, action):
            rid = proposal["case_revision"]
            request = {"tenant_id": TENANT, "case_id": CASE, "case_revision": rid,
                       "request_id": f"signed-{rid}-{action}", "capability": action,
                       "payload_digest": digest(proposal)}
            grant = signed(authority, "authority", CASE_CAPABILITY_DOMAIN, {
                "record_type": "incident_capability_grant", "contract_version": "1.0", "tenant_id": TENANT,
                "audience": AUDIENCE, "grant_id": f"grant-{rid}-{action}", "participant_id": pid, "kind": "human",
                "participant_revision": 1, "owner_revision": None, "case_id": CASE, "policy_digest": digest(policy),
                "capabilities": [action], "issued_at": AT, "expires_at": UNTIL})
            auth = signed(broker, "broker", CASE_IDENTITY_DOMAIN, {
                "record_type": "incident_identity_assertion", "contract_version": "1.0", "tenant_id": TENANT,
                "audience": AUDIENCE, "issuer": "fixture-issuer", "subject": "subject-" + pid, "kind": "human",
                "request_digest": digest(request), "grant_digest": digest(grant), "issued_at": AT,
                "expires_at": "2026-12-26T12:01:00Z"})
            return {"request": request, "identity": auth, "grant": grant}

        first = self.proposal("takeover", "human-1", "human-1")
        takeover(self.cases, self.participants, policy, first, proof(first, "human-1", "case.handoff.takeover"), AT)
        shift = self.proposal("shift", "human-1", "human-2")
        result = accept(self.cases, self.participants, policy, shift,
                        proof(shift, "human-1", "case.handoff.offer"),
                        proof(shift, "human-2", "case.handoff.accept"), AT)
        self.assertEqual(result["assignment"], {"lead_id": "human-2", "delegate_id": None})
        self.assertEqual(result["case_revision"], 3)
