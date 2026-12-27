"""Configurable review gates keep local capability decisions scoped and independent."""
from base64 import b64encode
from copy import deepcopy
import unittest
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from defense.engine import ContractError, digest
from defense.incident_autonomy import decide
from defense.signed_approval import CASE_ACTION_APPROVAL_DOMAIN, signing_message

TENANT = "fixture-tenant"
AT = "2026-12-26T12:00:10Z"
ISSUED = "2026-12-26T12:00:00Z"
EXPIRE = "2026-12-26T12:01:00Z"


def public(key):
    return b64encode(key.public_key().public_bytes_raw()).decode("ascii")


class IncidentAutonomyTests(unittest.TestCase):
    def setUp(self):
        self.signer = Ed25519PrivateKey.generate()
        self.capability = {"identity_keys": [{"key_id": "broker", "public_key": public(Ed25519PrivateKey.generate())}],
                           "capability_keys": [{"key_id": "issuer", "public_key": public(Ed25519PrivateKey.generate())}]}
        self.policy = {"record_type": "incident_autonomy_policy", "contract_version": "1.0", "tenant_id": TENANT,
                       "policy_id": "fixture-autonomy", "capability_policy_digest": digest(self.capability),
                       "max_approval_seconds": 120,
                       "rules": [{"kind": "human", "capability": "case.transition", "mode": "requires_approval"},
                                 {"kind": "human", "capability": "case.read", "mode": "within_scope"}],
                       "reviewer_keys": [{"key_id": "reviewer", "participant_id": "human-reviewer",
                                          "public_key": public(self.signer), "capabilities": ["case.transition"]}]}
        self.participants = Mock(tenant_id=TENANT)
        self.actor = {"participant_id": "human-actor", "kind": "human", "revision": 1,
                      "owner_id": None, "at": ISSUED}
        self.reviewer = {"participant_id": "human-reviewer", "kind": "human", "revision": 1,
                         "owner_id": None, "at": ISSUED}
        self.views = {"human-actor": {"participant": self.actor, "effective_status": "active"},
                      "human-reviewer": {"participant": self.reviewer, "effective_status": "active"}}
        self.participants.inspect.side_effect = self.views.__getitem__
        self.request = {"capability": "case.transition", "request_id": "fixture-change"}
        self.verified = {"tenant_id": TENANT, "case_id": "case-1", "case_revision": 1,
                         "participant_id": "human-actor", "participant_revision": 1,
                         "capability": "case.transition", "request_digest": digest(self.request),
                         "grant_digest": "a" * 64, "receipt_digest": "b" * 64}

    def signed_approval(self, policy=None, **changes):
        payload = {"record_type": "incident_action_approval", "contract_version": "1.0",
                   "approval_id": "fixture-review", "tenant_id": TENANT, "policy_digest": digest(policy or self.policy),
                   "request_digest": self.verified["request_digest"], "grant_digest": self.verified["grant_digest"],
                   "reviewer_id": "human-reviewer", "reviewer_revision": 1, "decision": "approve",
                   "issued_at": ISSUED, "expires_at": EXPIRE, **changes}
        return {"key_id": "reviewer", "payload": payload,
                "signature": b64encode(self.signer.sign(signing_message(CASE_ACTION_APPROVAL_DOMAIN, payload))).decode("ascii")}

    def decision(self, approval=None, policy=None, capability=None, at=AT):
        request = self.request if capability is None else self.request | {"capability": capability}
        verified = self.verified | {"capability": request["capability"], "request_digest": digest(request)}
        with patch("defense.incident_autonomy.verify_use", return_value=verified):
            return decide(self.participants, None, self.capability, policy or self.policy, request, {}, {}, at, approval)

    def test_default_deny_read_only_modes_and_exact_human_approval(self):
        self.assertEqual(self.decision(capability="case.evidence.add")["decision"], "denied")
        self.assertEqual(self.decision(capability="case.read")["decision"], "scope_review_allowed")
        self.assertEqual(self.decision()["decision"], "approval_required")
        approved = self.decision(self.signed_approval())
        self.assertEqual(approved["decision"], "approved_local_review")
        self.assertFalse(approved["live_authorization"])

    def test_marking_transition_unattended_or_reusing_trusted_key_is_invalid(self):
        policy = deepcopy(self.policy)
        policy["rules"][0]["mode"] = "within_scope"
        with self.assertRaisesRegex(ContractError, "review_floor"):
            self.decision(policy=policy)
        policy = deepcopy(self.policy)
        policy["reviewer_keys"][0]["public_key"] = self.capability["identity_keys"][0]["public_key"]
        with self.assertRaisesRegex(ContractError, "key_not_independent"):
            self.decision(policy=policy)

    def test_approval_must_be_exact_current_and_signed(self):
        for change in ({"grant_digest": "0" * 64}, {"request_digest": "0" * 64},
                       {"policy_digest": "0" * 64}, {"decision": "deny"}):
            with self.subTest(change=change), self.assertRaisesRegex(ContractError, "approval_binding"):
                self.decision(self.signed_approval(**change))
        with self.assertRaisesRegex(ContractError, "expired"):
            self.decision(self.signed_approval(), at=EXPIRE)
        invalid = self.signed_approval()
        invalid["payload"]["approval_id"] = "other"
        with self.assertRaisesRegex(ContractError, "signature"):
            self.decision(invalid)
        self.views["human-reviewer"]["effective_status"] = "suspended"
        with self.assertRaisesRegex(ContractError, "reviewer_inactive"):
            self.decision(self.signed_approval())

    def test_participant_cannot_approve_own_action(self):
        policy = deepcopy(self.policy)
        policy["reviewer_keys"][0]["participant_id"] = "human-actor"
        with self.assertRaisesRegex(ContractError, "reviewer_not_independent"):
            self.decision(self.signed_approval(policy, reviewer_id="human-actor"), policy=policy)
