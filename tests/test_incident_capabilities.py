"""Verify local case capability contracts using ephemeral signer keys."""
from base64 import b64encode
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from defense.engine import ContractError, digest
from defense.incident_autonomy import decide
from defense.incident_capabilities import AUDIENCE, verify_use
from defense.incident_cases import IncidentCases
from defense.incident_participants import ParticipantRegistry
from defense.signed_approval import CASE_ACTION_APPROVAL_DOMAIN, CASE_CAPABILITY_DOMAIN, CASE_IDENTITY_DOMAIN, signing_message

TENANT = "fixture-tenant"
ISSUER = "https://broker.example.invalid/"
INITIAL = "2026-12-26T12:00:00Z"
ISSUED = "2026-12-26T12:00:01Z"
CHECKED = "2026-12-26T12:00:10Z"
AUTH_END = "2026-12-26T12:00:30Z"
GRANT_END = "2026-12-26T12:02:00Z"


def sign(key, key_id, domain, payload):
    signature = key.sign(signing_message(domain, payload))
    return {"key_id": key_id, "payload": payload, "signature": b64encode(signature).decode("ascii")}


class IncidentCapabilityTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.cases = IncidentCases.initialize(root / "cases.sqlite", TENANT)
        self.cases.create({"tenant_id": TENANT, "case_id": "case-1", "request_id": "case-create",
                           "actor_id": "human-1", "at": INITIAL, "severity": "medium",
                           "summary": "Synthetic capability check", "evidence": []})
        self.participants = ParticipantRegistry.initialize(root / "participants.sqlite", TENANT)
        for pid, kind, owner in (("human-1", "human", None), ("agent-1", "agent", "human-1")):
            self.participants.register({"tenant_id": TENANT, "participant_id": pid, "kind": kind,
                                        "issuer": ISSUER, "subject": "subject-" + pid, "owner_id": owner,
                                        "managed_by": "admin", "at": INITIAL})
        self.broker = Ed25519PrivateKey.generate()
        self.authority = Ed25519PrivateKey.generate()
        self.policy = {"record_type": "incident_capability_policy", "contract_version": "1.0",
                       "tenant_id": TENANT, "policy_id": "fixture-capability-policy",
                       "max_assertion_age_seconds": 60,
                       "identity_keys": [{"key_id": "broker", "issuer": ISSUER, "kind": "agent",
                                          "public_key": b64encode(self.broker.public_key().public_bytes_raw()).decode("ascii")}],
                       "capability_keys": [{"key_id": "authority", "authority_id": "case-policy-admin",
                                            "kind": "agent", "capabilities": ["case.read", "case.review.recommend"],
                                            "public_key": b64encode(self.authority.public_key().public_bytes_raw()).decode("ascii")}]}
        self.request = {"tenant_id": TENANT, "case_id": "case-1", "case_revision": 1, "request_id": "review-1",
                        "capability": "case.read", "payload_digest": digest({"case_id": "case-1"})}
        self.claim = {"record_type": "incident_capability_grant", "contract_version": "1.0", "tenant_id": TENANT,
                      "audience": AUDIENCE, "grant_id": "grant-1", "policy_digest": digest(self.policy),
                      "participant_id": "agent-1", "participant_revision": 1, "owner_revision": 1,
                      "kind": "agent", "case_id": "case-1", "capabilities": ["case.read"],
                      "issued_at": ISSUED, "expires_at": GRANT_END}

    def tokens(self, request=None, claim=None, **actor_changes):
        request = request or self.request
        grant = sign(self.authority, "authority", CASE_CAPABILITY_DOMAIN, claim or self.claim)
        actor = {"record_type": "incident_identity_assertion", "contract_version": "1.0", "tenant_id": TENANT,
                 "issuer": ISSUER, "subject": "subject-agent-1", "kind": "agent", "audience": AUDIENCE,
                 "request_digest": digest(request), "grant_digest": digest(grant),
                 "issued_at": ISSUED, "expires_at": AUTH_END, **actor_changes}
        return sign(self.broker, "broker", CASE_IDENTITY_DOMAIN, actor), grant

    def verify(self, auth=None, grant=None, request=None, policy=None, at=CHECKED):
        if auth is None:
            auth, grant = self.tokens(request)
        return verify_use(self.participants, self.cases, policy or self.policy,
                          request or self.request, auth, grant, at)

    def test_exact_capability_verification_has_no_case_side_effect(self):
        before = self.cases.inspect("case-1")
        receipt = self.verify()
        self.assertEqual(receipt["decision"], "scope_verified")
        self.assertEqual(receipt["participant_id"], "agent-1")
        self.assertFalse(receipt["live_authorization"])
        self.assertEqual(self.cases.inspect("case-1"), before)

    def test_tampered_request_wrong_audience_or_expiry_rejected(self):
        auth, grant = self.tokens()
        for change in ({"case_id": "different-case"}, {"capability": "case.transition"},
                       {"payload_digest": "0" * 64}, {"request_id": "other-request"}):
            with self.subTest(change=change), self.assertRaisesRegex(ContractError, "identity_binding"):
                self.verify(auth, grant, self.request | change)
        auth["signature"] = b64encode(bytes(64)).decode("ascii")
        with self.assertRaisesRegex(ContractError, "signature"):
            self.verify(auth, grant)
        with self.assertRaisesRegex(ContractError, "expired"):
            self.verify(at=AUTH_END)
        with self.assertRaisesRegex(ContractError, "identity_binding"):
            self.verify(*self.tokens(audience="other-service"))

    def test_revoked_or_changed_participant_wrong_case_revision_denied(self):
        auth, grant = self.tokens()
        self.cases.transition({"tenant_id": TENANT, "case_id": "case-1", "request_id": "triage",
                               "expected_revision": 1, "status": "triaged", "actor_id": "human-1",
                               "at": ISSUED, "rationale": "Synthetic triage", "evidence": []})
        with self.assertRaisesRegex(ContractError, "case_revision"):
            self.verify(auth, grant)
        self.participants.set_status({"tenant_id": TENANT, "participant_id": "human-1",
                                      "expected_revision": 1, "status": "suspended", "managed_by": "admin",
                                      "at": ISSUED})
        with self.assertRaisesRegex(ContractError, "not_active"):
            self.verify(auth, grant)

    def test_independent_keys_and_agent_ceiling_are_enforced(self):
        policy = deepcopy(self.policy)
        policy["capability_keys"][0]["public_key"] = policy["identity_keys"][0]["public_key"]
        with self.assertRaisesRegex(ContractError, "key_not_independent"):
            self.verify(policy=policy)
        policy = deepcopy(self.policy)
        policy["capability_keys"][0]["capabilities"] = ["case.transition"]
        with self.assertRaisesRegex(ContractError, "capabilities_not_allowed"):
            self.verify(policy=policy)
        request = self.request | {"capability": "case.review.recommend"}
        with self.assertRaisesRegex(ContractError, "not_granted"):
            self.verify(*self.tokens(request), request=request)

    def test_grant_binds_participant_revision_and_policy(self):
        for change in ({"participant_revision": 2}, {"owner_revision": True},
                       {"policy_digest": "a" * 64}, {"case_id": "another-case"},
                       {"participant_id": "human-1"}):
            with self.subTest(change=change), self.assertRaisesRegex(ContractError, "grant_binding"):
                self.verify(*self.tokens(claim=self.claim | change))

    def test_human_transition_scope_verifies_without_mutating_case(self):
        self.policy["identity_keys"][0]["kind"] = "human"
        self.policy["capability_keys"][0].update(kind="human", capabilities=["case.transition"])
        request = self.request | {"capability": "case.transition"}
        claim = self.claim | {"kind": "human", "participant_id": "human-1",
                              "owner_revision": None, "capabilities": ["case.transition"],
                              "policy_digest": digest(self.policy)}
        tokens = self.tokens(request, claim, kind="human", subject="subject-human-1")
        result = self.verify(*tokens, request=request)
        self.assertEqual(result["participant_id"], "human-1")
        self.assertEqual(result["capability"], "case.transition")
        self.assertEqual(self.cases.inspect("case-1")["state"]["revision"], 1)

    def test_full_autonomy_decision_requires_a_distinct_human_reviewer_key(self):
        reviewer = Ed25519PrivateKey.generate()
        self.participants.register({"tenant_id": TENANT, "participant_id": "human-reviewer", "kind": "human",
                                    "issuer": ISSUER, "subject": "subject-reviewer", "owner_id": None,
                                    "managed_by": "admin", "at": INITIAL})
        autonomy = {"record_type": "incident_autonomy_policy", "contract_version": "1.0", "tenant_id": TENANT,
                    "policy_id": "fixture-autonomy", "capability_policy_digest": digest(self.policy),
                    "max_approval_seconds": 120,
                    "rules": [{"kind": "agent", "capability": "case.read", "mode": "requires_approval"}],
                    "reviewer_keys": [{"key_id": "reviewer", "participant_id": "human-reviewer",
                                       "public_key": b64encode(reviewer.public_key().public_bytes_raw()).decode("ascii"),
                                       "capabilities": ["case.read"]}]}
        auth, grant = self.tokens()
        result = decide(self.participants, self.cases, self.policy, autonomy, self.request, auth, grant, CHECKED)
        self.assertEqual(result["decision"], "approval_required")
        approval = {"record_type": "incident_action_approval", "contract_version": "1.0", "tenant_id": TENANT,
                    "approval_id": "reviewer-approval", "policy_digest": digest(autonomy),
                    "request_digest": digest(self.request), "grant_digest": digest(grant),
                    "reviewer_id": "human-reviewer", "reviewer_revision": 1, "decision": "approve",
                    "issued_at": ISSUED, "expires_at": AUTH_END}
        signed = sign(reviewer, "reviewer", CASE_ACTION_APPROVAL_DOMAIN, approval)
        result = decide(self.participants, self.cases, self.policy, autonomy, self.request, auth, grant, CHECKED, signed)
        self.assertEqual(result["decision"], "approved_local_review")
        self.assertFalse(result["live_authorization"])
