"""Test enterprise bearer scope, queue ownership and exact case links."""
import json
import time
import unittest

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt

from defense.engine import ContractError
from defense.pilot_review_queue import PilotReviewQueue, ReviewAccess, render_review_queue
from defense.release_case_review import attach_release_impact
from defense.release_impact import review_release_impact
from scripts.run_synthetic_release_case import NOW, synthetic_case_review

ISSUER = "https://identity.example.invalid/"
AUDIENCE = "wardlattice-pilot-api"


class PilotReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def access(self, plan):
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key()))
        key = {field: jwk[field] for field in ("kty", "n", "e")}
        key.update(kid="trusted-key", alg="RS256")
        return ReviewAccess({"record_type": "pilot_review_access", "contract_version": "1.0",
                             "tenant_id": plan["tenant_id"], "issuer": ISSUER, "audience": AUDIENCE,
                             "tenant_claim": "tid", "issuer_tenant": "test-issuer-tenant",
                             "scope_claim": "scp", "required_scope": "Wardlattice.Review", "max_token_seconds": 120,
                             "keys": [key], "people": [
                                 {"subject": "alice", "participant_id": "analyst-a", "role": "analyst",
                                  "applications": [plan["application_id"]]},
                                 {"subject": "bob", "participant_id": "lead-b", "role": "lead",
                                  "applications": [plan["application_id"]]},
                                 {"subject": "other", "participant_id": "other", "role": "analyst",
                                  "applications": ["asset-" + "f" * 64]},
                             ]})

    def token(self, subject="alice", **changes):
        now = int(time.time())
        return jwt.encode({"iss": ISSUER, "aud": AUDIENCE, "sub": subject, "iat": now - 5, "nbf": now - 5,
                           "exp": now + 60, "tid": "test-issuer-tenant", "scp": "Wardlattice.Review"} | changes,
                          self.key, "RS256", headers={"kid": "trusted-key"})

    def test_queue_keeps_application_scope_and_authorized_case_link(self):
        with synthetic_case_review() as inputs:
            cases, _, source, _, plan, *_ = inputs
            impact = review_release_impact(*source)
            fingerprint = impact["review_digest"]
            with PilotReviewQueue(":memory:", self.access(plan)) as queue:
                self.assertEqual(queue.register(impact)["status"], "registered")
                self.assertEqual(queue.register(impact)["status"], "already_registered")
                self.assertEqual(queue.list_items(self.token("other")), [])
                with self.assertRaisesRegex(ContractError, "assignment_denied"):
                    queue.assign(self.token(), fingerprint, "lead-b", 1, NOW)
                assignment = queue.assign(self.token(), fingerprint, "analyst-a", 1, NOW)
                self.assertEqual(assignment["revision"], 2)
                with self.assertRaisesRegex(ContractError, "revision_conflict"):
                    queue.assign(self.token("bob"), fingerprint, "lead-b", 1, NOW)
                recorded = attach_release_impact(*inputs, NOW)
                queue.link_case(cases, fingerprint, plan["case_id"], recorded["journal_anchor"])
                item = queue.list_items(self.token())[0]
                self.assertEqual(item["case_id"], plan["case_id"])
                self.assertEqual(item["owner"], "analyst-a")
                self.assertIn("Application reviews", render_review_queue([item]))
                self.assertIn("fixture", recorded["owner_id"])

    def test_reject_wrong_tenant_audience_scope_expiry_and_unknown_subject(self):
        access = self.access({"tenant_id": "tenant-a", "application_id": "asset-" + "a" * 64})
        for changes in ({"tid": "different"}, {"aud": "wrong-api"}, {"iss": "https://wrong.invalid/"},
                        {"exp": int(time.time()) - 1}, {"scp": "other"}, {"iat": True}, {"sub": "unknown"}):
            with self.subTest(changes=changes), self.assertRaises(ContractError):
                access.authenticate(self.token(**changes))
        self.assertEqual(access.authenticate(self.token())["participant_id"], "analyst-a")
