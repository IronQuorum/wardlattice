from base64 import b64encode
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from defense.engine import ContractError, digest
from defense.signed_approval import MDR_ASSURANCE_DOMAIN, signing_message
from defense.soc_provider_assurance import CONTROLS, review_provider

ISSUED = "2026-12-27T12:00:00Z"
AT = "2026-12-27T12:00:30Z"
EXPIRY = "2026-12-27T12:01:00Z"


class ProviderAssuranceTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        provider_key = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
        self.exchange = {"record_type": "mdr_exchange_policy", "contract_version": "1.0", "mode": "offline_fixture",
                         "tenant_id": "tenant-a", "policy_id": "fixture", "max_package_seconds": 30,
                         "providers": [{"provider_id": "mdr", "key_id": "provider-key",
                                        "public_key": b64encode(provider_key).decode()}]}
        self.policy = {"tenant_id": "tenant-a", "provider_id": "mdr", "reviewer_id": "auditor", "key_id": "audit-key",
                       "public_key": b64encode(self.key.public_key().public_bytes_raw()).decode(),
                       "max_age_seconds": 900, "exchange_policy_digest": digest(self.exchange)}

    def signed(self, controls):
        payload = {"record_type": "mdr_control_assessment", "contract_version": "1.0", "policy_digest": digest(self.policy),
                   "issued_at": ISSUED, "expires_at": EXPIRY,
                   "controls": [{"control": name, "outcome": outcome, "evidence_digest": "a" * 64, "observed_at": ISSUED}
                                for name, outcome in controls.items()]}
        return {"key_id": "audit-key", "payload": payload,
                "signature": b64encode(self.key.sign(signing_message(MDR_ASSURANCE_DOMAIN, payload))).decode()}

    def test_complete_controls_and_missing_controls(self):
        signed = self.signed(dict.fromkeys(CONTROLS, "pass"))
        result = review_provider(self.exchange, self.policy, signed, AT)
        self.assertEqual(result["gaps"], {})
        self.assertFalse(result["live_authorization"])
        partial = review_provider(self.exchange, self.policy, self.signed({"retention": "fail"}), AT)
        self.assertEqual(partial["gaps"]["retention"], "failed")
        self.assertEqual(partial["gaps"]["tenant_isolation"], "missing")

    def test_non_independent_and_expired_assessments_deny(self):
        with self.assertRaisesRegex(ContractError, "independence_failed"):
            review_provider(self.exchange, self.policy | {"reviewer_id": "mdr"}, self.signed({}), AT)
        with self.assertRaisesRegex(ContractError, "stale"):
            review_provider(self.exchange, self.policy, self.signed({}), EXPIRY)
