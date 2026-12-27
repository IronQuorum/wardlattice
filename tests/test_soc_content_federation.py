from base64 import b64encode
from hashlib import sha256
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from defense.engine import ContractError, digest
from defense.signed_approval import DETECTION_PACKAGE_DOMAIN, signing_message
from defense.soc_content_federation import verify_package

NOW = "2026-12-27T12:00:30Z"


class FederationTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.policy = {"tenant_id": "tenant-a", "publisher_id": "publisher-a", "package_id": "rules-a",
                       "key_id": "key-a", "public_key": b64encode(self.key.public_key().public_bytes_raw()).decode(),
                       "max_age_seconds": 300}
        self.artifacts = {"example.yml": b"title: Synthetic example\n"}
        self.manifest = {"record_type": "detection_package", "contract_version": "1.0",
                         "policy_digest": digest(self.policy), "revision": 2,
                         "issued_at": "2026-12-27T12:00:00Z", "expires_at": "2026-12-27T12:02:00Z",
                         "artifacts": [{"filename": "example.yml", "kind": "sigma_rule",
                                        "sha256": sha256(self.artifacts["example.yml"]).hexdigest()}]}

    def signed(self, **changes):
        payload = self.manifest | changes
        signature = self.key.sign(signing_message(DETECTION_PACKAGE_DOMAIN, payload))
        return {"key_id": "key-a", "payload": payload, "signature": b64encode(signature).decode()}

    def test_exact_trusted_package(self):
        result = verify_package(self.policy, self.signed(), self.artifacts, 1, NOW)
        self.assertEqual(result["artifact_count"], 1)
        self.assertFalse(result["promotion_authorized"])

    def test_tampering_rollback_and_paths_deny(self):
        path = self.manifest["artifacts"][0] | {"filename": "../example.yml"}
        for envelope, files, revision in (
            (self.signed(), {"example.yml": b"changed"}, 1),
            (self.signed(), self.artifacts, 2),
            (self.signed(artifacts=[path]), {"../example.yml": b"anything"}, 1),
            (self.signed() | {"payload": self.manifest | {"revision": 3}}, self.artifacts, 1),
        ):
            with self.subTest(envelope=envelope, revision=revision), self.assertRaises(ContractError):
                verify_package(self.policy, envelope, files, revision, NOW)
