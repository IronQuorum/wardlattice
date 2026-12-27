from base64 import b64encode
import unittest
from unittest.mock import Mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from defense.engine import ContractError, digest
from defense.signed_approval import WORKLOAD_ISOLATION_DOMAIN, signing_message
from defense.soc_workload_isolation import CONTROLS, assess_isolation

ISSUED = "2026-12-27T12:00:00Z"
CHECKED = "2026-12-27T12:00:30Z"
EXPIRES = "2026-12-27T12:01:00Z"


class SocWorkloadTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.participants = Mock(tenant_id="tenant-a")
        self.participants.inspect.return_value = {"effective_status": "active",
                                                 "participant": {"kind": "agent", "owner_id": "owner",
                                                                 "revision": 2, "owner_revision": 1, "at": ISSUED}}
        self.cases = Mock(tenant_id="tenant-a")
        self.cases.inspect.return_value = {"anchor": "a" * 64, "state": {"updated_at": ISSUED}}
        self.policy = {"record_type": "soc_workload_policy", "contract_version": "1.0", "tenant_id": "tenant-a",
                       "policy_id": "runtime-policy", "attestor_id": "independent", "key_id": "key",
                       "public_key": b64encode(self.key.public_key().public_bytes_raw()).decode("ascii"),
                       "limits": {"cpu_millicores": 500, "memory_mib": 256, "timeout_seconds": 30}}
        self.request = {"tenant_id": "tenant-a", "case_id": "case-1", "case_anchor": "a" * 64,
                        "agent_id": "agent-1", "workload_id": "workload-1", "image_digest": "sha256:" + "f" * 64}

    def signed(self, **changes):
        payload = {"record_type": "soc_workload_isolation_evidence", "contract_version": "1.0",
                   "tenant_id": "tenant-a", "attestor_id": "independent", "policy_digest": digest(self.policy),
                   "request_digest": digest(self.request), "agent_revision": 2, "owner_revision": 1,
                   "controls": CONTROLS, "limits": self.policy["limits"], "issued_at": ISSUED,
                   "expires_at": EXPIRES, **changes}
        signature = self.key.sign(signing_message(WORKLOAD_ISOLATION_DOMAIN, payload))
        return {"key_id": "key", "payload": payload, "signature": b64encode(signature).decode("ascii")}

    def test_verified_evidence_has_no_runtime_authority(self):
        result = assess_isolation(self.participants, self.cases, self.policy, self.request, self.signed(), CHECKED)
        self.assertEqual(result["decision"], "isolation_evidence_verified")
        self.assertFalse(result["live_authorization"])

    def test_control_drift_scope_and_expiry_deny(self):
        for change in ({"controls": CONTROLS | {"network_egress": "allow"}},
                       {"limits": self.policy["limits"] | {"memory_mib": 999}},
                       {"request_digest": "0" * 64}, {"owner_revision": True}):
            with self.subTest(change=change), self.assertRaises(ContractError):
                assess_isolation(self.participants, self.cases, self.policy, self.request, self.signed(**change), CHECKED)
        with self.assertRaisesRegex(ContractError, "expired"):
            assess_isolation(self.participants, self.cases, self.policy, self.request, self.signed(), EXPIRES)
