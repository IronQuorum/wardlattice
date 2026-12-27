import base64
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import yaml

from defense.ai_decoy import DecoyJournal, prepare_decoy_access
from defense.ai_gateway_evidence import review_gateway_signals
from defense.engine import ContractError
from defense.signed_approval import DECOY_ACCESS_DOMAIN, signing_message
import test_ai_gateway_evidence as fixture

NOW = fixture.AT


class DecoyTests(unittest.TestCase):
    def setUp(self):
        origin = fixture.AIGatewayEvidenceTests()
        origin.setUp()
        self.review = review_gateway_signals(origin.policy, origin.batch, NOW)
        self.key = Ed25519PrivateKey.generate()
        self.policy = {"record_type": "ai_decoy_policy", "contract_version": "1.0", "tenant_id": "tenant-a",
                       "policy_id": "fixture-policy", "gateway_id": "gw", "route_id": "assistant",
                       "application_id": "asset-" + "a" * 64, "environment": "staging", "decoy_id": "canary",
                       "enabled": True, "reviewer_id": "approver", "key_id": "decoy-key",
                       "public_key": base64.b64encode(self.key.public_key().public_bytes_raw()).decode(),
                       "max_ticket_seconds": 60, "max_per_minute": 3}

    def ticket(self, **changes):
        plan = prepare_decoy_access(self.policy, self.review, "req-1")
        payload = {**plan, "record_type": "ai_decoy_ticket", "contract_version": "1.0",
                   "reviewer_id": "approver", "approval_id": "one-ticket", "issued_at": NOW,
                   "expires_at": "2026-12-25T12:00:45Z", **changes}
        signature = self.key.sign(signing_message(DECOY_ACCESS_DOMAIN, payload))
        return {"key_id": "decoy-key", "payload": payload, "signature": base64.b64encode(signature).decode()}

    def test_bounded_static_response_replay_and_durable_stop(self):
        with TemporaryDirectory() as temp:
            path = Path(temp) / "decoy.sqlite"
            with DecoyJournal(path, self.policy) as canary:
                result = canary.redeem(self.ticket(), NOW)
                self.assertEqual(result["response"]["tools"], [])
                self.assertFalse(result["live_authorization"])
                with self.assertRaisesRegex(ContractError, "consumed"):
                    canary.redeem(self.ticket(), NOW)
                canary.stop()
            with DecoyJournal(path, self.policy) as canary:
                with self.assertRaisesRegex(ContractError, "stopped"):
                    canary.redeem(self.ticket(request_id="second", approval_id="second"), NOW)

    def test_scope_signature_and_expiry_fail_before_audit_write(self):
        with DecoyJournal(":memory:", self.policy) as canary:
            with self.assertRaisesRegex(ContractError, "outside_scope"):
                canary.redeem(self.ticket(tenant_id="other"), NOW)
            tampered = self.ticket()
            tampered["payload"]["request_id"] = "changed"
            with self.assertRaisesRegex(ContractError, "signature_invalid"):
                canary.redeem(tampered, NOW)
            with self.assertRaisesRegex(ContractError, "stale"):
                canary.redeem(self.ticket(), "2026-12-25T12:00:45Z")
            self.assertEqual(canary.db.execute("SELECT COUNT(*) FROM decoy_visits").fetchone()[0], 0)

    def test_decoy_manifest_denies_outbound_and_omits_identity_token(self):
        path = Path(__file__).resolve().parents[1] / "deploy/pilot/gateway/decoy/isolation.yaml"
        docs = list(yaml.safe_load_all(path.read_text()))
        net = next(r for r in docs if r["kind"] == "NetworkPolicy")
        deploy = next(r for r in docs if r["kind"] == "Deployment")
        self.assertEqual(net["spec"]["egress"], [])
        self.assertFalse(deploy["spec"]["template"]["spec"]["automountServiceAccountToken"])
