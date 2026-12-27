"""Offline provider package minimization and signed acknowledgement binding."""
from base64 import b64encode
import json
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from defense.engine import ContractError, digest
from defense.mdr_provider_exchange import acknowledge, prepare, PURPOSE
from defense.signed_approval import MDR_RECEIPT_DOMAIN, signing_message

TENANT = "internal-tenant"
CASE = "internal-case"
ISSUED = "2026-12-26T12:00:01Z"
AT = "2026-12-26T12:00:50Z"
EXPIRATION = "2026-12-26T12:02:00Z"


class MdrProviderExchangeTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.graph = {"tenant_id": TENANT, "case_id": CASE, "case_anchor": "a" * 64, "case_revision": 4,
                      "evidence_graph_digest": "b" * 64, "evaluated_at": "2026-12-26T12:00:00Z",
                      "nodes": [{"kind": "case", "status": "triaged"}, {"kind": "hypothesis", "id": "internal-model"},
                                {"kind": "source_alert", "raw": "internal-evidence"}]}
        self.policy = {"record_type": "mdr_exchange_policy", "contract_version": "1.0",
                       "mode": "offline_fixture", "tenant_id": TENANT, "policy_id": "fixture-policy",
                       "max_package_seconds": 300,
                       "providers": [{"provider_id": "fixture-provider", "key_id": "fixture-key",
                                      "public_key": b64encode(self.key.public_key().public_bytes_raw()).decode("ascii")}]}
        self.request = {"tenant_id": TENANT, "case_id": CASE, "case_anchor": self.graph["case_anchor"],
                        "provider_id": "fixture-provider", "handoff_id": "handoff-" + "1" * 32,
                        "issued_at": ISSUED, "expires_at": EXPIRATION}

    def package(self, request=None, policy=None):
        with patch("defense.mdr_provider_exchange.evidence_graph", return_value=self.graph):
            return prepare(None, CASE, (), policy or self.policy, request or self.request, AT)

    def receipt(self, prepared, **changes):
        package = prepared["provider_package"]
        payload = {"record_type": "mdr_review_receipt", "contract_version": "1.0", "audience": PURPOSE,
                   "provider_id": "fixture-provider", "handoff_id": package["handoff_id"],
                   "package_digest": digest(package), "received_at": "2026-12-26T12:00:20Z",
                   "outcome": "acknowledged", "reason": "review_queued", **changes}
        signature = self.key.sign(signing_message(MDR_RECEIPT_DOMAIN, payload))
        return {"key_id": "fixture-key", "payload": payload, "signature": b64encode(signature).decode("ascii")}

    def verify(self, prepared, receipt, at=AT):
        with patch("defense.mdr_provider_exchange.evidence_graph", return_value=self.graph):
            return acknowledge(None, CASE, (), self.policy, self.request, prepared, receipt, at)

    def test_package_discloses_only_counts_and_opaque_id(self):
        prepared = self.package()
        output = json.dumps(prepared["provider_package"])
        for token in (TENANT, CASE, self.graph["case_anchor"], self.graph["evidence_graph_digest"], "internal-evidence"):
            self.assertNotIn(token, output)
        self.assertEqual(prepared["provider_package"]["summary"]["source_alert_count"], 1)
        self.assertEqual(prepared["internal_binding"]["case_id"], CASE)
        self.assertEqual(prepared, self.package())

    def test_exact_signed_receipt_verifies_without_auth_grant(self):
        prepared = self.package()
        result = self.verify(prepared, self.receipt(prepared))
        self.assertEqual(result["outcome"], "acknowledged")
        self.assertEqual(result["case_id"], CASE)
        self.assertFalse(result["live_authorization"])

    def test_invalid_scope_receipt_reason_time_and_case_revision_rejected(self):
        prepared = self.package()
        for changes in ({"provider_id": "another-provider"}, {"package_digest": "0" * 64},
                        {"outcome": "declined"}, {"received_at": "2026-12-26T12:01:00Z"}):
            with self.subTest(changes=changes), self.assertRaises(ContractError):
                self.verify(prepared, self.receipt(prepared, **changes))
        with self.assertRaisesRegex(ContractError, "expired"):
            self.verify(prepared, self.receipt(prepared), at=EXPIRATION)
        self.graph["case_anchor"] = "c" * 64
        with self.assertRaisesRegex(ContractError, "case_binding"):
            self.verify(prepared, self.receipt(prepared))

    def test_unknown_provider_live_mode_and_pii_handle_fail_closed(self):
        with self.assertRaisesRegex(ContractError, "not_configured"):
            self.package(self.request | {"provider_id": "unknown-provider"})
        with self.assertRaisesRegex(ContractError, "scope"):
            self.package(policy=self.policy | {"mode": "live"})
        with self.assertRaisesRegex(ContractError, "opaque"):
            self.package(self.request | {"handoff_id": CASE})

    def test_same_handle_cannot_bind_receipt_to_another_case_anchor(self):
        original = self.package()
        self.graph["case_anchor"] = "c" * 64
        changed = self.package(self.request | {"case_anchor": self.graph["case_anchor"]})
        self.assertNotEqual(original["provider_package"]["case_binding_digest"],
                            changed["provider_package"]["case_binding_digest"])
        with patch("defense.mdr_provider_exchange.evidence_graph", return_value=self.graph):
            with self.assertRaisesRegex(ContractError, "receipt_binding_mismatch"):
                acknowledge(None, CASE, (), self.policy, self.request | {"case_anchor": self.graph["case_anchor"]},
                            changed, self.receipt(original), AT)
