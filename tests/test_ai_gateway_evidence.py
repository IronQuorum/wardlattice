import unittest

from defense.ai_gateway_evidence import review_gateway_signals
from defense.engine import ContractError

AT = "2026-12-25T12:00:30Z"


class AIGatewayEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.policy = {"record_type": "ai_gateway_observation_policy", "contract_version": "1.0",
                       "tenant_id": "tenant-a", "policy_id": "gateway-observe", "max_age_seconds": 30,
                       "minimum_independent_groups": 2,
                       "routes": [{"gateway_id": "gw", "route_id": "assistant", "adapter": "envoy_access_log_v1",
                                   "application_id": "asset-" + "a" * 64, "environment": "staging"}],
                       "signal_sources": [
                           {"source_id": "model-policy", "independence_group": "model", "gateway_id": "gw",
                            "kinds": ["prompt_boundary_alert"]},
                           {"source_id": "tool-policy", "independence_group": "runtime", "gateway_id": "gw",
                            "kinds": ["tool_policy_denial"]}]}
        self.event = {"request_id": "req-1", "route_id": "assistant", "observed_at": AT, "signals": [
            {"source_id": "model-policy", "kind": "prompt_boundary_alert", "evidence_digest": "a" * 64,
             "observed_at": AT},
            {"source_id": "tool-policy", "kind": "tool_policy_denial", "evidence_digest": "b" * 64,
             "observed_at": AT}]}
        self.batch = {"record_type": "ai_gateway_observations", "contract_version": "1.0", "tenant_id": "tenant-a",
                      "adapter": "envoy_access_log_v1", "gateway_id": "gw", "observations": [self.event]}

    def test_equivalent_adapters_share_one_corroboration_contract(self):
        first = review_gateway_signals(self.policy, self.batch, AT)["observations"][0]
        self.assertEqual(first["status"], "corroborated_ai_policy_signal")
        self.assertFalse(first["attack_attribution_established"])
        adapter = "spring_gateway_review_v1"
        self.policy["routes"][0]["adapter"] = adapter
        report = review_gateway_signals(self.policy, self.batch | {"adapter": adapter}, AT)
        self.assertEqual(report["observations"][0], first)
        self.assertFalse(report["live_authorization"])

    def test_unknown_and_stale_evidence_cannot_be_corroborated(self):
        self.event["signals"][1]["source_id"] = "unconfigured"
        result = review_gateway_signals(self.policy, self.batch, AT)["observations"][0]
        self.assertEqual(result["status"], "signal_review_required")
        self.assertEqual(result["omitted_signal_reasons"], {"signal_outside_policy": 1})
        result = review_gateway_signals(self.policy, self.batch, "2026-12-25T12:01:30Z")["observations"][0]
        self.assertEqual(result["status"], "stale_observation")
        with self.assertRaisesRegex(ContractError, "scope_mismatch"):
            review_gateway_signals(self.policy, self.batch | {"tenant_id": "other"}, AT)

    def test_duplicate_independent_evidence_and_payloads_are_rejected(self):
        self.event["signals"][1]["evidence_digest"] = "a" * 64
        with self.assertRaisesRegex(ContractError, "duplicate_ai_gateway_evidence"):
            review_gateway_signals(self.policy, self.batch, AT)
        self.event["body"] = "fixture bytes"
        with self.assertRaisesRegex(ContractError, "invalid_ai_gateway_observation"):
            review_gateway_signals(self.policy, self.batch, AT)
