import unittest
from unittest.mock import Mock

from defense.engine import ContractError
from defense.soc_model_routing import route_model


class SocModelRoutingTests(unittest.TestCase):
    def setUp(self):
        self.cases = Mock(tenant_id="tenant-a")
        self.cases.inspect.return_value = {"anchor": "a" * 64}
        self.request = {"tenant_id": "tenant-a", "case_id": "case-1", "case_anchor": "a" * 64,
                        "task": "summarize_triage", "classification": "restricted", "region": "us-west"}
        self.policy = {"record_type": "soc_model_policy", "contract_version": "1.0", "tenant_id": "tenant-a",
                       "policy_id": "model-policy", "routes": [
                           {"route_id": rid, "provider": "fixture", "model": "review-model", "region": "us-west",
                            "tasks": ["summarize_triage"], "classifications": ["restricted", "public"],
                            "priority": order, "exposure": exposure, "retention": "none"}
                           for rid, order, exposure in (("remote", 0, "remote"), ("local-a", 1, "local"),
                                                        ("local-b", 2, "local"))]}

    def test_restricted_route_and_fallback_are_both_local(self):
        result = route_model(self.cases, self.policy, self.request)
        self.assertEqual(result["selected"]["route_id"], "local-a")
        self.assertEqual([r["route_id"] for r in result["eligible_fallbacks"]], ["local-b"])
        self.assertFalse(result["live_authorization"])

    def test_public_selection_and_explicit_missing_route(self):
        public = route_model(self.cases, self.policy, self.request | {"classification": "public"})
        self.assertEqual(public["selected"]["route_id"], "remote")
        missing = route_model(self.cases, self.policy, self.request | {"region": "eu"})
        self.assertEqual(missing["decision"], "no_eligible_route")
        self.assertIsNone(missing["selected"])

    def test_request_anchor_and_policy_tenant_are_enforced(self):
        with self.assertRaisesRegex(ContractError, "anchor"):
            route_model(self.cases, self.policy, self.request | {"case_anchor": "0" * 64})
        with self.assertRaisesRegex(ContractError, "scope"):
            route_model(self.cases, self.policy | {"tenant_id": "tenant-b"}, self.request)
