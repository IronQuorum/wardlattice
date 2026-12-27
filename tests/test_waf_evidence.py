from copy import deepcopy
import unittest

from defense.ai_gateway_evidence import review_gateway_signals
from defense.engine import ContractError, digest, timestamp
from defense.waf_evidence import compare_waf_policy, correlate_gateway, project_aws_waf
import test_ai_gateway_evidence as fixture

AT = fixture.AT
ACL = "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/fixture-acl/12345678-1234-1234-1234-123456789abc"


class WAFEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.policy = {"record_type": "waf_evidence_policy", "contract_version": "1.0", "tenant_id": "tenant-a",
                       "policy_id": "fixture-edge", "web_acl_arn": ACL, "http_source_name": "ALB",
                       "http_source_id": "fixture-alb", "max_age_seconds": 60, "routes": [
                           {"method": "POST", "path": "/assistant", "route_id": "assistant",
                            "application_id": "asset-" + "a" * 64, "environment": "staging"}]}
        self.row = {"webaclId": ACL, "httpSourceName": "ALB", "httpSourceId": "fixture-alb",
                    "timestamp": int(timestamp(AT).timestamp() * 1000), "action": "ALLOW",
                    "terminatingRuleId": "Default_Action", "nonTerminatingMatchingRules": [
                        {"ruleId": "counted-rule", "action": "COUNT", "ruleMatchDetails": ["fixture-secret"]}],
                    "ruleGroupList": [{"nonTerminatingMatchingRules": [{"ruleId": "managed-label-rule",
                                                                        "action": "CAPTCHA"}]}],
                    "labels": [{"name": "awswaf:fixture:label"}],
                    "httpRequest": {"requestId": "waf-1", "httpMethod": "POST", "uri": "/assistant",
                                    "clientIp": "192.0.2.1", "args": "fixture-secret",
                                    "headers": [{"name": "Authorization", "value": "fixture-secret"}]}}
        self.batch = {"record_type": "aws_waf_log_export", "contract_version": "1.0", "tenant_id": "tenant-a",
                      "policy_digest": digest(self.policy), "records": [self.row]}

    def test_preserves_allow_count_and_challenge_semantics_without_payloads(self):
        blocker = deepcopy(self.row) | {"action": "BLOCK", "terminatingRuleId": "rule-block"}
        blocker["httpRequest"]["requestId"] = "waf-2"
        self.batch["records"] += [blocker]
        report = project_aws_waf(self.policy, self.batch, AT)
        allowed, blocked = report["events"]
        self.assertEqual([allowed["action"], blocked["action"]], ["ALLOW", "BLOCK"])
        self.assertEqual({s["action"] for s in allowed["matched_rules"]}, {"COUNT", "CAPTCHA"})
        self.assertNotIn("fixture-secret", str(report))
        self.assertNotIn("192.0.2.1", str(report))
        self.assertFalse(blocked["mitigation_effectiveness_established"])
        with self.assertRaisesRegex(ContractError, "scope_mismatch"):
            project_aws_waf(self.policy, self.batch | {"tenant_id": "other"}, AT)

    def test_links_gateway_observation_with_explicit_evidence(self):
        source = fixture.AIGatewayEvidenceTests()
        source.setUp()
        gateway = review_gateway_signals(source.policy, source.batch, AT)
        waf = project_aws_waf(self.policy, self.batch, AT)
        plan = [{"waf_evidence_digest": waf["events"][0]["evidence_digest"], "gateway_request_id": "req-1",
                 "evidence_id": "trusted-correlation"}]
        result = correlate_gateway(waf, gateway, plan, 5)
        self.assertEqual(result["links"][0]["status"], "linked_observations")
        self.assertFalse(result["links"][0]["causation_established"])
        plan[0]["gateway_request_id"] = "request-unknown"
        self.assertEqual(correlate_gateway(waf, gateway, plan, 5)["links"][0]["status"], "unresolved")

    def test_policy_comparison_checks_acl_and_unchanged_revision_identity(self):
        baseline = {"record_type": "waf_policy_snapshot", "contract_version": "1.0", "tenant_id": "tenant-a",
                    "web_acl_arn": ACL, "observed_at": "2026-12-25T12:00:00Z", "revision_id": "revision-1",
                    "rules": [{"rule_id": "fixture-rule", "priority": 1, "action": "COUNT",
                               "statement_digest": "a" * 64}]}
        changed = deepcopy(baseline) | {"observed_at": AT, "revision_id": "revision-2"}
        changed["rules"][0]["action"] = "BLOCK"
        result = compare_waf_policy(self.policy, baseline, changed)
        self.assertEqual(result["changes"][0]["after"]["action"], "BLOCK")
        self.assertFalse(result["live_authorization"])
        with self.assertRaisesRegex(ContractError, "revision_content_conflict"):
            compare_waf_policy(self.policy, baseline, changed | {"revision_id": "revision-1"})
