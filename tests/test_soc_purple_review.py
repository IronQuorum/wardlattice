import json
from pathlib import Path
import unittest
from unittest.mock import patch

import yaml

from defense.threat_model import model
from scripts.build_synthetic_risk_case import synthetic_case

from defense.continuous_risk import CASE_FIELDS
from defense.engine import ContractError, digest
from defense.soc_purple_review import correlate_fixture

AT = "2026-12-27T12:00:00Z"


class PurpleFixtureTests(unittest.TestCase):
    def setUp(self):
        self.case = dict.fromkeys(CASE_FIELDS.split(), {})
        self.catalog = {"detections": [{"id": "rule-a", "lifecycle": "experimental",
                                        "testing": {"positive": ["positive"], "negative": ["negative"]}}]}
        self.rule = {"id": "rule-a", "detection": {"selector": {"record.kind": "fixture"}, "condition": "selector"}}
        self.event = {"record": {"kind": "fixture"}}
        self.coordination = {"record_type": "soc_fixture_coordination_review", "tenant_id": "tenant-a",
                             "case_id": "case-a", "case_anchor": "f" * 64, "live_authorization": False,
                             "threat_model_digest": "a" * 64, "checked_at": AT,
                             "steps": [{"step_id": "step-a", "scenario_id": "scenario-a", "status": "reviewed",
                                        "report_digest": "b" * 64}]}
        self.coordination["review_digest"] = digest(self.coordination)
        self.signals = [{"asset_id": "asset-a", "signal_id": "signal-a", "status": "usable_observed",
                         "review_required": False}]
        self.coverage = {"tenant_id": "tenant-a", "threat_model_digest": "a" * 64, "evaluated_at": AT, "assurance_digest": "d" * 64,
                         "results": [{"scenario": {"scenario_id": "scenario-a"}, "signals": self.signals,
                                      "detections": [{"asset_id": "asset-a", "detection_id": "rule-a", "status": "prerequisites_observed"}]}]}
        self.enterContext(patch("defense.soc_purple_review.evaluate", return_value=self.coverage))
        self.plan = {"record_type": "soc_purple_fixture_plan", "contract_version": "1.0", "mode": "synthetic_fixture",
                     "coordination_digest": digest(self.coordination), "case_inputs_digest": digest(self.case),
                     "catalog_digest": digest(self.catalog), "step_id": "step-a", "asset_id": "asset-a",
                     "signal_id": "signal-a", "rule_id": "rule-a", "rule_digest": digest(self.rule),
                     "fixture_id": "positive", "event_digest": digest(self.event)}

    def review(self):
        return correlate_fixture(self.case, self.catalog, self.coordination, self.plan, self.rule, self.event)

    def test_replay_matches_and_remains_synthetic(self):
        result = self.review()
        self.assertEqual(result["status"], "linked_fixture_evidence")
        self.assertTrue(result["observed_match"])
        self.assertFalse(result["live_authorization"])

    def test_coverage_gap_and_replay_failure_remain_reviewable(self):
        self.plan["fixture_id"] = "negative"
        self.signals[0]["review_required"] = True
        result = self.review()
        self.assertEqual(result["review_reasons"], ["signal_evidence_incomplete", "fixture_replay_expectation_failed"])
        self.event["record"]["kind"] = "modified"
        with self.assertRaisesRegex(ContractError, "plan_binding_mismatch"):
            self.review()


class PurpleFixtureIntegrationTests(unittest.TestCase):
    def test_real_threat_coverage_mapping_and_local_replay(self):
        root = Path(__file__).resolve().parents[1]
        catalog = yaml.safe_load((root / "catalog/detections.yaml").read_text(encoding="utf-8"))
        rule_id = "8d1b92e8-d94f-45c1-b18d-f4b2a7f58008"
        entry = next(row for row in catalog["detections"] if row["id"] == rule_id)
        rule = yaml.safe_load((root / entry["path"]).read_text(encoding="utf-8"))
        event = json.loads((root / "tests/fixtures/detection-pack/ai-high-risk-tool-positive.json").read_text(encoding="utf-8"))
        case = synthetic_case()
        threats = model(case["bundle"], case["discovery_profile"], case["context_policy"], case["context_claims"],
                        case["evaluated_at"])
        binding = next(row for row in case["control_policy"]["detection_bindings"] if row["detection_id"] == rule_id)
        coordination = {"record_type": "soc_fixture_coordination_review", "tenant_id": threats["tenant_id"],
                        "case_id": "synthetic-case", "case_anchor": "f" * 64, "live_authorization": False,
                        "threat_model_digest": digest(threats), "checked_at": case["evaluated_at"],
                        "steps": [{"step_id": "fixture", "scenario_id": binding["scenario_id"], "status": "reviewed",
                                   "report_digest": "b" * 64}]}
        coordination["review_digest"] = digest(coordination)
        plan = {"record_type": "soc_purple_fixture_plan", "contract_version": "1.0", "mode": "synthetic_fixture",
                "coordination_digest": digest(coordination), "case_inputs_digest": digest(case),
                "catalog_digest": digest(catalog), "step_id": "fixture", "asset_id": binding["asset_id"],
                "signal_id": "ai_tool_activity", "rule_id": rule_id, "rule_digest": digest(rule),
                "fixture_id": "ai-high-risk-tool-positive", "event_digest": digest(event)}
        report = correlate_fixture(case, catalog, coordination, plan, rule, event)
        self.assertIs(report["observed_match"], True)
        self.assertEqual(report["review_reasons"], ["detection_mapping_requires_review", "signal_evidence_incomplete"])
