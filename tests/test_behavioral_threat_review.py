"""Replay synthetic findings through the existing application threat model."""
from copy import deepcopy
import json
from pathlib import Path
import unittest

import yaml

from defense.behavioral_threat_review import review
from defense.discovery import asset_id
from defense.engine import ContractError, digest
from scripts.behavioral_engine import load_detector, load_events, run

ROOT = Path(__file__).resolve().parents[1]
AT = "2026-12-25T12:00:30Z"
SOURCE = "synthetic-application-audit"
DETECTOR = "behavioral/detectors/application/service_action_class_rarity/detector.yaml"


def read(name):
    return json.loads((ROOT / "defense" / name).read_text(encoding="utf-8"))


class BehavioralThreatReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.detector = load_detector(DETECTOR)
        cls.catalog = yaml.safe_load((ROOT / "catalog/detections.yaml").read_text(encoding="utf-8"))
        record = next(entry for entry in cls.catalog["detections"] if entry["path"] == DETECTOR)
        fixtures = ROOT / "tests/behavioral/categorical"
        training = load_events(fixtures / "service-action-class-rarity-training.jsonl")
        evaluation = load_events(fixtures / "service-action-class-rarity-positive.jsonl")
        for row in evaluation:
            row["@timestamp"] = row["@timestamp"].replace("T12:00:", "T11:45:")
        cls.findings = run(cls.detector, training, evaluation)
        bundle = read("discovery_examples/current.json")
        claims = read("context_examples/claims.json")
        cls.target = next(batch["observations"][0]["asset"] for batch in bundle["batches"]
                          if batch["slice"]["kind"] == "workload")
        cls.inputs = (bundle, read("discovery_examples/profile.json"), read("application_examples/policy.json"),
                      read("application_examples/claims.json"), read("context_examples/policy.json"), claims)
        cls.policy = {"record_type": "behavioral_threat_policy", "contract_version": "1.0",
                      "tenant_id": bundle["tenant_id"], "graph_id": claims["graph_id"],
                      "policy_id": "synthetic-behavior-policy", "source_binding_id": SOURCE,
                      "catalog_detection_id": record["id"], "detector_digest": digest(cls.detector),
                      "entity_field": "entity_id", "max_age_seconds": 300,
                      "signals": ["categorical_novelty", "categorical_rarity"],
                      "templates": ["asset-audit"],
                      "mappings": [{"entity": "synthetic-entity-1", "asset": cls.target}]}

    def result(self, **overrides):
        return review(*self.inputs, **(dict(detector=self.detector, catalog=self.catalog,
                      policy=self.policy, source_binding=SOURCE, findings=self.findings,
                      evaluated_at=AT) | overrides))

    def test_exact_asset_application_and_template_links(self):
        result = self.result()
        self.assertEqual(result, self.result())
        self.assertEqual(len(result["findings"]), 2)
        for row in result["findings"]:
            self.assertEqual(row["status"], "scenario_review")
            self.assertEqual(row["asset_id"], asset_id(self.target))
            self.assertIsNotNone(row["application_id"])
            self.assertEqual(row["scenario_ids"], [
                "threat-" + digest([self.policy["tenant_id"], "asset-audit",
                                    {"asset_id": asset_id(self.target)}])])
            self.assertTrue(row["review_required"])
        self.assertFalse(result["compromise_established"])
        self.assertFalse(result["closure_verified"])
        self.assertFalse(result["live_authorization"])
        self.assertNotIn("synthetic-entity-1", json.dumps(result))

    def test_unmapped_stale_and_unmatched_findings_stay_visible(self):
        for changed, status in (({"mappings": []}, "unresolved_entity"),
                                ({"max_age_seconds": 10}, "stale_finding"),
                                ({"templates": ["repository-change-integrity"]}, "no_applicable_scenario")):
            with self.subTest(status=status):
                result = self.result(policy=self.policy | changed)
                self.assertEqual({row["status"] for row in result["findings"]}, {status})
                self.assertTrue(all(not row["scenario_ids"] for row in result["findings"]))
        self.assertEqual(self.result(findings=[])["findings"], [])

    def test_policy_source_graph_catalog_and_tenant_binding_fail_closed(self):
        for key in ("tenant_id", "graph_id", "source_binding_id", "catalog_detection_id", "detector_digest"):
            with self.subTest(field=key), self.assertRaises(ContractError):
                self.result(policy=self.policy | {key: "unexpected"})
        policy = deepcopy(self.policy)
        policy["mappings"][0]["asset"]["tenant_id"] = "other-tenant"
        with self.assertRaises(ContractError):
            self.result(policy=policy)

    def test_signal_window_and_duplicate_fail_closed(self):
        item = deepcopy(self.findings[0])
        item["signal"] = "unapproved-signal"
        with self.assertRaisesRegex(ContractError, "signal"):
            self.result(findings=[item])
        item = deepcopy(self.findings[0])
        item["window"]["end"] = "2026-12-25T12:01:00Z"
        with self.assertRaisesRegex(ContractError, "window"):
            self.result(findings=[item])
        with self.assertRaisesRegex(ContractError, "duplicate"):
            self.result(findings=self.findings + self.findings[:1])
