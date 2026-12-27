"""Synthetic held-out comparison and local approval-gated snapshot transitions."""
from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from defense.behavioral_learning_registry import BehavioralLearningRegistry, pointer
from defense.engine import ContractError, digest
from scripts.behavioral_baseline_store import BaselineStore, fit
from scripts.behavioral_engine import load_detector
from scripts.evaluate_behavioral_candidates import evaluate, main as evaluate_cli
from scripts.run_behavioral_learning_registry import main as registry_cli

SCOPE = {"tenant_id": "fixture-tenant", "source_binding_id": "fixture-source"}
KEY = bytes(range(32))
DETECTOR = "behavioral/detectors/database/database_query_class_rarity/detector.yaml"
AT = "2026-12-25T12:30:05Z"
APPROVED_AT = "2026-12-25T12:30:10Z"
COMMIT_AT = "2026-12-25T12:30:15Z"
EXPIRES_AT = "2026-12-25T12:31:00Z"


def events(prefix, timestamp, features):
    return [{"@timestamp": timestamp, "event": {"id": f"{prefix}-{i}"},
             "behavior": {"domain": "database",
                          "entity": {"id": "synthetic-principal", "type": "database_principal"},
                          "feature": {"name": feature, "type": "query_class"}}}
            for i, feature in enumerate(features)]


class GovernedSnapshotLearningTests(unittest.TestCase):
    def setUp(self):
        self.detector = load_detector(DETECTOR)
        self.champion = fit(self.detector, events("old", "2026-12-01T12:00:00Z", ["read"] * 30),
                            SCOPE, "old-training", KEY)
        self.candidate = fit(self.detector, events("new", "2026-12-02T12:00:00Z",
                                                  ["read"] * 24 + ["approved_export"] * 6),
                             SCOPE, "candidate-training", KEY)
        self.policy = {"record_type": "behavioral_learning_policy", "contract_version": "1.0",
                       "scope": SCOPE, "policy_id": "fixture-policy", "curator_id": "fixture-curator",
                       "reviewer_ids": ["fixture-label-reviewer"], "minimum_per_class": 1,
                       "max_false_positives": 0, "max_false_negatives": 0}
        self.governance = {"contract_version": "1.0", "scope": SCOPE, "builder_id": "fixture-builder",
                           "reviewer_ids": ["fixture-promotion-reviewer"], "max_review_age_seconds": 120}
        self.holdout = {"record_type": "behavioral_holdout", "contract_version": "1.0",
                        "scope": SCOPE, "dataset_id": "fixture-holdout", "curator_id": "fixture-curator",
                        "cases": [
                            {"case_id": "fixture-benign", "reviewer_id": "fixture-label-reviewer",
                             "label": "benign", "start": "2026-12-25T12:00:00Z",
                             "end": "2026-12-25T12:15:00Z",
                             "events": events("benign", "2026-12-25T12:04:00Z", ["approved_export"] * 2)},
                            {"case_id": "fixture-threat", "reviewer_id": "fixture-label-reviewer",
                             "label": "threat", "start": "2026-12-25T12:15:00Z",
                             "end": "2026-12-25T12:30:00Z",
                             "events": events("threat", "2026-12-25T12:17:00Z", ["new_schema_change"] * 2)},
                        ]}
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.database = root / "baselines.sqlite"
        self.store = BaselineStore(self.database, SCOPE, KEY)
        self.addCleanup(self.store.db.close)
        self.store.put(self.champion)
        self.store.put(self.candidate)
        self.path = root / "registry.sqlite"

    def report(self, holdout=None, candidate=None):
        return evaluate(self.detector, self.champion, candidate or self.candidate,
                        holdout or self.holdout, self.policy, SCOPE, KEY, AT)

    def registry(self):
        return BehavioralLearningRegistry.initialize(self.path, self.store, self.detector,
                                                     self.champion["snapshot_id"], self.policy,
                                                     self.governance, AT)

    def approval(self, view, kind="promote", target=None):
        state = view["state"]
        target = target or (self.candidate if kind == "promote" else self.champion)
        return {"contract_version": "1.0", "kind": kind, "approval_id": "fixture-" + kind,
                "reviewer_id": "fixture-promotion-reviewer", "decision": "approve", "scope": SCOPE,
                "generation": state["generation"], "anchor": view["anchor"],
                "from_digest": digest(state["active"]), "to_digest": digest(pointer(target)),
                "report_digest": digest(self.report(candidate=target)) if kind == "promote" else None,
                "issued_at": APPROVED_AT, "expires_at": EXPIRES_AT,
                "reason": "reviewed_candidate" if kind == "promote" else "degraded_metrics"}

    def promote(self, registry, approval, **changes):
        args = dict(store=self.store, detector=self.detector, candidate_id=self.candidate["snapshot_id"],
                    holdout=self.holdout, policy=self.policy, evaluated_at=AT, approval=approval, at=COMMIT_AT)
        return registry.promote(**(args | changes))

    def test_evaluation_reuses_immutable_replay_and_requires_review(self):
        report = self.report()
        self.assertEqual(report["status"], "candidate_ready_for_review")
        self.assertEqual(report["metrics"]["champion"], {"tp": 1, "tn": 0, "fp": 1, "fn": 0})
        self.assertEqual(report["metrics"]["candidate"], {"tp": 1, "tn": 1, "fp": 0, "fn": 0})
        self.assertFalse(report["live_authorization"])
        self.assertEqual(report["promotion"], "not_performed")

    def test_temporal_scope_reused_ids_and_unreviewed_cases_rejected(self):
        for change in (
            lambda h: h["cases"][1].update(reviewer_id="fixture-curator"),
            lambda h: h["cases"][1]["events"][0]["event"].update(id="benign-0"),
            lambda h: h["cases"][1].update(start="2026-12-25T12:14:00Z"),
            lambda h: h["cases"][1].update(end="2026-12-25T12:29:00Z"),
            lambda h: h.update(dataset_id=self.candidate["dataset_id"]),
        ):
            with self.subTest(change=change):
                holdout = deepcopy(self.holdout)
                change(holdout)
                with self.assertRaises(ValueError):
                    self.report(holdout=holdout)

    def test_exact_approved_transition_then_separate_rollback(self):
        registry = self.registry()
        initial = registry.inspect()
        approval = self.approval(initial)
        updated = self.promote(registry, approval)
        self.assertEqual(updated["state"]["active"], pointer(self.candidate))
        self.assertEqual(updated["state"]["generation"], 1)
        self.assertEqual(self.store.get(self.candidate["snapshot_id"]), self.candidate)
        with self.assertRaises(ContractError):
            self.promote(registry, approval)
        rollback = self.approval(updated, kind="rollback")
        result = registry.rollback(self.store, rollback, "2026-12-25T12:30:20Z")
        self.assertEqual(result["state"]["active"], pointer(self.champion))
        self.assertEqual(result["state"]["generation"], 2)
        self.assertEqual(registry.inspect(initial["anchor"]), result)

    def test_wrong_approval_and_changed_policy_leave_journal_unchanged(self):
        registry = self.registry()
        initial = registry.inspect()
        approval = self.approval(initial)
        for change in ({"anchor": "0" * 64}, {"reviewer_id": "fixture-label-reviewer"},
                       {"report_digest": "0" * 64}, {"expires_at": COMMIT_AT}):
            with self.subTest(change=change), self.assertRaises(ContractError):
                self.promote(registry, approval | change)
        with self.assertRaises(ContractError):
            self.promote(registry, approval, policy=self.policy | {"minimum_per_class": 2})
        self.assertEqual(registry.inspect(), initial)

    def test_candidate_that_misses_a_labeled_threat_is_blocked(self):
        regressed = fit(self.detector, events("regression", "2026-12-03T12:00:00Z",
                                              ["read"] * 20 + ["approved_export"] * 5 + ["new_schema_change"] * 5),
                        SCOPE, "regression-training", KEY)
        report = self.report(candidate=regressed)
        self.assertEqual(report["status"], "review_required")
        self.assertIn("false_negative_regression", report["review_reasons"])
        self.store.put(regressed)
        registry = self.registry()
        initial = registry.inspect()
        with self.assertRaisesRegex(ContractError, "learning_gate"):
            self.promote(registry, self.approval(initial, target=regressed),
                         candidate_id=regressed["snapshot_id"])
        self.assertEqual(registry.inspect(), initial)

    def test_cli_recomputes_evaluation_before_promotion(self):
        self.registry()
        registry = BehavioralLearningRegistry(self.path)
        root = self.path.parent
        for name, data in (("holdout", self.holdout), ("policy", self.policy),
                           ("approval", self.approval(registry.inspect()))):
            (root / f"{name}.json").write_text(json.dumps(data), encoding="utf-8")
        common = ["--database", str(self.database), "--detector", DETECTOR,
                  "--tenant", SCOPE["tenant_id"], "--source-binding", SCOPE["source_binding_id"],
                  "--candidate", self.candidate["snapshot_id"],
                  "--holdout", str(root / "holdout.json"), "--policy", str(root / "policy.json")]
        report = StringIO()
        result = StringIO()
        with patch.dict(os.environ, {"WARDLATTICE_BASELINE_KEY": KEY.hex()}):
            with redirect_stdout(report):
                self.assertEqual(evaluate_cli(common + ["--champion", self.champion["snapshot_id"], "--at", AT]), 0)
            self.assertEqual(json.loads(report.getvalue()), self.report())
            with redirect_stdout(result):
                self.assertEqual(registry_cli(["--registry", str(self.path), "promote"] + common
                                               + ["--approval", str(root / "approval.json"),
                                                  "--evaluated-at", AT, "--at", COMMIT_AT]), 0)
        self.assertEqual(json.loads(result.getvalue())["state"]["active"], pointer(self.candidate))

    def test_previous_holdout_cannot_be_reused_after_rollback(self):
        registry = self.registry()
        promoted = self.promote(registry, self.approval(registry.inspect()))
        rolled_back = registry.rollback(self.store, self.approval(promoted, kind="rollback"),
                                        "2026-12-25T12:30:20Z")
        later_snapshot = fit(self.detector, events("later", "2026-12-03T12:00:00Z",
                                                  ["read"] * 23 + ["approved_export"] * 7),
                             SCOPE, "later-training", KEY)
        self.store.put(later_snapshot)
        approval = self.approval(rolled_back, target=later_snapshot) | {
            "approval_id": "fixture-new-promotion", "issued_at": "2026-12-25T12:30:21Z"}
        with self.assertRaisesRegex(ContractError, "holdout_reuse"):
            self.promote(registry, approval, candidate_id=later_snapshot["snapshot_id"],
                         at="2026-12-25T12:30:25Z")
        self.assertEqual(registry.inspect(), rolled_back)
