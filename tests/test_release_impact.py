"""Exercise the release impact join through the real orchestration store."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from defense.engine import ContractError
from defense.orchestration import OrchestrationStore
from defense.release_impact import review_release_impact
from scripts.run_synthetic_release_review import run_synthetic_release_review, synthetic_release_inputs


class ReleaseImpactTests(unittest.TestCase):
    def test_full_release_conflict_and_rollback_review(self):
        reviewed = run_synthetic_release_review()
        release = reviewed["release"]
        self.assertEqual(release["status"], "artifact_changed")
        self.assertFalse(release["causation_established"])
        self.assertFalse(release["closure_established"])
        signal = next(row for row in release["coverage_delta"]["telemetry"]["changes"]
                      if row["before"]["signal_id"] == "workload_audit")
        self.assertEqual(signal["before"]["delivery"], "usable_observed")
        self.assertNotEqual(signal["after"]["delivery"], "usable_observed")
        self.assertIn("argocd_application", {r["stream"] for r in release["application_change_context"]})
        conflict = reviewed["conflicting_observation"]
        self.assertEqual(conflict["status"], "review_required")
        self.assertEqual(conflict["review_gaps"], [{"window": "after", "reason": "lineage_conflicting"}])
        self.assertEqual(conflict["coverage_delta"], release["coverage_delta"])
        rollback = reviewed["rollback"]
        self.assertEqual(rollback["windows"]["after"]["lineage"]["lineage"]["artifact_digest"],
                         release["windows"]["before"]["lineage"]["lineage"]["artifact_digest"])
        self.assertNotEqual(rollback["windows"]["after"]["lineage"]["lineage"]["rollout_uid"],
                            release["windows"]["before"]["lineage"]["lineage"]["rollout_uid"])

    def test_store_read_only_and_deterministic_window_binding(self):
        config, catalog, policy, cycles, evidence, _ = synthetic_release_inputs()
        baseline, current = cycles[:2]
        cid = (baseline["cycle_id"], current["cycle_id"])
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "orchestration.sqlite"
            with OrchestrationStore(path, config, catalog) as store:
                for cycle in (baseline, current):
                    store.process(cycle, cycle["evaluated_at"])
            original = path.read_bytes()
            with OrchestrationStore(path, config, catalog, read_only=True) as store:
                first = review_release_impact(store, policy, *cid, *evidence[:2])
                self.assertEqual(first, review_release_impact(store, policy, *cid, *evidence[:2]))
                combined = review_release_impact(store, policy, *cid, *evidence[:2], include_ontology=True)
                self.assertEqual(combined["release_impact"], first)
                self.assertEqual(combined["ontology"]["release_review_digest"], first["review_digest"])
                with self.assertRaisesRegex(ContractError, "read_only"):
                    store.process(baseline, baseline["evaluated_at"])
                with self.assertRaisesRegex(ContractError, "not_ordered"):
                    review_release_impact(store, policy, *reversed(cid), *reversed(evidence[:2]))
                foreign = deepcopy(policy)
                foreign["scope"]["environment"] = "staging"
                with self.assertRaisesRegex(ContractError, "scope_mismatch"):
                    review_release_impact(store, foreign, *cid, *evidence[:2])
            self.assertEqual(path.read_bytes(), original)
