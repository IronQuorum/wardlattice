"""Check scoped semantic paths through the real signed release walkthrough."""

import unittest

from defense.engine import digest, load_json
from defense.release_ontology import VOCABULARY, _gap_paths
from scripts.run_synthetic_release_review import run_synthetic_release_review


class ReleaseOntologyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reviews = run_synthetic_release_review(include_ontology=True)

    def test_missing_audit_receipt_explains_which_detection_needs_review(self):
        result = self.reviews["release"]
        graph, impact = result["ontology"], result["release_impact"]
        self.assertEqual(graph["release_review_digest"], impact["review_digest"])
        self.assertEqual(graph["vocabulary_digest"], digest(load_json(VOCABULARY)))
        self.assertEqual(graph["ontology_digest"], digest({
            name: value for name, value in graph.items() if name != "ontology_digest"
        }))
        self.assertFalse(graph["causation_established"])
        self.assertFalse(graph["live_authorization"])

        nodes = {node["id"]: node for node in graph["nodes"]}
        edges = {edge["id"]: edge for edge in graph["edges"]}
        vocabulary = load_json(VOCABULARY)["relation_types"]
        for edge in edges.values():
            typed = vocabulary[edge["relation"]]
            self.assertEqual(nodes[edge["subject"]]["kind"], typed["from"])
            self.assertEqual(nodes[edge["object"]]["kind"], typed["to"])

        self.assertEqual(len(graph["gap_paths"]), 1)
        gap = graph["gap_paths"][0]
        self.assertEqual(gap["signal_id"], "workload_audit")
        old = nodes[gap["before_observation"]]["attributes"]
        new = nodes[gap["after_observation"]]["attributes"]
        self.assertEqual(old["expectation_id"], new["expectation_id"])
        self.assertEqual(old["delivery"], "usable_observed")
        self.assertEqual(new["delivery"], "no_delivery_evidence")
        self.assertEqual(len(gap["review_detections"]), 1)
        linked = gap["review_detections"][0]
        link = edges[linked["dependency_edge"]]
        self.assertEqual(link["relation"], "requires_signal")
        self.assertEqual(link["subject"], linked["detection_observation"])
        self.assertEqual(link["object"], gap["signal_node"])
        self.assertEqual(link["evidence"]["digest"], impact["windows"]["after"]["report_digest"])
        self.assertEqual({row["kind"] for row in link["attributes"]["prerequisites"]},
                         {"event_family", "required_field"})
        detection = nodes[linked["detection_observation"]]["attributes"]
        self.assertEqual(detection["detection_id"], linked["detection_id"])
        self.assertEqual(detection["runtime_detection_status"], "not_tested")

    def test_conflicting_lineage_withholds_paths_and_rollback_uses_immutable_artifact(self):
        conflict = self.reviews["conflicting_observation"]["ontology"]
        self.assertEqual(conflict["comparison_status"], "review_required")
        self.assertEqual(conflict["gap_paths"], [])
        self.assertEqual(conflict["review_gaps"], [{"window": "after", "reason": "lineage_conflicting"}])
        conflict_artifacts = [edge for edge in conflict["edges"] if edge["relation"] == "observed_artifact"]
        self.assertEqual([edge["evidence"]["window"] for edge in conflict_artifacts], ["before"])

        release = self.reviews["release"]["ontology"]
        rollback = self.reviews["rollback"]["ontology"]
        self.assertEqual(rollback["gap_paths"], [])
        original = next(edge["object"] for edge in release["edges"]
                        if edge["relation"] == "observed_artifact" and edge["evidence"]["window"] == "before")
        restored = next(edge["object"] for edge in rollback["edges"]
                        if edge["relation"] == "observed_artifact" and edge["evidence"]["window"] == "after")
        self.assertEqual(original, restored)

    def test_replaced_expectation_and_changed_signal_do_not_become_delivery_gaps(self):
        before = {"old": {"signal": "signal-a", "delivery": "usable_observed"}}
        after = {"new": {"signal": "signal-a", "delivery": "no_delivery_evidence"}}
        self.assertEqual(_gap_paths(before, after, {}), [])
        after = {"old": {"signal": "signal-b", "delivery": "no_delivery_evidence"}}
        self.assertEqual(_gap_paths(before, after, {}), [])


if __name__ == "__main__":
    unittest.main()
