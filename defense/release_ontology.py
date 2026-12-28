"""Project typed, evidence-bound release review paths from committed scoped windows."""

from collections import defaultdict
from pathlib import Path

from defense.discovery import require
from defense.engine import digest, load_json


VOCABULARY = Path(__file__).with_name("ontology") / "release-review.v1.json"
MAX_NODES = 4096
MAX_EDGES = 8192


class _ReleaseGraph:
    def __init__(self, vocabulary, scope_digest):
        self.vocabulary = vocabulary
        self.identity_scope = [vocabulary["ontology_id"], vocabulary["version"], scope_digest]
        self.nodes = {}
        self.edges = {}

    def node(self, kind, key, **attributes):
        require(kind in self.vocabulary["entity_types"], "unknown_release_ontology_entity")
        node_id = digest([self.identity_scope, kind, key])
        record = {"id": node_id, "kind": kind, "attributes": attributes}
        if node_id in self.nodes:
            require(self.nodes[node_id] == record, "release_ontology_entity_conflict")
        else:
            require(len(self.nodes) < MAX_NODES, "release_ontology_node_limit")
            self.nodes[node_id] = record
        return node_id

    def edge(self, relation, subject, target, evidence, **attributes):
        endpoint_types = self.vocabulary["relation_types"][relation]
        require(self.nodes[subject]["kind"] == endpoint_types["from"]
                and self.nodes[target]["kind"] == endpoint_types["to"], "invalid_release_ontology_relation")
        edge_id = digest([self.identity_scope, relation, subject, target, evidence["window"]])
        require(edge_id not in self.edges and len(self.edges) < MAX_EDGES, "release_ontology_relation_conflict_or_limit")
        self.edges[edge_id] = {
            "id": edge_id, "relation": relation, "subject": subject, "object": target,
            "evidence": evidence, "attributes": attributes,
        }
        return edge_id


def _mapped_signals(prerequisites):
    by_signal = defaultdict(list)
    for row in prerequisites:
        if row["kind"] == "event_family":
            signal_id = row["signal_id"]
        else:
            signal_id = (row["mapping"] or {}).get("signal_id")
        if signal_id is not None:
            by_signal[signal_id].append(
                {"kind": row["kind"], "name": row["name"], "status": row["status"]}
            )
    return by_signal


def _project_window(graph, review, side, snapshot, application, workload):
    window = review["windows"][side]
    lineage = window["lineage"]
    window_id = graph.node(
        "review_window", [window["report_digest"], lineage["review_digest"]],
        cycle_id=window["cycle_id"], release_id=lineage["release_id"], as_of=window["as_of"],
        graph_id=window["graph_id"], report_digest=window["report_digest"],
        lineage_review_digest=lineage["review_digest"], lineage_status=lineage["status"],
    )
    graph.edge("reviews_workload", window_id, workload,
               {"window": side, "kind": "release_policy_scope", "digest": review["scope_digest"]})
    if lineage["status"] == "confirmed":
        artifact_digest = lineage["lineage"]["artifact_digest"]
        artifact = graph.node("artifact", artifact_digest, artifact_digest=artifact_digest)
        graph.edge("observed_artifact", window_id, artifact,
                   {"window": side, "kind": "verified_lineage_review", "digest": lineage["review_digest"]})

    observations = {}
    dependencies = defaultdict(list)
    if snapshot is None:
        return observations, dependencies
    evidence = {"window": side, "kind": "committed_orchestration_report", "digest": window["report_digest"]}
    graph.edge("member_of", workload, application, evidence)
    for expectation_id, record in sorted(snapshot["telemetry"].items()):
        signal_id = record["signal_id"]
        signal = graph.node("telemetry_signal", signal_id, signal_id=signal_id)
        observation = graph.node("signal_observation", [window_id, expectation_id],
                                 expectation_id=expectation_id, **record)
        graph.edge("records_signal_observation", window_id, observation, evidence)
        graph.edge("describes_signal", observation, signal, evidence)
        observations[expectation_id] = {"observation": observation, "signal": signal, **record}

    for detection_id, record in sorted(snapshot["detections"].items()):
        detection = graph.node(
            "detection_observation", [window_id, detection_id],
            detection_id=detection_id, status=record["status"],
            runtime_detection_status=record["runtime_detection_status"],
            deployment_status=record["deployment_status"], review_reasons=record["review_reasons"],
        )
        graph.edge("records_detection_observation", window_id, detection, evidence)
        for signal_id, prerequisites in sorted(_mapped_signals(record["prerequisites"]).items()):
            signal = graph.node("telemetry_signal", signal_id, signal_id=signal_id)
            dependency = graph.edge("requires_signal", detection, signal, evidence, prerequisites=prerequisites)
            dependencies[signal].append({
                "detection_id": detection_id, "detection_observation": detection, "dependency_edge": dependency,
            })
    return observations, dependencies


def _gap_paths(before, after, dependencies):
    paths = []
    for expectation_id in sorted(before.keys() & after.keys()):
        prior, current = before[expectation_id], after[expectation_id]
        if (prior["signal"] == current["signal"] and prior["delivery"] == "usable_observed"
                and current["delivery"] != "usable_observed"):
            paths.append({
                "expectation_id": expectation_id, "signal_id": current["signal_id"],
                "signal_node": current["signal"], "before_observation": prior["observation"],
                "after_observation": current["observation"], "after_delivery": current["delivery"],
                "review_detections": dependencies.get(current["signal"], []),
            })
    return paths


def project_release_ontology(review, before, after):
    """Build semantic links over the same verified windows as the release impact review."""
    vocabulary = load_json(VOCABULARY)
    graph = _ReleaseGraph(vocabulary, review["scope_digest"])
    application = graph.node("application", review["application_id"], application_id=review["application_id"])
    workload = graph.node("workload", review["workload_id"],
                          workload_id=review["workload_id"], environment=review["environment"])
    old, _ = _project_window(graph, review, "before", before, application, workload)
    new, dependencies = _project_window(graph, review, "after", after, application, workload)
    comparable = not review["review_gaps"]
    result = {
        "record_type": "release_review_ontology", "contract_version": "1.0", "mode": "advisory",
        "ontology_id": vocabulary["ontology_id"], "ontology_version": vocabulary["version"],
        "vocabulary_digest": digest(vocabulary), "release_review_digest": review["review_digest"],
        "tenant_id": review["tenant_id"], "application_id": review["application_id"],
        "workload_id": review["workload_id"], "environment": review["environment"],
        "scope_digest": review["scope_digest"],
        "comparison_status": "comparable" if comparable else "review_required",
        "review_gaps": review["review_gaps"],
        "nodes": list(graph.nodes.values()), "edges": list(graph.edges.values()),
        "gap_paths": _gap_paths(old, new, dependencies) if comparable else [],
        "causation_established": False, "live_authorization": False,
    }
    return {**result, "ontology_digest": digest(result)}
