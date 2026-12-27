"""Read-only incident evidence graph with scoped provenance and event ordering."""
from defense.discovery import require
from defense.engine import digest, timestamp
from defense.incident_cases import RELEASE_IMPACT_KIND
from defense.incident_triage import triage

MAX_NODES = 8192
MAX_EDGES = 16384


def _graph(case, brief):
    nodes, edges, events = {}, {}, []

    def node(kind, key, fields):
        node_id = kind + "-" + digest(key)
        row = {"node_id": node_id, "kind": kind, **fields}
        require(node_id in nodes or len(nodes) < MAX_NODES, "incident_evidence_node_limit")
        require(node_id not in nodes or nodes[node_id] == row, "incident_evidence_node_conflict")
        nodes[node_id] = row
        return node_id

    def edge(source, relation, target):
        key = (source, relation, target)
        require(key in edges or len(edges) < MAX_EDGES, "incident_evidence_edge_limit")
        edges[key] = {"from_node_id": source, "relationship": relation, "to_node_id": target}

    tenant = brief["tenant_id"]
    cid = node("case", [tenant, brief["case_id"]], {"case_id": brief["case_id"],
                                                   "revision": brief["case_revision"],
                                                   "status": brief["case_status"]})
    asset = node("asset", [tenant, brief["asset_id"]], {"asset_id": brief["asset_id"]})
    correlation = node("correlation", [tenant, brief["correlation_id"]],
                       {"correlation_id": brief["correlation_id"],
                        "plan_digest": brief["correlation_plan_digest"]})
    edge(cid, "created_from_correlation", correlation)
    edge(correlation, "bound_to_asset", asset)
    if brief["application_id"] is not None:
        app = node("application", [tenant, brief["application_id"]], {"application_id": brief["application_id"]})
        edge(asset, "reported_application_member", app)
    for scenario_id in brief["scenario_ids"]:
        hypothesis = node("hypothesis", [tenant, scenario_id], {"scenario_id": scenario_id,
                                                               "model_digest": brief["threat_model_digest"]})
        edge(asset, "modeled_hypothesis", hypothesis)

    for alert in brief["source_alerts"]:
        alert_node = node("source_alert", [tenant, alert["source_binding_id"], alert["alert_id"]],
                          dict(alert))
        evidence = node("evidence", alert["evidence_digest"], {"digest": alert["evidence_digest"]})
        edge(alert_node, "references_evidence", evidence)
        edge(alert_node, "supports_correlation", correlation)
        events.append({"at": alert["observed_at"], "kind": "source_observation", "node_id": alert_node})

    previous = None
    for event in case["history"]:
        request = event["request"]
        revision = 1 if event["kind"] == "create" else request["expected_revision"] + 1
        audit = node("case_event", [tenant, brief["case_id"], event["event_digest"]],
                     {"record_digest": event["event_digest"], "event_kind": event["kind"],
                      "request_id": request["request_id"], "actor_id": request["actor_id"],
                      "revision": revision, "at": request["at"]})
        edge(cid, "journal_event", audit)
        if previous is not None:
            edge(audit, "previous_journal_event", previous)
        previous = audit
        events.append({"at": request["at"], "kind": "case_journal", "node_id": audit, "revision": revision})
        if event["kind"] == "handoff":
            reference = node("evidence", request["verification_digest"], {"digest": request["verification_digest"]})
            edge(audit, "references_handoff_verification", reference)
        for ref in request["evidence"]:
            if ref["kind"] == "alert" and ref["digest"] == brief["correlation_id"]:
                edge(audit, "references_correlation", correlation)
            elif event["kind"] == RELEASE_IMPACT_KIND:
                release = node("release_impact_report", [tenant, ref["digest"]],
                               {"digest": ref["digest"], "owner_id": request["owner_id"],
                                "application_id": request["application_id"], "workload_id": request["workload_id"],
                                "environment": request["environment"], "causation_established": False})
                edge(audit, "recorded_release_impact_reference", release)
                edge(release, "reviewed_for_workload", asset)
            else:
                evidence = node("evidence", ref["digest"], {"digest": ref["digest"]})
                edge(audit, "recorded_" + ref["kind"] + "_reference", evidence)

    event_order = {"source_observation": 0, "case_journal": 1}
    timeline = sorted(events, key=lambda event: (timestamp(event["at"]), event_order[event["kind"]],
                                                  event.get("revision", 0), event["node_id"]))
    result = {"record_type": "incident_evidence_graph", "contract_version": "1.0",
              "tenant_id": tenant, "case_id": brief["case_id"], "case_revision": brief["case_revision"],
              "case_anchor": brief["case_anchor"], "evaluated_at": brief["evaluated_at"],
              "discovery_graph_id": brief["graph_id"], "triage_review_digest": brief["review_digest"],
              "nodes": [nodes[key] for key in sorted(nodes)], "edges": [edges[key] for key in sorted(edges)],
              "timeline": timeline, "live_authorization": False}
    return {**result, "evidence_graph_digest": digest(result)}


def evidence_graph(cases, case_id, *triage_inputs, **triage_options):
    """Rebuild the same triage inputs before joining case and alert provenance."""
    brief = triage(cases, case_id, *triage_inputs, **triage_options)
    case = cases.inspect(case_id)
    require(case["anchor"] == brief["case_anchor"], "incident_evidence_case_changed")
    return _graph(case, brief)
