"""Evaluate bounded defensive hunt templates over existing offline telemetry references."""
from collections import Counter
import re

from defense.discovery import require
from defense.engine import digest, timestamp
from defense.incident_evidence_graph import evidence_graph
from defense.inventory_adapters import exact, identifier, sequence

FIELDS = {"event_category", "action", "outcome", "activity_class"}
MAX_TEMPLATES = 128
MAX_RECORDS = 4096
MAX_RESULTS = 1024


def _hex(value):
    require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value), "invalid_hunt_digest")
    return value


def _catalog(policy, tenant):
    exact(policy, "record_type contract_version tenant_id policy_id max_window_seconds templates",
          "invalid_incident_hunt_policy")
    require(policy["record_type"] == "incident_hunt_policy" and policy["contract_version"] == "1.0"
            and policy["tenant_id"] == tenant, "incident_hunt_policy_tenant_mismatch")
    identifier(policy["policy_id"])
    require(type(policy["max_window_seconds"]) is int and 1 <= policy["max_window_seconds"] <= 86400,
            "invalid_incident_hunt_window_limit")
    sequence(policy["templates"], MAX_TEMPLATES, "incident_hunt_template_limit")
    templates = {}
    for template in policy["templates"]:
        exact(template, "template_id source_binding_ids predicates max_results", "invalid_incident_hunt_template")
        tid = identifier(template["template_id"])
        sequence(template["source_binding_ids"], 128, "incident_hunt_source_limit")
        sources = {identifier(source) for source in template["source_binding_ids"]}
        require(tid not in templates and sources and len(sources) == len(template["source_binding_ids"])
                and type(template["max_results"]) is int and 1 <= template["max_results"] <= MAX_RESULTS,
                "invalid_incident_hunt_template")
        predicates = template["predicates"]
        require(isinstance(predicates, dict) and predicates and set(predicates) <= FIELDS,
                "invalid_incident_hunt_predicates")
        for values in predicates.values():
            sequence(values, 32, "incident_hunt_predicate_limit")
            require(values and len({identifier(value) for value in values}) == len(values),
                    "invalid_incident_hunt_predicates")
        templates[tid] = template, sources
    return templates


def hunt(cases, case_id, triage_inputs, policy, request, telemetry):
    """Recompute the investigation scope before matching an independently configured template."""
    graph = evidence_graph(cases, case_id, *triage_inputs)
    tenant = graph["tenant_id"]
    templates = _catalog(policy, tenant)
    exact(request, "tenant_id case_id case_anchor template_id window_start window_end",
          "invalid_incident_hunt_request")
    require(request["tenant_id"] == tenant and request["case_id"] == case_id
            and request["case_anchor"] == graph["case_anchor"], "incident_hunt_case_scope_mismatch")
    case = next(node for node in graph["nodes"] if node["kind"] == "case")
    require(case["status"] in ("open", "triaged", "investigating"), "incident_hunt_case_not_active")

    template_id = identifier(request["template_id"])
    require(template_id in templates, "incident_hunt_template_not_allowed")
    template, sources = templates[template_id]
    start, end = map(timestamp, (request["window_start"], request["window_end"]))
    require(start < end <= timestamp(graph["evaluated_at"])
            and (end - start).total_seconds() <= policy["max_window_seconds"], "invalid_incident_hunt_window")
    asset = next(node["asset_id"] for node in graph["nodes"] if node["kind"] == "asset")
    exact(telemetry, "record_type contract_version tenant_id graph_id records", "invalid_incident_hunt_telemetry")
    require(telemetry["record_type"] == "incident_hunt_telemetry" and telemetry["contract_version"] == "1.0"
            and telemetry["tenant_id"] == tenant and telemetry["graph_id"] == graph["discovery_graph_id"],
            "incident_hunt_telemetry_scope_mismatch")
    sequence(telemetry["records"], MAX_RECORDS, "incident_hunt_record_limit")

    matches, counts, seen = [], Counter(), {}
    for record in telemetry["records"]:
        exact(record, "record_id source_binding_id asset_id observed_at evidence_digest attributes",
              "invalid_incident_hunt_record")
        rid, source = identifier(record["record_id"]), identifier(record["source_binding_id"])
        require(source in sources and record["asset_id"] == asset, "incident_hunt_record_outside_scope")
        t = timestamp(record["observed_at"])
        require(start <= t < end, "incident_hunt_record_outside_window")
        evidence = _hex(record["evidence_digest"])
        attrs = record["attributes"]
        require(isinstance(attrs, dict) and set(attrs) <= FIELDS, "invalid_incident_hunt_attributes")
        for value in attrs.values():
            identifier(value)
        key = (source, rid)
        shape = digest(record)
        if key in seen:
            require(seen[key] == shape, "conflicting_incident_hunt_record")
            counts["duplicates"] += 1
            continue
        seen[key] = shape
        if set(template["predicates"]) - set(attrs):
            counts["insufficient_fields"] += 1
        elif all(attrs[field] in values for field, values in template["predicates"].items()):
            matches.append({"record_id": rid, "source_binding_id": source, "asset_id": asset,
                            "observed_at": record["observed_at"], "evidence_digest": evidence})
        else:
            counts["nonmatching"] += 1

    matches.sort(key=lambda item: (item["observed_at"], item["source_binding_id"], item["record_id"]))
    result = {"record_type": "incident_hunt_review", "contract_version": "1.0", "mode": "offline",
              "tenant_id": tenant, "case_id": case_id, "case_anchor": graph["case_anchor"],
              "asset_id": asset, "template_id": template_id, "policy_digest": digest(policy),
              "telemetry_digest": digest(telemetry), "evidence_graph_digest": graph["evidence_graph_digest"],
              "window_start": request["window_start"], "window_end": request["window_end"],
              "matches": matches[:template["max_results"]], "total_matches": len(matches),
              "truncated": len(matches) > template["max_results"], "records_skipped": dict(sorted(counts.items())),
              "source_coverage": "not_assessed", "live_authorization": False}
    return {**result, "hunt_digest": digest(result)}
