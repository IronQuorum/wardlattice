"""Route scoped behavioral findings to exact existing threat hypotheses."""
from collections import defaultdict

from defense.application_context import review as application_context
from defense.discovery import asset_id, require, validate
from defense.engine import digest, timestamp
from defense.inventory_adapters import exact, identifier, sequence
from defense.threat_model import model
from scripts.behavioral_engine import timestamp as finding_timestamp
from scripts.behavioral_engine import validate_detector, validate_findings

MAX_FINDINGS = 4096
MAX_MAPPINGS = 4096
MAX_LINKS = 65536


def _identifiers(value, limit, reason):
    sequence(value, limit, reason)
    seen = {identifier(item) for item in value}
    require(seen and len(seen) == len(value), reason)
    return seen


def _policy(policy, tenant, graph_id, detector, catalog, source_binding):
    exact(policy, "record_type contract_version tenant_id graph_id policy_id source_binding_id "
          "catalog_detection_id detector_digest entity_field max_age_seconds signals templates mappings",
          "invalid_behavioral_threat_policy")
    require(policy["record_type"] == "behavioral_threat_policy" and policy["contract_version"] == "1.0"
            and policy["tenant_id"] == tenant and policy["graph_id"] == graph_id,
            "behavioral_threat_policy_graph_mismatch")
    identifier(policy["policy_id"])
    identifier(source_binding)
    require(policy["source_binding_id"] == source_binding, "behavioral_threat_source_mismatch")
    require(policy["detector_digest"] == digest(detector), "behavioral_threat_detector_mismatch")

    matching = [entry for entry in catalog["detections"]
                if entry.get("type") == "behavioral" and entry.get("detector_id") == detector["id"]]
    require(len(matching) == 1 and matching[0]["id"] == policy["catalog_detection_id"]
            and matching[0]["lifecycle"] == detector["status"],
            "behavioral_threat_catalog_mismatch")
    identifier(policy["entity_field"])
    require(type(policy["max_age_seconds"]) is int and 1 <= policy["max_age_seconds"] <= 604800,
            "behavioral_threat_invalid_age")
    signals = _identifiers(policy["signals"], 128, "behavioral_threat_invalid_signals")
    templates = _identifiers(policy["templates"], 128, "behavioral_threat_invalid_templates")

    sequence(policy["mappings"], MAX_MAPPINGS, "behavioral_threat_mapping_limit")
    mappings = {}
    for mapping in policy["mappings"]:
        exact(mapping, "entity asset", "behavioral_threat_invalid_mapping")
        entity = identifier(mapping["entity"], "native_id")
        validate("asset_key", mapping["asset"])
        require(entity not in mappings and mapping["asset"]["tenant_id"] == tenant,
                "behavioral_threat_mapping_mismatch")
        mappings[entity] = asset_id(mapping["asset"])
    return signals, templates, mappings


def review(bundle, discovery_profile, identity_policy, identity_claims,
           context_policy, context_claims, *, detector, catalog, policy, source_binding,
           findings, evaluated_at):
    """Recompute scope and return advisory links without updating the model."""
    now = timestamp(evaluated_at)
    sequence(findings, MAX_FINDINGS, "behavioral_threat_finding_limit")
    kind = validate_detector(detector)
    validate_findings(detector, kind, findings)

    ctx = application_context(bundle, discovery_profile, identity_policy, identity_claims,
                              context_policy, context_claims, evaluated_at)
    threat = model(bundle, discovery_profile, context_policy, context_claims, evaluated_at)
    tenant, graph_id = ctx["tenant_id"], ctx["graph_id"]
    require(threat["tenant_id"] == tenant and threat["graph_id"] == graph_id
            and threat["context_digest"] == digest(ctx["context_graph"]),
            "behavioral_threat_context_mismatch")
    signals, templates, mappings = _policy(policy, tenant, graph_id, detector, catalog, source_binding)

    nodes = {node["asset_id"]: node for node in ctx["context_graph"]["assets"]}
    membership = {asset: app["application_id"]
                  for app in ctx["applications"] if app["asset_status"] == "observed_current"
                  for asset in app["scoped_asset_ids"]}
    relevant = defaultdict(list)
    for scenario in threat["scenarios"]:
        subject = scenario["scope"].get("asset_id")
        if subject is not None and scenario["template_id"] in templates:
            relevant[subject].append(scenario["scenario_id"])

    seen = set()
    rows = []
    links = 0
    for finding in findings:
        reference = digest(finding)
        require(reference not in seen, "behavioral_threat_duplicate_finding")
        seen.add(reference)
        start, end = (finding_timestamp({"@timestamp": finding["window"][key]})
                      for key in ("start", "end"))
        require(start <= end <= now, "behavioral_threat_invalid_window")
        signal = finding["signal"]
        require(signal in signals, "behavioral_threat_signal_not_allowed")
        entity = finding["entity"].get(policy["entity_field"])
        node_id = mappings.get(entity)
        scenarios = []
        application_id = None
        if (now - end).total_seconds() > policy["max_age_seconds"]:
            status = "stale_finding"
        elif node_id not in nodes:
            status = "unresolved_entity"
        elif nodes[node_id]["asset_status"] != "observed_current":
            status = "asset_not_current"
        else:
            application_id = membership.get(node_id)
            scenarios = sorted(relevant.get(node_id, []))
            status = "scenario_review" if scenarios else "no_applicable_scenario"
        links += len(scenarios)
        require(links <= MAX_LINKS, "behavioral_threat_link_limit")
        rows.append({"finding_digest": reference, "signal": signal, "asset_id": node_id,
                     "application_id": application_id, "scenario_ids": scenarios,
                     "status": status, "review_required": True})
    result = {"record_type": "behavioral_threat_review", "contract_version": "1.0",
              "mode": "advisory", "tenant_id": tenant, "graph_id": graph_id,
              "evaluated_at": evaluated_at, "application_context_view_id": ctx["view_id"],
              "threat_model_digest": digest(threat), "catalog_detection_id": policy["catalog_detection_id"],
              "policy_digest": digest(policy), "source_binding_id": source_binding,
              "findings": sorted(rows, key=lambda row: row["finding_digest"]),
              "compromise_established": False, "closure_verified": False, "live_authorization": False}
    return {**result, "review_id": digest(result)}
