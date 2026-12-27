"""Deterministic advisory triage over existing scoped incident evidence."""
from defense.application_context import review as context_review
from defense.discovery import require
from defense.engine import digest, timestamp
from defense.incident_correlation import correlate
from defense.threat_model import model

MAX_CONTEXT_LINKS = 256


def _reported(claim):
    if claim["status"] == "reported" and not claim["unknown_source_ids"]:
        return claim["value"]
    return None


def triage(cases, case_id, bundle, discovery_profile, discovery_at, correlation_policy, alerts,
           identity_policy, identity_claims, context_policy, context_claims, evaluated_at):
    """Recompute the correlation and inventory views, then recommend bounded review tasks."""
    at = timestamp(evaluated_at)
    investigation = cases.inspect(case_id)
    case = investigation["state"]
    plan = correlate(bundle, discovery_profile, discovery_at, correlation_policy, alerts, evaluated_at)
    require(plan["tenant_id"] == case["tenant_id"] and timestamp(case["updated_at"]) <= at,
            "incident_triage_case_scope_mismatch")
    groups = [group for group in plan["groups"] if (group["case_creation"] or {}).get("case_id") == case_id]
    require(len(groups) == 1, "incident_triage_case_correlation_missing")
    group = groups[0]
    creation = investigation["history"][0]
    require(creation["kind"] == "create" and creation["request"] == group["case_creation"],
            "incident_triage_case_correlation_mismatch")

    context = context_review(bundle, discovery_profile, identity_policy, identity_claims,
                             context_policy, context_claims, discovery_at)
    threats = model(bundle, discovery_profile, context_policy, context_claims, discovery_at)
    require(context["graph_id"] == threats["graph_id"] == plan["graph_id"]
            and context["tenant_id"] == threats["tenant_id"] == case["tenant_id"]
            and threats["context_digest"] == digest(context["context_graph"]),
            "incident_triage_context_binding_mismatch")

    aid = group["asset_id"]
    asset = next((node for node in context["context_graph"]["assets"] if node["asset_id"] == aid), None)
    require(asset is not None and asset["asset_status"] == "observed_current", "incident_triage_asset_not_current")
    apps = [app for app in context["applications"] if app["asset_status"] == "observed_current"
            and aid in app["scoped_asset_ids"]]
    require(len(apps) <= 1, "incident_triage_membership_conflict")
    app_id = apps[0]["application_id"] if apps else None
    related = [scenario for scenario in threats["scenarios"] if scenario["scope"].get("asset_id") == aid]
    scenario_ids = sorted({scenario["scenario_id"] for scenario in related})
    required_signals = sorted({signal for scenario in related for signal in scenario["required_signal_ids"]})
    relationships = sorted(
        [edge for edge in context["context_graph"]["inventory_relationships"]
         if aid in (edge["from_asset_id"], edge["to_asset_id"])],
        key=lambda edge: edge["relationship_id"],
    )
    flows = sorted(
        [flow for flow in context["context_graph"]["flows"] if aid in (flow["from_asset_id"], flow["to_asset_id"])],
        key=lambda flow: flow["flow_id"],
    )

    criticality = _reported(asset["inventory_attributes"]["criticality"])
    authentication = _reported(asset["context"]["authentication"])
    classification = _reported(asset["context"]["data_classification"])
    gaps = sorted(group_name + ":" + name for group_name in ("inventory_attributes", "context")
                  for name, claim in asset[group_name].items() if _reported(claim) is None)
    priority, reasons = "standard", []
    if case["status"] == "closed":
        priority, reasons = "retrospective", ["case_already_closed"]
    else:
        if case["severity"] in ("critical", "high"):
            reasons.append("high_opening_severity")
        if criticality in ("critical", "high"):
            reasons.append("high_reported_asset_criticality")
        if classification == "restricted":
            reasons.append("reported_restricted_data")
        if reasons:
            priority = "prompt_review"

    tasks = ["review_source_evidence_and_timing", "compare_recent_approved_changes"]
    if app_id is None:
        tasks.append("verify_application_membership")
    if gaps:
        tasks.append("review_missing_or_conflicting_asset_context")
    if scenario_ids:
        tasks.append("review_relevant_threat_hypotheses")
    if required_signals:
        tasks.append("check_associated_telemetry_coverage")
    if case["status"] == "closed":
        tasks = ["review_case_disposition"]

    result = {"record_type": "incident_triage_review", "contract_version": "1.0", "mode": "advisory",
              "tenant_id": case["tenant_id"], "case_id": case_id, "case_revision": case["revision"],
              "case_anchor": investigation["anchor"], "case_status": case["status"], "evaluated_at": evaluated_at,
              "graph_id": plan["graph_id"], "correlation_id": group["correlation_id"],
              "correlation_plan_digest": plan["plan_digest"], "application_context_digest": digest(context),
              "threat_model_digest": digest(threats), "asset_id": aid, "application_id": app_id,
              "review_priority": priority, "priority_reasons": reasons, "inventory_criticality": criticality,
              "reported_authentication": authentication, "reported_data_classification": classification,
              "context_gaps": gaps, "source_alerts": group["source_alerts"],
              "scenario_ids": scenario_ids, "required_signal_ids": required_signals,
              "direct_relationships": [{"relationship_id": edge["relationship_id"], "status": edge["status"]}
                                       for edge in relationships[:MAX_CONTEXT_LINKS]],
              "direct_flows": [{"flow_id": flow["flow_id"], "boundary_status": flow["boundary_status"]}
                               for flow in flows[:MAX_CONTEXT_LINKS]],
              "context_truncated": max(len(relationships), len(flows)) > MAX_CONTEXT_LINKS,
              "review_tasks": tasks, "compromise_established": False, "live_authorization": False}
    return {**result, "review_digest": digest(result)}
