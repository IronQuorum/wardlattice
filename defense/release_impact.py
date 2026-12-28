"""Compare committed application security cycles for an exact release target."""
from defense.discovery import asset_id, require
from defense.engine import digest, timestamp
from defense.release_lineage import reconcile_release
from defense.release_ontology import project_release_ontology


def _snapshot(report, scope):
    """Derive comparison inputs only from the pinned orchestration report."""
    application_id, workload_id = asset_id(scope["application"]), asset_id(scope["workload"])
    coverage = report["application_coverage"]
    environment = coverage["application_context"]["context_graph"]["assets"]
    application = next((app for app in coverage["applications"] if app["application_id"] == application_id), None)
    workload = next((asset for asset in environment if asset["asset_id"] == workload_id), None)
    graph_binding = (
        application is not None and application["asset_status"] == "observed_current"
        and workload is not None and workload["asset_status"] == "observed_current"
        and workload_id in application["scoped_asset_ids"]
    )
    if not graph_binding:
        return None, "workload_membership_unverified"
    claim = workload["inventory_attributes"]["environment"]
    if claim["status"] != "reported" or claim["unknown_source_ids"] or claim["value"] == "unknown":
        return None, "workload_environment_unverified"
    if claim["value"] != scope["environment"]:
        return None, "workload_environment_conflict"

    telemetry = {}
    for signal in coverage["telemetry_assurance"]["results"]:
        if signal["asset_id"] == workload_id:
            telemetry[signal["expectation_id"]] = {
                "signal_id": signal["signal"]["signal_id"], "delivery": signal["delivery_status"],
                "sources_without_receipts": signal["sources_without_receipts"],
                "context_review_required": signal["context_review_required"],
                "source_review_required": signal["source_review_required"],
            }
    detections = {
        rule["detection_id"]: {key: rule[key] for key in
                               ("status", "runtime_detection_status", "deployment_status", "review_reasons", "prerequisites")}
        for rule in coverage["asset_coverage"]["detections"] if rule["asset_id"] == workload_id
    }
    threats = {}
    for result in coverage["threat_coverage"]["results"]:
        hypothesis = result["scenario"]
        endpoints = [hypothesis["scope"].get(key) for key in ("asset_id", "from_asset_id", "to_asset_id")]
        if workload_id in endpoints:
            threats[hypothesis["scenario_id"]] = {
                "category": hypothesis["category"], "status": hypothesis["status"],
                "condition": hypothesis["condition"], "asset_criticality": hypothesis["asset_criticality"],
                "detection_mapping": result["detection_mapping_status"],
                "controls": {control["control_id"]: control["status"] for control in result["controls"]},
            }
    exposures = {}
    for report_binding in coverage["asset_coverage"]["exposures"]:
        if report_binding["asset_id"] != workload_id:
            continue
        triage = report_binding["triage"]
        assessments = (triage or {}).get("exposure_assessments", [])
        exposures[report_binding["binding_id"]] = {
            "status": report_binding["status"], "review_reasons": (triage or {}).get("review_reasons", []),
            "observations": {item["exposure_id"]: item for item in assessments},
        }
    return {"telemetry": telemetry, "detections": detections, "threats": threats, "exposures": exposures}, None


def _delta(before, after):
    changes = []
    for key in sorted(before.keys() | after.keys()):
        old, new = before.get(key), after.get(key)
        if old == new:
            continue
        status = "new_observation" if old is None else "no_longer_observed" if new is None else "observation_changed"
        changes.append({"id": key, "status": status, "before": old, "after": new})
    return {"before_count": len(before), "after_count": len(after), "changes": changes}


def review_release_impact(store, policy, before_cycle, after_cycle, before_evidence, after_evidence, *,
                          include_ontology=False):
    """Join signed lineage to two committed, ordered W06 observations."""
    before, after = store.report(before_cycle), store.report(after_cycle)
    require(timestamp(before["evaluated_at"]) < timestamp(after["evaluated_at"]),
            "release_impact_cycles_not_ordered")
    baseline = reconcile_release(policy, before_evidence, before["evaluated_at"])
    current = reconcile_release(policy, after_evidence, after["evaluated_at"])
    scope = current["scope"]
    require(scope["tenant_id"] == before["tenant_id"] == after["tenant_id"], "release_impact_tenant_mismatch")
    require(baseline["release_id"] != current["release_id"], "release_impact_release_id_reused")
    old, old_gap = _snapshot(before, scope)
    new, new_gap = _snapshot(after, scope)
    delta = {kind: _delta(old[kind], new[kind]) for kind in old} if old is not None and new is not None else None
    gaps = [{"window": side, "reason": why} for side, why in (("before", old_gap), ("after", new_gap)) if why]
    for side, lineage in (("before", baseline), ("after", current)):
        if lineage["status"] != "confirmed":
            gaps.append({"window": side, "reason": "lineage_" + lineage["status"]})

    application_id, workload_id = asset_id(scope["application"]), asset_id(scope["workload"])
    change_context = [
        {name: row[name] for name in ("change_id", "stream", "asset_id", "record_digest", "observed_at")}
        for row in after["change_review"]["change_reviews"]
        if row["application_id"] == application_id
    ]
    outcome = "review_required"
    if not gaps:
        a, b = baseline["lineage"], current["lineage"]
        require(a["rollout_uid"] != b["rollout_uid"], "release_impact_rollout_reused")
        require(timestamp(a["runtime_observed_at"]) < timestamp(b["runtime_observed_at"]),
                "release_impact_runtime_not_ordered")
        outcome = "artifact_changed" if a["artifact_digest"] != b["artifact_digest"] else "artifact_unchanged"
    windows = {
        side: {"cycle_id": report["cycle_id"], "as_of": report["evaluated_at"], "graph_id": report["graph_id"],
               "report_digest": digest(report), "lineage": lineage}
        for side, report, lineage in (("before", before, baseline), ("after", after, current))
    }
    result = {
        "record_type": "release_impact_review", "contract_version": "1.0", "mode": "advisory",
        "tenant_id": scope["tenant_id"], "application_id": application_id, "workload_id": workload_id,
        "environment": scope["environment"], "scope_digest": digest(scope), "config_digest": after["config_digest"],
        "status": outcome, "windows": windows, "coverage_delta": delta, "review_gaps": gaps,
        "application_change_context": change_context, "causation_established": False,
        "closure_established": False, "live_authorization": False,
    }
    review = {**result, "review_digest": digest(result)}
    if include_ontology:
        return {"release_impact": review, "ontology": project_release_ontology(review, old, new)}
    return review
