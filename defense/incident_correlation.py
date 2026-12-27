"""Correlate bounded alert references and create deterministic local cases."""
from collections import defaultdict
from datetime import datetime, timedelta, timezone
import re

from defense.discovery import asset_id, reconcile, require, validate
from defense.engine import digest, timestamp
from defense.inventory_adapters import exact, identifier, sequence
from defense.incident_cases import SEVERITIES

MAX_ALERTS = 4096
MAX_MAPPINGS = 8192
MAX_GROUPS = 1024
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _utc(value):
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def _policy(policy, graph, at):
    exact(policy, "record_type contract_version tenant_id policy_id discovery_profile_digest actor_id "
          "max_graph_age_seconds max_alert_age_seconds window_seconds minimum_alerts minimum_independence_groups "
          "opening_severity bindings", "invalid_incident_correlation_policy")
    require(policy["record_type"] == "incident_correlation_policy" and policy["contract_version"] == "1.0"
            and policy["tenant_id"] == graph["tenant_id"]
            and policy["discovery_profile_digest"] == graph["profile_digest"],
            "incident_correlation_policy_scope_mismatch")
    tenant = policy["tenant_id"]
    identifier(policy["policy_id"])
    identifier(policy["actor_id"])
    for field, lower, upper in (
        ("max_graph_age_seconds", 1, 86400), ("max_alert_age_seconds", 1, 604800),
        ("window_seconds", 60, 86400), ("minimum_alerts", 2, MAX_ALERTS),
        ("minimum_independence_groups", 2, 128),
    ):
        require(type(policy[field]) is int and lower <= policy[field] <= upper,
                "invalid_incident_correlation_limit")
    require(policy["minimum_independence_groups"] <= policy["minimum_alerts"]
            and policy["window_seconds"] <= policy["max_alert_age_seconds"],
            "invalid_incident_correlation_thresholds")
    require(isinstance(policy["opening_severity"], str) and policy["opening_severity"] in SEVERITIES,
            "invalid_incident_correlation_severity")
    age = (at - timestamp(graph["evaluated_at"])).total_seconds()
    require(0 <= age <= policy["max_graph_age_seconds"], "incident_correlation_graph_stale_or_future")
    sequence(policy["bindings"], 128, "incident_correlation_binding_limit")
    bindings, total = {}, 0
    for record in policy["bindings"]:
        exact(record, "source_binding_id independence_group detector_id signal family mappings",
              "invalid_incident_correlation_binding")
        source, detector, signal = [identifier(record[field]) for field in ("source_binding_id", "detector_id", "signal")]
        group, family = [identifier(record[field]) for field in ("independence_group", "family")]
        locator = (source, detector, signal)
        require(locator not in bindings, "duplicate_incident_correlation_binding")
        mappings = {}
        sequence(record["mappings"], MAX_MAPPINGS, "incident_correlation_mapping_limit")
        total += len(record["mappings"])
        require(total <= MAX_MAPPINGS, "incident_correlation_mapping_limit")
        for mapping in record["mappings"]:
            exact(mapping, "subject asset", "invalid_incident_correlation_mapping")
            subject = identifier(mapping["subject"], "native_id")
            validate("asset_key", mapping["asset"])
            require(mapping["asset"]["tenant_id"] == tenant and subject not in mappings,
                    "incident_correlation_mapping_scope_mismatch")
            mappings[subject] = asset_id(mapping["asset"])
        bindings[locator] = (group, family, mappings)
    source_groups = {}
    for (source, _, _), (group, _, _) in bindings.items():
        require(source_groups.setdefault(source, group) == group, "incident_correlation_source_group_conflict")
    return bindings


def _window(value, seconds):
    epoch_seconds = (value - EPOCH) // timedelta(seconds=1)
    return EPOCH + timedelta(seconds=(epoch_seconds // seconds) * seconds)


def correlate(bundle, profile, discovery_at, policy, alerts, evaluated_at):
    """Build a deterministic advisory plan from sanitized, scoped alert references."""
    at = timestamp(evaluated_at)
    graph = reconcile(bundle, profile, discovery_at)
    bindings = _policy(policy, graph, at)
    tenant = graph["tenant_id"]
    exact(alerts, "record_type contract_version tenant_id graph_id records", "invalid_incident_alert_bundle")
    require(alerts["record_type"] == "incident_alert_references" and alerts["contract_version"] == "1.0"
            and alerts["tenant_id"] == tenant and alerts["graph_id"] == graph["graph_id"],
            "incident_alert_graph_scope_mismatch")
    sequence(alerts["records"], MAX_ALERTS, "incident_correlation_alert_limit")
    assets = {node["asset_id"]: node for node in graph["assets"]}
    candidates, holds, seen = defaultdict(list), [], {}
    evidence_groups = {}
    width = policy["window_seconds"]

    for alert in alerts["records"]:
        exact(alert, "alert_id source_binding_id detector_id signal subject observed_at evidence_digest",
              "invalid_incident_alert_reference")
        locator = tuple(identifier(alert[field]) for field in ("source_binding_id", "detector_id", "signal"))
        alert_id = identifier(alert["alert_id"])
        subject = identifier(alert["subject"], "native_id")
        evidence = alert["evidence_digest"]
        require(isinstance(evidence, str) and re.fullmatch(r"[0-9a-f]{64}", evidence),
                "invalid_incident_alert_evidence_digest")
        identifier_key = (locator[0], alert_id)
        fingerprint = digest(alert)
        if identifier_key in seen:
            require(seen[identifier_key] == fingerprint, "conflicting_incident_alert_id")
            continue
        seen[identifier_key] = fingerprint
        time = timestamp(alert["observed_at"])
        require(time <= at, "future_incident_alert")
        binding = bindings.get(locator)
        summary = {"alert_id": alert_id, "source_binding_id": locator[0], "detector_id": locator[1],
                   "signal": locator[2], "observed_at": alert["observed_at"], "evidence_digest": evidence}
        reason = None
        if binding is None:
            reason = "unconfigured_binding"
        elif (at - time).total_seconds() > policy["max_alert_age_seconds"]:
            reason = "stale_alert"
        else:
            independence, family, mappings = binding
            aid = mappings.get(subject)
            if aid not in assets:
                reason = "unresolved_asset"
            elif assets[aid]["status"] != "observed_current":
                reason = "asset_not_current"
            else:
                start = _window(time, width)
                if start + timedelta(seconds=width) > at:
                    reason = "window_open"
                else:
                    group_key = (aid, family, start)
                    require(evidence_groups.setdefault(evidence, group_key) == group_key,
                            "incident_alert_evidence_scope_conflict")
                    candidates[group_key].append({**summary, "independence_group": independence})
        if reason:
            holds.append({**summary, "reason": reason})

    require(len(candidates) <= MAX_GROUPS, "incident_correlation_group_limit")
    groups = []
    for (aid, family, start), records in sorted(candidates.items()):
        by_evidence = {}
        for record in sorted(records, key=lambda r: (r["source_binding_id"], r["alert_id"])):
            by_evidence.setdefault(record["evidence_digest"], record)
        unique = list(by_evidence.values())
        independent = sorted({item["independence_group"] for item in unique})
        qualifies = (len(unique) >= policy["minimum_alerts"]
                     and len(independent) >= policy["minimum_independence_groups"])
        end = _utc(start + timedelta(seconds=width))
        group_id = digest(["incident-correlation-window-v1", tenant, policy["policy_id"], aid, family, _utc(start), end])
        creation = None
        if qualifies:
            # Group identity is stable when more alerts arrive in the same
            # window under this policy. The plan retains all source evidence.
            creation = {"tenant_id": tenant, "case_id": "case-" + group_id,
                        "request_id": "correlation-" + group_id, "actor_id": policy["actor_id"],
                        "at": end, "severity": policy["opening_severity"],
                        "summary": "Review correlated alerts for " + family,
                        "evidence": [{"kind": "alert", "digest": group_id}]}
        groups.append({"correlation_id": group_id, "asset_id": aid, "family": family,
                       "window_start": _utc(start), "window_end": end, "unique_alert_count": len(unique),
                       "independence_groups": independent, "source_alerts": unique,
                       "status": "case_candidate" if qualifies else "insufficient_independent_alerts",
                       "case_creation": creation})
    result = {"record_type": "incident_correlation_plan", "contract_version": "1.0", "tenant_id": tenant,
              "graph_id": graph["graph_id"], "evaluated_at": evaluated_at, "policy_digest": digest(policy),
              "groups": groups, "unmatched_alerts": sorted(holds, key=lambda r: (r["source_binding_id"], r["alert_id"])),
              "live_authorization": False}
    return {**result, "plan_digest": digest(result)}


def materialize(cases, bundle, profile, discovery_at, policy, alerts, evaluated_at):
    """Recompute approved inputs before creating local cases. Retrying resumes safely."""
    plan = correlate(bundle, profile, discovery_at, policy, alerts, evaluated_at)
    require(cases.tenant_id == plan["tenant_id"], "incident_correlation_case_store_tenant_mismatch")
    handled = []
    for group in plan["groups"]:
        if group["case_creation"] is not None:
            result = cases.create(group["case_creation"])
            handled.append({"case_id": result["state"]["case_id"], "creation_anchor": result["anchor"],
                            "correlation_id": group["correlation_id"]})
    return {"plan": plan, "case_creations": handled, "live_authorization": False}
