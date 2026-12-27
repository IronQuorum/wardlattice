"""Correlate authorized AI route and runtime telemetry without collecting prompts."""
from collections import Counter
import re

from defense.discovery import require
from defense.engine import digest, timestamp
from defense.inventory_adapters import exact, identifier, sequence

ADAPTERS = {"envoy_access_log_v1", "spring_gateway_review_v1"}
KINDS = {"prompt_boundary_alert", "tool_policy_denial", "unexpected_agent_route", "adversarial_activity_alert"}
HASH = re.compile(r"[0-9a-f]{64}")
ASSET = re.compile(r"asset-[0-9a-f]{64}")


def _policy(policy):
    exact(policy, "record_type contract_version tenant_id policy_id max_age_seconds minimum_independent_groups "
          "routes signal_sources", "invalid_ai_gateway_policy")
    require(policy["record_type"] == "ai_gateway_observation_policy" and policy["contract_version"] == "1.0",
            "invalid_ai_gateway_policy")
    for field in ("tenant_id", "policy_id"):
        identifier(policy[field])
    age, groups = policy["max_age_seconds"], policy["minimum_independent_groups"]
    require(type(age) is int and 1 <= age <= 3600 and type(groups) is int and 2 <= groups <= 8,
            "invalid_ai_gateway_policy_bounds")
    routes, sources = {}, {}
    sequence(policy["routes"], 256, "ai_gateway_route_limit")
    sequence(policy["signal_sources"], 64, "ai_gateway_source_limit")
    for row in policy["routes"]:
        exact(row, "gateway_id route_id adapter application_id environment", "invalid_ai_gateway_route")
        key = tuple(identifier(row[k]) for k in ("gateway_id", "route_id"))
        identifier(row["environment"])
        require(key not in routes and identifier(row["adapter"]) in ADAPTERS
                and isinstance(row["application_id"], str) and ASSET.fullmatch(row["application_id"]),
                "invalid_ai_gateway_route")
        routes[key] = row
    for row in policy["signal_sources"]:
        exact(row, "source_id independence_group gateway_id kinds", "invalid_ai_gateway_source")
        sid, group, gateway = (identifier(row[k]) for k in ("source_id", "independence_group", "gateway_id"))
        sequence(row["kinds"], len(KINDS), "invalid_ai_gateway_signal_kinds")
        kinds = {identifier(kind) for kind in row["kinds"]}
        require(kinds and kinds <= KINDS and len(kinds) == len(row["kinds"]) and sid not in sources,
                "invalid_ai_gateway_source")
        sources[sid] = (group, gateway, kinds)
    return routes, sources


def review_gateway_signals(policy, batch, at):
    """Review pre-projected trusted observations for one gateway and tenant."""
    routes, sources = _policy(policy)
    exact(batch, "record_type contract_version tenant_id adapter gateway_id observations", "invalid_ai_gateway_batch")
    gateway, adapter = identifier(batch["gateway_id"]), identifier(batch["adapter"])
    require(batch["record_type"] == "ai_gateway_observations" and batch["contract_version"] == "1.0"
            and batch["tenant_id"] == policy["tenant_id"] and adapter in ADAPTERS,
            "ai_gateway_scope_mismatch")
    sequence(batch["observations"], 2048, "ai_gateway_observation_limit")
    now = timestamp(at)
    reviewed, seen, evidence_seen = [], set(), {}
    for event in batch["observations"]:
        exact(event, "request_id route_id observed_at signals", "invalid_ai_gateway_observation")
        rid, route_id = identifier(event["request_id"], "native_id"), identifier(event["route_id"])
        require(rid not in seen, "duplicate_ai_gateway_request")
        seen.add(rid)
        observed = timestamp(event["observed_at"])
        require(observed <= now, "future_ai_gateway_observation")
        route = routes.get((gateway, route_id))
        sequence(event["signals"], 32, "ai_gateway_signal_limit")
        accepted, omitted, groups = [], [], set()
        for signal in event["signals"]:
            exact(signal, "source_id kind evidence_digest observed_at", "invalid_ai_gateway_signal")
            sid, kind = identifier(signal["source_id"]), identifier(signal["kind"])
            fingerprint = signal["evidence_digest"]
            require(isinstance(fingerprint, str) and HASH.fullmatch(fingerprint), "invalid_ai_gateway_digest")
            require(fingerprint not in evidence_seen, "duplicate_ai_gateway_evidence")
            evidence_seen[fingerprint] = rid
            seen_at = timestamp(signal["observed_at"])
            require(observed <= seen_at <= now, "invalid_ai_gateway_signal_timeline")
            source = sources.get(sid)
            if source is None or source[1] != gateway or kind not in source[2]:
                omitted.append("signal_outside_policy")
                continue
            if (now - seen_at).total_seconds() > policy["max_age_seconds"]:
                omitted.append("signal_stale")
                continue
            groups.add(source[0])
            accepted.append({"source_id": sid, "kind": kind, "observed_at": signal["observed_at"],
                             "evidence_digest": fingerprint})
        if route is None or route["adapter"] != adapter:
            status = "unmapped_route"
        elif (now - observed).total_seconds() > policy["max_age_seconds"]:
            status = "stale_observation"
        elif len(groups) >= policy["minimum_independent_groups"] and len({s["kind"] for s in accepted}) >= 2:
            status = "corroborated_ai_policy_signal"
        elif accepted or omitted:
            status = "signal_review_required"
        else:
            status = "no_signal_reported"
        reviewed.append({"request_id": rid, "route_id": route_id, "observed_at": event["observed_at"],
                         "application_id": route["application_id"] if route and route["adapter"] == adapter else None,
                         "environment": route["environment"] if route and route["adapter"] == adapter else None,
                         "status": status, "signals": sorted(accepted, key=lambda s: s["evidence_digest"]),
                         "omitted_signal_reasons": dict(sorted(Counter(omitted).items())),
                         "attack_attribution_established": False})
    report = {"record_type": "ai_gateway_signal_review", "contract_version": "1.0", "tenant_id": policy["tenant_id"],
              "gateway_id": gateway, "adapter": adapter, "evaluated_at": at, "policy_digest": digest(policy),
              "observations": sorted(reviewed, key=lambda item: item["request_id"]), "live_authorization": False}
    return {**report, "review_digest": digest(report)}
