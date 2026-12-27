"""Join signed runtime component and delivered-connection observations to exposure review."""
import re

from defense.continuous_risk import review
from defense.discovery import asset_id, require
from defense.engine import digest, timestamp
from defense.environment_context import enrich
from defense.inventory_adapters import exact, identifier
from defense.signed_approval import RUNTIME_EXPOSURE_DOMAIN, _bytes, _signature

IMAGE = re.compile("sha256:[0-9a-f]{64}")
TYPES = {"component_loaded", "connection_delivered"}


def _receipt(envelope, kind, configurations, binding_digest, now, max_age):
    exact(envelope, "key_id payload signature", "invalid_runtime_exposure_envelope")
    source = configurations[kind]
    payload = envelope["payload"]
    exact(payload, "record_type contract_version binding_digest kind observed_at evidence_id flow_id",
          "invalid_runtime_exposure_receipt")
    require(envelope["key_id"] == source["key_id"] and payload["kind"] == kind
            and payload["record_type"] == "runtime_exposure_observation" and payload["contract_version"] == "1.0"
            and payload["binding_digest"] == binding_digest, "runtime_exposure_observation_binding_mismatch")
    _signature(source["public_key"], RUNTIME_EXPOSURE_DOMAIN, payload, envelope["signature"])
    observed = timestamp(payload["observed_at"])
    require(observed <= now and (now - observed).total_seconds() <= max_age, "runtime_exposure_observation_stale")
    identifier(payload["evidence_id"])
    return payload, observed


def review_observations(case, catalog, policy, request, observations):
    risk = review(case, catalog)
    at = risk["evaluated_at"]
    now = timestamp(at)
    exact(policy, "tenant_id max_age_seconds max_correlation_seconds sources", "invalid_runtime_exposure_policy")
    require(policy["tenant_id"] == risk["tenant_id"], "runtime_exposure_tenant_mismatch")
    age, skew = policy["max_age_seconds"], policy["max_correlation_seconds"]
    require(type(age) is int and 1 <= age <= 3600 and type(skew) is int and 1 <= skew <= age,
            "invalid_runtime_exposure_windows")
    sources = policy["sources"]
    require(isinstance(sources, dict) and sources.keys() == TYPES, "invalid_runtime_exposure_sources")
    keys, key_ids = set(), set()
    for source in sources.values():
        exact(source, "key_id public_key", "invalid_runtime_exposure_source")
        keys.add(_bytes(source["public_key"], 32))
        key_ids.add(identifier(source["key_id"]))
    require(len(keys) == len(key_ids) == len(TYPES), "runtime_exposure_sources_not_independent")

    exact(request, "binding_id exposure_id deployment_digest", "invalid_runtime_exposure_request")
    bid, eid = identifier(request["binding_id"]), identifier(request["exposure_id"])
    require(isinstance(request["deployment_digest"], str) and IMAGE.fullmatch(request["deployment_digest"]) is not None,
            "invalid_runtime_exposure_deployment")
    mapping = next((m for m in case["asset_mappings"]["exposure_bindings"] if m["binding_id"] == bid), None)
    source = next((d for d in case["exposure_inputs"]["records"] if d["binding_id"] == bid), None)
    require(mapping is not None and source is not None, "runtime_exposure_binding_missing")
    exposure = next((item for item in source["snapshot"]["exposures"] if item["exposure_id"] == eid), None)
    require(exposure is not None and exposure["scope"] == mapping["scope"], "runtime_exposure_not_bound")
    aid = asset_id(mapping["asset"])
    context = enrich(case["bundle"], case["discovery_profile"], case["context_policy"], case["context_claims"], at)
    current = {a["asset_id"] for a in context["assets"] if a["asset_status"] == "observed_current"}
    require(aid in current, "runtime_exposure_asset_not_current")
    binding = digest([digest(policy), digest(risk), digest(source["snapshot"]), aid, request])
    require(isinstance(observations, dict) and observations.keys() <= TYPES, "invalid_runtime_exposure_observations")

    component_time, connection_time, flow_id = None, None, None
    if "component_loaded" in observations:
        record, component_time = _receipt(observations["component_loaded"], "component_loaded", sources, binding, now, age)
        require(record["flow_id"] is None, "runtime_exposure_unexpected_component_flow")
    if "connection_delivered" in observations:
        record, connection_time = _receipt(observations["connection_delivered"], "connection_delivered",
                                           sources, binding, now, age)
        flow_id = identifier(record["flow_id"])
        require(any(f["flow_id"] == flow_id and f["to_asset_id"] == aid and f["from_asset_id"] in current
                    and f["boundary_status"] in ("same_zone", "cross_zone") for f in context["flows"]),
                "runtime_exposure_connection_outside_current_context")

    correlated = (component_time is not None and connection_time is not None
                  and 0 <= (connection_time - component_time).total_seconds() <= skew)
    report = {"record_type": "runtime_exposure_review", "contract_version": "1.0", "tenant_id": risk["tenant_id"],
              "asset_id": aid, "exposure_id": eid, "binding_digest": binding, "checked_at": at,
              "observations": {k: digest(v) for k, v in sorted(observations.items())},
              "component_observation": "loaded_reported" if component_time else "unknown",
              "advisory_applicability": exposure["applicability"], "connection_flow_id": flow_id,
              "correlation_status": "component_and_connection_observed" if correlated else "evidence_incomplete",
              "exploitation_established": False, "live_authorization": False}
    return {**report, "review_digest": digest(report)}
