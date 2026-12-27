"""Resolve the eligible offline model route for a scoped SOC review."""
from defense.discovery import require
from defense.engine import digest
from defense.inventory_adapters import exact, identifier, sequence

CLASSES = {"public", "internal", "confidential", "restricted"}
TASKS = {"summarize_triage", "draft_handoff", "draft_evidence_review"}
MAX_ROUTES = 64


def route_model(cases, policy, request):
    tenant = cases.tenant_id
    exact(policy, "record_type contract_version tenant_id policy_id routes", "invalid_soc_model_policy")
    require(policy["record_type"] == "soc_model_policy" and policy["contract_version"] == "1.0"
            and policy["tenant_id"] == tenant, "soc_model_policy_scope_mismatch")
    identifier(policy["policy_id"])
    exact(request, "tenant_id case_id case_anchor task classification region", "invalid_soc_model_request")
    require(request["tenant_id"] == tenant and request["task"] in TASKS and request["classification"] in CLASSES,
            "invalid_soc_model_request_scope")
    identifier(request["region"])
    snapshot = cases.inspect(identifier(request["case_id"]))
    require(snapshot["anchor"] == request["case_anchor"], "soc_model_case_anchor_mismatch")
    sequence(policy["routes"], MAX_ROUTES, "soc_model_route_limit")
    eligible, seen = [], set()
    for route in policy["routes"]:
        exact(route, "route_id provider model region tasks classifications priority exposure retention",
              "invalid_soc_model_route")
        rid = identifier(route["route_id"])
        require(rid not in seen and type(route["priority"]) is int and 0 <= route["priority"] <= 100
                and route["exposure"] in ("local", "remote") and route["retention"] in ("none", "controlled"),
                "invalid_soc_model_route")
        seen.add(rid)
        for field in ("provider", "model", "region"):
            identifier(route[field])
        for field, allowed in (("tasks", TASKS), ("classifications", CLASSES)):
            values = route[field]
            sequence(values, len(allowed), "soc_model_route_values_limit")
            require(values and all(isinstance(item, str) and item in allowed for item in values)
                    and len(set(values)) == len(values), "invalid_soc_model_route_values")
        high = request["classification"] in ("confidential", "restricted")
        if (request["task"] in route["tasks"] and request["classification"] in route["classifications"]
                and request["region"] == route["region"]
                and (not high or (route["exposure"] == "local" and route["retention"] == "none"))):
            eligible.append(route)
    eligible.sort(key=lambda item: (item["priority"], item["route_id"]))
    routes = [{key: row[key] for key in ("route_id", "provider", "model", "exposure", "retention")}
              for row in eligible]
    result = {"record_type": "soc_model_route_review", "contract_version": "1.0", "tenant_id": tenant,
              "case_id": request["case_id"], "case_anchor": snapshot["anchor"], "policy_digest": digest(policy),
              "task": request["task"], "classification": request["classification"], "region": request["region"],
              "selected": routes[0] if routes else None, "eligible_fallbacks": routes[1:],
              "decision": "route_selected" if routes else "no_eligible_route", "live_authorization": False}
    return {**result, "review_digest": digest(result)}
