"""Prepare sanitized offline MDR handoff packages and verify fixture receipts."""
import re

from defense.discovery import require
from defense.engine import digest, timestamp
from defense.incident_evidence_graph import evidence_graph
from defense.inventory_adapters import exact, identifier, sequence
from defense.signed_approval import MDR_RECEIPT_DOMAIN, _bytes, _signature

PURPOSE = "wardlattice-mdr-review"
OUTCOMES = {"acknowledged": "review_queued", "needs_context": "scope_clarification_required",
            "declined": "capacity_unavailable"}
CASE_STATES = {"open", "triaged", "investigating"}


def _provider(policy, tenant, provider_id):
    exact(policy, "record_type contract_version mode tenant_id policy_id max_package_seconds providers",
          "invalid_mdr_exchange_policy")
    require(policy["record_type"] == "mdr_exchange_policy" and policy["contract_version"] == "1.0"
            and policy["mode"] == "offline_fixture" and policy["tenant_id"] == tenant,
            "mdr_exchange_policy_scope_mismatch")
    identifier(policy["policy_id"])
    require(type(policy["max_package_seconds"]) is int and 1 <= policy["max_package_seconds"] <= 900,
            "invalid_mdr_package_window")
    sequence(policy["providers"], 16, "mdr_provider_limit")
    providers, keys, key_ids = {}, set(), set()
    for record in policy["providers"]:
        exact(record, "provider_id key_id public_key", "invalid_mdr_provider_binding")
        pid, kid = identifier(record["provider_id"]), identifier(record["key_id"])
        raw = _bytes(record["public_key"], 32)
        require(pid not in providers and kid not in key_ids and raw not in keys, "duplicate_mdr_provider_binding")
        providers[pid] = record
        keys.add(raw)
        key_ids.add(kid)
    require(identifier(provider_id) in providers, "mdr_provider_not_configured")
    return providers[provider_id]


def prepare(cases, case_id, review_inputs, policy, request, at):
    """Return a sanitized fixture package and a separate internal binding record."""
    graph = evidence_graph(cases, case_id, *review_inputs)
    tenant = graph["tenant_id"]
    exact(request, "tenant_id case_id case_anchor provider_id handoff_id issued_at expires_at",
          "invalid_mdr_handoff_request")
    require(request["tenant_id"] == tenant and request["case_id"] == graph["case_id"]
            and request["case_anchor"] == graph["case_anchor"], "mdr_handoff_case_binding_mismatch")
    provider = _provider(policy, tenant, request["provider_id"])
    require(isinstance(request["handoff_id"], str) and re.fullmatch(r"handoff-[0-9a-f]{32}", request["handoff_id"]),
            "invalid_mdr_opaque_handoff_id")
    now, start, end = map(timestamp, (at, request["issued_at"], request["expires_at"]))
    require(start <= now < end and timestamp(graph["evaluated_at"]) <= start
            and (end - start).total_seconds() <= policy["max_package_seconds"], "mdr_handoff_expired")
    status = next(node["status"] for node in graph["nodes"] if node["kind"] == "case")
    require(status in CASE_STATES, "mdr_handoff_case_not_active")
    alerts = sum(node["kind"] == "source_alert" for node in graph["nodes"])
    hypotheses = sum(node["kind"] == "hypothesis" for node in graph["nodes"])
    package = {"record_type": "mdr_review_package", "contract_version": "1.0", "mode": "offline_fixture",
               "audience": PURPOSE, "provider_id": provider["provider_id"], "handoff_id": request["handoff_id"],
               "case_binding_digest": digest(["mdr-fixture-case-binding-v1", tenant, graph["case_id"],
                                              graph["case_anchor"], request["handoff_id"], digest(policy)]),
               "issued_at": request["issued_at"], "expires_at": request["expires_at"],
               "summary": {"case_status": status, "source_alert_count": alerts, "hypothesis_count": hypotheses}}
    binding = {"record_type": "mdr_internal_binding", "contract_version": "1.0", "tenant_id": tenant,
               "case_id": graph["case_id"], "case_anchor": graph["case_anchor"], "case_revision": graph["case_revision"],
               "evidence_graph_digest": graph["evidence_graph_digest"], "policy_digest": digest(policy),
               "package_digest": digest(package), "handoff_id": request["handoff_id"]}
    return {"provider_package": package, "internal_binding": binding, "live_authorization": False}


def acknowledge(cases, case_id, review_inputs, policy, request, prepared, signed, at):
    """Check a signed offline receipt against the unchanged case and exact package."""
    recomputed = prepare(cases, case_id, review_inputs, policy, request, at)
    require(digest(recomputed) == digest(prepared), "mdr_prepared_package_changed")
    package, binding = recomputed["provider_package"], recomputed["internal_binding"]
    provider = _provider(policy, binding["tenant_id"], package["provider_id"])
    exact(signed, "key_id payload signature", "invalid_mdr_receipt_envelope")
    require(signed["key_id"] == provider["key_id"], "mdr_receipt_provider_key_mismatch")
    payload = signed["payload"]
    exact(payload, "record_type contract_version audience provider_id handoff_id package_digest "
          "received_at outcome reason", "invalid_mdr_receipt")
    _signature(provider["public_key"], MDR_RECEIPT_DOMAIN, payload, signed["signature"])
    require(payload["record_type"] == "mdr_review_receipt" and payload["contract_version"] == "1.0"
            and payload["audience"] == PURPOSE and payload["provider_id"] == package["provider_id"]
            and payload["handoff_id"] == package["handoff_id"] and payload["package_digest"] == binding["package_digest"],
            "mdr_receipt_binding_mismatch")
    require(isinstance(payload["outcome"], str) and payload["outcome"] in OUTCOMES
            and payload["reason"] == OUTCOMES[payload["outcome"]],
            "invalid_mdr_receipt_outcome")
    require(timestamp(package["issued_at"]) <= timestamp(payload["received_at"]) <= timestamp(at)
            < timestamp(package["expires_at"]), "mdr_receipt_expired_or_future")
    result = {"record_type": "mdr_fixture_acknowledgement", "contract_version": "1.0",
              "tenant_id": binding["tenant_id"], "case_id": binding["case_id"], "case_anchor": binding["case_anchor"],
              "provider_id": package["provider_id"], "package_digest": binding["package_digest"],
              "receipt_digest": digest(signed), "outcome": payload["outcome"], "reason": payload["reason"],
              "live_authorization": False}
    return {**result, "acknowledgement_digest": digest(result)}
