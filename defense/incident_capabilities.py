"""Verify independently signed, short-lived incident capability contracts."""
import re

from defense.discovery import require
from defense.engine import digest, timestamp
from defense.inventory_adapters import exact, identifier, sequence
from defense.signed_approval import CASE_CAPABILITY_DOMAIN, CASE_IDENTITY_DOMAIN, _bytes, _signature

AUDIENCE = "wardlattice-incident-case"
CAPABILITIES = {
    "agent": {"case.read", "case.review.recommend", "case.handoff.accept"},
    "human": {"case.read", "case.review.recommend", "case.evidence.add", "case.transition",
              "case.handoff.offer", "case.handoff.accept", "case.handoff.takeover"},
}
MAX_AGE = {"agent": 300, "human": 900}


def _capabilities(values, allowed):
    sequence(values, len(allowed), "incident_capability_limit")
    require(values and all(isinstance(item, str) and item in allowed for item in values)
            and len(set(values)) == len(values), "incident_capabilities_not_allowed")
    return set(values)


def _policy(policy, tenant):
    exact(policy, "record_type contract_version tenant_id policy_id max_assertion_age_seconds "
          "identity_keys capability_keys", "invalid_incident_capability_policy")
    require(policy["record_type"] == "incident_capability_policy" and policy["contract_version"] == "1.0"
            and policy["tenant_id"] == tenant, "incident_capability_tenant_mismatch")
    identifier(policy["policy_id"])
    require(type(policy["max_assertion_age_seconds"]) is int
            and 1 <= policy["max_assertion_age_seconds"] <= MAX_AGE["agent"],
            "invalid_incident_assertion_age")
    raw_keys, seen_ids = set(), set()
    tables = []
    for key_type, fields in (
        ("identity_keys", "key_id issuer public_key kind"),
        ("capability_keys", "key_id authority_id public_key kind capabilities"),
    ):
        entries = policy[key_type]
        sequence(entries, 32, "incident_capability_key_limit")
        require(entries, "incident_capability_empty_key_set")
        enabled = {}
        for entry in entries:
            exact(entry, fields, "invalid_incident_capability_key")
            kid = identifier(entry["key_id"])
            raw = _bytes(entry["public_key"], 32)
            kind = entry["kind"]
            require(isinstance(kind, str) and kind in CAPABILITIES
                    and kid not in seen_ids and raw not in raw_keys, "incident_capability_key_not_independent")
            seen_ids.add(kid)
            raw_keys.add(raw)
            if key_type == "identity_keys":
                identifier(entry["issuer"], "native_id")
            else:
                identifier(entry["authority_id"])
                _capabilities(entry["capabilities"], CAPABILITIES[kind])
            enabled[kid] = entry
        tables.append(enabled)
    return tables


def _check_use(request, tenant):
    exact(request, "tenant_id case_id case_revision request_id capability payload_digest",
          "invalid_incident_capability_request")
    require(request["tenant_id"] == tenant, "incident_capability_tenant_mismatch")
    identifier(request["case_id"])
    identifier(request["request_id"])
    require(type(request["case_revision"]) is int and request["case_revision"] >= 1
            and isinstance(request["capability"], str)
            and isinstance(request["payload_digest"], str) and re.fullmatch(r"[0-9a-f]{64}", request["payload_digest"]),
            "invalid_incident_capability_request")


def _envelope(container, keys, domain):
    exact(container, "key_id payload signature", "invalid_incident_signed_envelope")
    key = keys.get(identifier(container["key_id"]))
    require(key is not None, "incident_capability_key_unknown")
    _signature(key["public_key"], domain, container["payload"], container["signature"])
    return key, container["payload"]


def verify_use(participants, cases, policy, request, auth, grant, now):
    """Validate one exact case request and return an advisory decision receipt."""
    tenant = participants.tenant_id
    require(cases.tenant_id == tenant, "incident_capability_tenant_mismatch")
    identity_keys, capability_keys = _policy(policy, tenant)
    _check_use(request, tenant)
    at = timestamp(now)

    identity_key, actor = _envelope(auth, identity_keys, CASE_IDENTITY_DOMAIN)
    exact(actor, "record_type contract_version tenant_id issuer subject kind audience request_digest "
          "grant_digest issued_at expires_at", "invalid_incident_identity_assertion")
    require(actor["record_type"] == "incident_identity_assertion" and actor["contract_version"] == "1.0"
            and actor["tenant_id"] == tenant and actor["issuer"] == identity_key["issuer"]
            and actor["kind"] == identity_key["kind"] and actor["audience"] == AUDIENCE
            and actor["request_digest"] == digest(request) and actor["grant_digest"] == digest(grant),
            "incident_identity_binding_mismatch")
    auth_start, auth_end = map(timestamp, (actor["issued_at"], actor["expires_at"]))
    require(auth_start <= at < auth_end
            and (auth_end - auth_start).total_seconds() <= policy["max_assertion_age_seconds"],
            "incident_identity_assertion_expired")
    resolved = participants.resolve(actor["issuer"], actor["subject"], actor["kind"])["participant"]

    key, claim = _envelope(grant, capability_keys, CASE_CAPABILITY_DOMAIN)
    exact(claim, "record_type contract_version tenant_id audience grant_id policy_digest participant_id "
          "participant_revision owner_revision kind case_id capabilities issued_at expires_at",
          "invalid_incident_capability_grant")
    kind = resolved["kind"]
    require(claim["record_type"] == "incident_capability_grant" and claim["contract_version"] == "1.0"
            and claim["tenant_id"] == tenant and claim["audience"] == AUDIENCE
            and claim["policy_digest"] == digest(policy) and claim["kind"] == kind == key["kind"]
            and claim["participant_id"] == resolved["participant_id"]
            and type(claim["participant_revision"]) is int
            and claim["participant_revision"] == resolved["revision"]
            and type(claim["owner_revision"]) is type(resolved["owner_revision"])
            and claim["owner_revision"] == resolved["owner_revision"]
            and claim["case_id"] == request["case_id"] and key["authority_id"] != resolved["participant_id"],
            "incident_capability_grant_binding_mismatch")
    identifier(claim["grant_id"])
    allowed = _capabilities(claim["capabilities"], set(key["capabilities"]))
    require(request["capability"] in allowed, "incident_requested_capability_not_granted")
    issued, expires = map(timestamp, (claim["issued_at"], claim["expires_at"]))
    case = cases.inspect(request["case_id"])["state"]
    require(request["case_revision"] == case["revision"] and timestamp(case["updated_at"]) <= auth_start,
            "incident_capability_case_revision_mismatch")
    require(max(timestamp(case["opened_at"]), timestamp(resolved["at"])) <= issued
            <= auth_start <= at < auth_end <= expires
            and (expires - issued).total_seconds() <= MAX_AGE[kind],
            "incident_capability_grant_expired")
    receipt = {"record_type": "incident_capability_check", "contract_version": "1.0",
               "tenant_id": tenant, "case_id": request["case_id"], "case_revision": case["revision"],
               "participant_id": resolved["participant_id"], "participant_revision": resolved["revision"],
               "capability": request["capability"], "request_digest": digest(request),
               "grant_digest": digest(grant), "checked_at": now, "decision": "scope_verified",
               "live_authorization": False}
    return {**receipt, "receipt_digest": digest(receipt)}
