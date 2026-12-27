"""Default-deny case action modes and independently reviewed local decisions."""
from defense.discovery import require
from defense.engine import digest, timestamp
from defense.incident_capabilities import CAPABILITIES, _capabilities, verify_use
from defense.inventory_adapters import exact, identifier, sequence
from defense.signed_approval import CASE_ACTION_APPROVAL_DOMAIN, _bytes, _signature

UNATTENDED_REVIEW = {"case.read", "case.review.recommend"}
MODES = {"denied", "within_scope", "requires_approval"}


def _rules(policy, capability_policy, tenant):
    exact(policy, "record_type contract_version tenant_id policy_id capability_policy_digest "
          "max_approval_seconds rules reviewer_keys", "invalid_incident_autonomy_policy")
    require(policy["record_type"] == "incident_autonomy_policy" and policy["contract_version"] == "1.0"
            and policy["tenant_id"] == tenant and policy["capability_policy_digest"] == digest(capability_policy),
            "incident_autonomy_policy_binding_mismatch")
    identifier(policy["policy_id"])
    require(type(policy["max_approval_seconds"]) is int and 1 <= policy["max_approval_seconds"] <= 300,
            "invalid_incident_autonomy_approval_window")
    sequence(policy["rules"], 32, "incident_autonomy_rule_limit")
    rules = {}
    for record in policy["rules"]:
        exact(record, "kind capability mode", "invalid_incident_autonomy_rule")
        kind, action, mode = (identifier(record[k]) for k in ("kind", "capability", "mode"))
        require(kind in CAPABILITIES and action in CAPABILITIES[kind] and mode in MODES
                and (kind, action) not in rules, "invalid_incident_autonomy_rule")
        require(mode != "within_scope" or action in UNATTENDED_REVIEW, "incident_autonomy_review_floor")
        rules[(kind, action)] = mode

    infrastructure_keys = [key for name in ("identity_keys", "capability_keys") for key in capability_policy[name]]
    ids = {key["key_id"] for key in infrastructure_keys}
    raw_keys = {_bytes(key["public_key"], 32) for key in infrastructure_keys}
    sequence(policy["reviewer_keys"], 32, "incident_autonomy_reviewer_limit")
    reviewers = {}
    for entry in policy["reviewer_keys"]:
        exact(entry, "key_id participant_id public_key capabilities", "invalid_incident_autonomy_reviewer")
        kid = identifier(entry["key_id"])
        identifier(entry["participant_id"])
        key = _bytes(entry["public_key"], 32)
        require(kid not in ids and key not in raw_keys, "incident_autonomy_reviewer_key_not_independent")
        _capabilities(entry["capabilities"], CAPABILITIES["human"] | CAPABILITIES["agent"])
        ids.add(kid)
        raw_keys.add(key)
        reviewers[kid] = entry
    return rules, reviewers


def _approve(participants, request, use_receipt, actor, signed, reviewers, policy, at):
    exact(signed, "key_id payload signature", "invalid_incident_autonomy_approval_envelope")
    key = reviewers.get(identifier(signed["key_id"]))
    require(key is not None and request["capability"] in key["capabilities"], "incident_autonomy_reviewer_not_allowed")
    claim = signed["payload"]
    exact(claim, "record_type contract_version approval_id tenant_id policy_digest request_digest "
          "grant_digest reviewer_id reviewer_revision decision issued_at expires_at",
          "invalid_incident_autonomy_approval")
    _signature(key["public_key"], CASE_ACTION_APPROVAL_DOMAIN, claim, signed["signature"])
    reviewer_id = identifier(claim["reviewer_id"])
    require(reviewer_id == key["participant_id"] and reviewer_id not in (actor["participant_id"], actor["owner_id"]),
            "incident_autonomy_reviewer_not_independent")
    view = participants.inspect(reviewer_id)
    reviewer = view["participant"]
    require(view["effective_status"] == "active" and reviewer["kind"] == "human"
            and type(claim["reviewer_revision"]) is int and claim["reviewer_revision"] == reviewer["revision"],
            "incident_autonomy_reviewer_inactive")
    identifier(claim["approval_id"])
    require(claim["record_type"] == "incident_action_approval" and claim["contract_version"] == "1.0"
            and claim["tenant_id"] == policy["tenant_id"] and claim["policy_digest"] == digest(policy)
            and claim["request_digest"] == use_receipt["request_digest"]
            and claim["grant_digest"] == use_receipt["grant_digest"]
            and claim["decision"] == "approve", "incident_autonomy_approval_binding_mismatch")
    issued, expires, now = map(timestamp, (claim["issued_at"], claim["expires_at"], at))
    require(max(timestamp(actor["at"]), timestamp(reviewer["at"])) <= issued <= now < expires
            and (expires - issued).total_seconds() <= policy["max_approval_seconds"],
            "incident_autonomy_approval_expired")
    return digest(signed)


def decide(participants, cases, capability_policy, policy, request, auth, grant, now, approval=None):
    """Verify exact capability scope, then apply configured autonomy and a review floor."""
    verified = verify_use(participants, cases, capability_policy, request, auth, grant, now)
    rules, reviewers = _rules(policy, capability_policy, participants.tenant_id)
    view = participants.inspect(verified["participant_id"])
    actor = view["participant"]
    require(view["effective_status"] == "active" and actor["revision"] == verified["participant_revision"],
            "incident_autonomy_participant_changed")
    mode = rules.get((actor["kind"], request["capability"]), "denied")
    approval_digest = None
    decision = "denied"
    if mode == "within_scope":
        decision = "scope_review_allowed"
    elif mode == "requires_approval":
        if approval is None:
            decision = "approval_required"
        else:
            approval_digest = _approve(participants, request, verified, actor, approval, reviewers, policy, now)
            decision = "approved_local_review"
    result = {"record_type": "incident_autonomy_decision", "contract_version": "1.0",
              "tenant_id": verified["tenant_id"], "case_id": verified["case_id"],
              "case_revision": verified["case_revision"], "participant_id": actor["participant_id"],
              "capability": verified["capability"], "policy_digest": digest(policy),
              "capability_receipt_digest": verified["receipt_digest"], "approval_digest": approval_digest,
              "configured_mode": mode, "decision": decision, "checked_at": now, "live_authorization": False}
    return {**result, "decision_digest": digest(result)}
