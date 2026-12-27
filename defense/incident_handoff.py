"""Explicit participant handoff and human takeover of a local incident case."""
from defense.discovery import require
from defense.engine import digest, timestamp
from defense.incident_capabilities import verify_use
from defense.inventory_adapters import exact, identifier


def _proposal(cases, participants, handoff, at):
    exact(handoff, "record_type contract_version tenant_id case_id case_anchor case_revision "
          "handoff_id mode sender_id recipient_id issued_at expires_at", "invalid_incident_handoff")
    require(handoff["record_type"] == "incident_handoff" and handoff["contract_version"] == "1.0"
            and handoff["tenant_id"] == cases.tenant_id == participants.tenant_id,
            "incident_handoff_tenant_mismatch")
    identifier(handoff["handoff_id"])
    sender, recipient = (identifier(handoff[key]) for key in ("sender_id", "recipient_id"))
    start, stop, now = map(timestamp, (handoff["issued_at"], handoff["expires_at"], at))
    require(start <= now < stop and (stop - start).total_seconds() <= 300, "incident_handoff_expired")
    case = cases.inspect(identifier(handoff["case_id"]))
    require(timestamp(case["state"]["updated_at"]) <= start and case["anchor"] == handoff["case_anchor"]
            and type(handoff["case_revision"]) is int and case["state"]["revision"] == handoff["case_revision"]
            and case["state"]["status"] in ("open", "triaged", "investigating"),
            "incident_handoff_case_binding_mismatch")
    people = [participants.inspect(pid) for pid in (sender, recipient)]
    require(all(view["effective_status"] == "active" for view in people), "incident_handoff_participant_inactive")
    left, right = [view["participant"] for view in people]
    require(left["kind"] == "human", "incident_handoff_human_issuer_required")
    mode = handoff["mode"]
    if mode == "shift":
        require(sender != recipient and right["kind"] == "human", "incident_handoff_shift_requires_humans")
    elif mode == "delegate_review":
        require(right["kind"] == "agent" and right["owner_id"] == sender, "incident_handoff_agent_owner_mismatch")
    elif mode == "takeover":
        require(sender == recipient and right["kind"] == "human", "incident_handoff_human_takeover_required")
    else:
        require(False, "invalid_incident_handoff_mode")


def _check(cases, participants, policy, handoff, signed, capability, expected, at):
    exact(signed, "request identity grant", "invalid_incident_handoff_signature_set")
    request = signed["request"]
    require(isinstance(request, dict) and request.get("capability") == capability
            and request.get("payload_digest") == digest(handoff) and request.get("case_id") == handoff["case_id"]
            and request.get("case_revision") == handoff["case_revision"], "incident_handoff_request_binding_mismatch")
    receipt = verify_use(participants, cases, policy, request, signed["identity"], signed["grant"], at)
    require(receipt["participant_id"] == expected, "incident_handoff_actor_mismatch")
    return receipt


def accept(cases, participants, policy, handoff, offer, acceptance, at):
    """Record an exact accepted shift or delegation after verifying both participants."""
    _proposal(cases, participants, handoff, at)
    require(handoff["mode"] in ("shift", "delegate_review"), "incident_handoff_acceptance_mode")
    offered = _check(cases, participants, policy, handoff, offer, "case.handoff.offer", handoff["sender_id"], at)
    accepted = _check(cases, participants, policy, handoff, acceptance, "case.handoff.accept", handoff["recipient_id"], at)
    return _commit(cases, handoff, acceptance["request"]["request_id"], [offered, accepted], at)


def takeover(cases, participants, policy, handoff, authorization, at):
    """Record an independently scoped human takeover and clear the current delegate."""
    _proposal(cases, participants, handoff, at)
    require(handoff["mode"] == "takeover", "incident_handoff_takeover_mode")
    verified = _check(cases, participants, policy, handoff, authorization,
                      "case.handoff.takeover", handoff["recipient_id"], at)
    return _commit(cases, handoff, authorization["request"]["request_id"], [verified], at)


def _commit(cases, handoff, request_id, receipts, at):
    reference = digest([handoff, [receipt["receipt_digest"] for receipt in receipts]])
    record = {"tenant_id": handoff["tenant_id"], "case_id": handoff["case_id"], "request_id": request_id,
              "actor_id": handoff["recipient_id"], "at": at, "evidence": [],
              "expected_revision": handoff["case_revision"], "mode": handoff["mode"],
              "sender_id": handoff["sender_id"], "recipient_id": handoff["recipient_id"],
              "verification_digest": reference}
    result = cases._write("handoff", record)
    return {"handoff_id": handoff["handoff_id"], "case_anchor": result["anchor"],
            "verification_digest": reference, "assignment": result["state"]["assignment"],
            "case_revision": result["state"]["revision"], "live_authorization": False}
