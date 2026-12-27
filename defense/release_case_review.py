"""Attach reviewed release evidence under the existing incident autonomy gate."""
from defense.discovery import require
from defense.engine import digest, timestamp
from defense.incident_autonomy import decide
from defense.incident_capabilities import _check_use
from defense.incident_cases import RELEASE_IMPACT_KIND
from defense.incident_triage import triage
from defense.inventory_adapters import exact
from defense.release_impact import review_release_impact

CAPABILITY = "case.evidence.add"
REVIEW_FIELDS = ("bundle", "discovery_profile", "discovery_at", "correlation_policy", "alerts",
                 "identity_policy", "identity_claims", "context_policy", "context_claims", "evaluated_at")


def _plan(cases, case_id, impact, review_inputs, recorded_at):
    exact(review_inputs, " ".join(REVIEW_FIELDS), "invalid_release_case_triage_inputs")
    case = cases.inspect(case_id)
    state = case["state"]
    owner = state.get("assignment", {}).get("lead_id")
    require(state["status"] in ("open", "triaged", "investigating") and owner is not None,
            "release_case_active_human_lead_required")
    brief = triage(cases, case_id, *(review_inputs[field] for field in REVIEW_FIELDS))
    require(case["anchor"] == brief["case_anchor"], "release_impact_case_anchor_mismatch")
    require(cases.tenant_id == impact["tenant_id"] and brief["application_id"] == impact["application_id"]
            and brief["asset_id"] == impact["workload_id"]
            and not any(gap["window"] == "after" and gap["reason"].startswith("workload_")
                        for gap in impact["review_gaps"]), "release_case_impact_scope_mismatch")
    require(max(timestamp(brief["evaluated_at"]), timestamp(impact["windows"]["after"]["as_of"]))
            <= timestamp(recorded_at), "release_case_recording_precedes_evidence")
    return {"record_type": "release_case_attachment_plan", "contract_version": "1.0",
            "tenant_id": cases.tenant_id, "case_id": case_id, "case_revision": state["revision"],
            "case_anchor": case["anchor"], "recorded_at": recorded_at, "owner_id": owner,
            "application_id": impact["application_id"], "workload_id": impact["workload_id"],
            "environment": impact["environment"], "impact_digest": impact["review_digest"],
            "impact_scope_digest": impact["scope_digest"], "triage_digest": brief["review_digest"],
            "causation_established": False, "live_authorization": False}


def prepare_attachment(cases, case_id, source, review_inputs, recorded_at):
    """Provide the exact plan that a human signs through the case authority chain."""
    impact = review_release_impact(*source)
    plan = _plan(cases, case_id, impact, review_inputs, recorded_at)
    return {"plan": plan, "payload_digest": digest(plan), "required_capability": CAPABILITY}


def _receipt(event):
    recorded = event["request"]
    return {"record_type": "release_case_attachment", "contract_version": "1.0",
            "tenant_id": recorded["tenant_id"], "case_id": recorded["case_id"],
            "previous_anchor": recorded["expected_anchor"], "journal_anchor": event["event_digest"],
            "case_revision": recorded["expected_revision"] + 1, "owner_id": recorded["owner_id"],
            "application_id": recorded["application_id"], "workload_id": recorded["workload_id"],
            "environment": recorded["environment"], "impact_digest": recorded["evidence"][0]["digest"],
            "causation_established": False, "live_authorization": False}


def attach_release_impact(cases, participants, source, review_inputs, plan, capability_policy, autonomy_policy,
                          signed_request, now):
    """Recompute the dossier and append an authorized evidence reference once."""
    exact(signed_request, "request auth grant approval", "invalid_release_case_authorization")
    request, auth, grant, approval = (signed_request[field] for field in ("request", "auth", "grant", "approval"))
    _check_use(request, cases.tenant_id)
    require(isinstance(plan, dict) and request["capability"] == CAPABILITY and approval is not None
            and request["payload_digest"] == digest(plan), "release_case_request_binding_mismatch")
    impact = review_release_impact(*source)
    require(cases.tenant_id == participants.tenant_id == impact["tenant_id"]
            and plan.get("impact_digest") == impact["review_digest"], "release_case_impact_scope_mismatch")
    authorization_digest = digest([signed_request, capability_policy, autonomy_policy])
    current = cases.inspect(request["case_id"])
    for event in current["history"]:
        recorded = event["request"]
        if recorded["request_id"] == request["request_id"]:
            require(event["kind"] == RELEASE_IMPACT_KIND and recorded["plan_digest"] == request["payload_digest"]
                    and recorded["authorization_digest"] == authorization_digest, "case_request_id_conflict")
            return _receipt(event)

    recomputed = _plan(cases, request["case_id"], impact, review_inputs, plan.get("recorded_at"))
    require(plan == recomputed and request["case_revision"] == plan["case_revision"],
            "release_case_plan_changed")
    decision = decide(participants, cases, capability_policy, autonomy_policy, request, auth, grant, now, approval)
    require(decision["decision"] == "approved_local_review" and decision["participant_id"] == plan["owner_id"],
            "release_case_lead_and_approval_required")
    require(max(timestamp(auth["payload"]["issued_at"]), timestamp(approval["payload"]["issued_at"]))
            <= timestamp(plan["recorded_at"]) <= timestamp(now), "release_case_recording_outside_authorization")
    recorded = cases._write(RELEASE_IMPACT_KIND, {
        "tenant_id": cases.tenant_id, "case_id": plan["case_id"], "request_id": request["request_id"],
        "at": plan["recorded_at"], "actor_id": plan["owner_id"], "owner_id": plan["owner_id"],
        "expected_revision": plan["case_revision"], "expected_anchor": plan["case_anchor"],
        "application_id": plan["application_id"], "workload_id": plan["workload_id"], "environment": plan["environment"],
        "evidence": [{"kind": RELEASE_IMPACT_KIND, "digest": impact["review_digest"]}],
        "plan_digest": request["payload_digest"], "authorization_digest": authorization_digest,
    })
    return _receipt(recorded["history"][-1])
