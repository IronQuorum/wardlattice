"""Run a signed, case-scoped task through one fixed defensive SOC role."""

from defense.collection_runtime import utc_now
from defense.discovery import require
from defense.engine import digest, timestamp
from defense.incident_autonomy import decide
from defense.incident_evidence_graph import evidence_graph
from defense.incident_hunt import hunt
from defense.incident_playbooks import dry_run, rollback
from defense.incident_triage import triage
from defense.inventory_adapters import exact, identifier, sequence
from defense.soc_agent_model import MODEL_TASKS, review_with_model


REVIEW_FIELDS = (
    "bundle", "discovery_profile", "discovery_at", "correlation_policy", "alerts",
    "identity_policy", "identity_claims", "context_policy", "context_claims", "evaluated_at",
)
PLAYBOOK_FIELDS = ("playbook_policy", "playbook", "initial")
ROLE_FIELDS = {
    "triage": (),
    "investigation": (),
    "hunting": ("hunt_policy", "hunt_request", "telemetry"),
    "response": PLAYBOOK_FIELDS,
    "recovery": (*PLAYBOOK_FIELDS, "simulation", "applied_state", "observed_state"),
}


def _bindings(policy, tenant, autonomy_policy):
    exact(policy, "record_type contract_version tenant_id autonomy_policy_digest bindings",
          "invalid_soc_agent_policy")
    require(policy["record_type"] == "soc_agent_policy" and policy["contract_version"] == "1.0"
            and policy["tenant_id"] == tenant and policy["autonomy_policy_digest"] == digest(autonomy_policy),
            "soc_agent_policy_scope_mismatch")
    sequence(policy["bindings"], 128, "soc_agent_binding_limit")
    require(policy["bindings"], "soc_agent_bindings_empty")
    assignments = {}
    for binding in policy["bindings"]:
        exact(binding, "participant_id role", "invalid_soc_agent_binding")
        agent = identifier(binding["participant_id"])
        role = identifier(binding["role"])
        require(agent not in assignments and role in ROLE_FIELDS, "invalid_soc_agent_binding")
        assignments[agent] = role
    return assignments


def _recovery(cases, case_id, review, policy, playbook, initial, simulation, applied, observed):
    expected = rollback(cases, case_id, review, policy, playbook, initial, simulation, applied)
    restored = expected["after"]
    exact(observed, "record_type contract_version tenant_id case_id case_anchor markers",
          "invalid_soc_agent_recovery_readback")
    require(all(observed[field] == restored[field] for field in restored if field != "markers"),
            "soc_agent_recovery_scope_mismatch")
    observed_digest = digest(observed)
    expected_digest = digest(restored)
    status = "matching_readback" if observed_digest == expected_digest else "review_required"
    return {
        "record_type": "soc_agent_recovery_review",
        "contract_version": "1.0",
        "mode": "simulation",
        "status": status,
        "tenant_id": restored["tenant_id"],
        "case_id": case_id,
        "case_anchor": restored["case_anchor"],
        "simulation_digest": expected["simulation_digest"],
        "rollback_digest": expected["rollback_digest"],
        "expected_state_digest": expected_digest,
        "observed_state_digest": observed_digest,
        "live_authorization": False,
    }


def _review(role, cases, case_id, evidence, inputs):
    if role == "triage":
        return triage(cases, case_id, *evidence)
    if role == "investigation":
        return evidence_graph(cases, case_id, *evidence)
    if role == "hunting":
        return hunt(cases, case_id, evidence, *inputs)
    if role == "response":
        return dry_run(cases, case_id, evidence, *inputs)
    return _recovery(cases, case_id, evidence, *inputs)


def run_agent(cases, participants, policy, capability_policy, autonomy_policy, task, authorization,
              clock=utc_now, *, model_policy=None, model_chat=None):
    """Authorize an exact task, review its evidence and release a read-only result."""
    tenant = cases.tenant_id
    require(participants.tenant_id == tenant, "soc_agent_store_scope_mismatch")
    assignments = _bindings(policy, tenant, autonomy_policy)
    ai_task = isinstance(task, dict) and task.get("contract_version") == "1.1"
    ai_configured = model_policy is not None and model_chat is not None
    require(ai_task == ai_configured and (model_policy is None) == (model_chat is None),
            "soc_agent_model_configuration_mismatch")
    task_fields = ("record_type contract_version tenant_id case_id case_anchor role agent_policy_digest "
                   "evidence inputs")
    exact(task, task_fields + (" model_review" if ai_task else ""), "invalid_soc_agent_task")
    case_id = identifier(task["case_id"])
    role = identifier(task["role"])
    require(task["record_type"] == "soc_agent_task" and task["contract_version"] in ("1.0", "1.1")
            and task["tenant_id"] == tenant and role in ROLE_FIELDS
            and task["agent_policy_digest"] == digest(policy), "soc_agent_task_scope_mismatch")
    require(not ai_task or role in MODEL_TASKS, "soc_agent_model_role_unavailable")
    exact(task["evidence"], " ".join(REVIEW_FIELDS), "invalid_soc_agent_evidence")
    exact(task["inputs"], " ".join(ROLE_FIELDS[role]), "invalid_soc_agent_role_inputs")
    exact(authorization, "request auth grant approval", "invalid_soc_agent_authorization")
    request = authorization["request"]
    exact(request, "tenant_id case_id case_revision request_id capability payload_digest",
          "invalid_soc_agent_request")
    capability = "case.review.recommend" if role == "response" else "case.read"
    require(request["tenant_id"] == tenant and request["case_id"] == case_id
            and request["capability"] == capability and request["payload_digest"] == digest(task),
            "soc_agent_request_binding_mismatch")

    def authorize(at):
        result = decide(participants, cases, capability_policy, autonomy_policy,
                        request, authorization["auth"], authorization["grant"], at,
                        authorization["approval"])
        require(assignments.get(result["participant_id"]) == role, "soc_agent_role_not_assigned")
        participant = participants.inspect(result["participant_id"])
        require(participant["effective_status"] == "active" and participant["participant"]["kind"] == "agent",
                "soc_agent_identity_not_active")
        if role == "response":
            require(result["decision"] == "approved_local_review", "soc_agent_response_approval_required")
        else:
            require(result["decision"] in {"scope_review_allowed", "approved_local_review"},
                    "soc_agent_review_denied")
        require(cases.inspect(case_id)["anchor"] == task["case_anchor"], "soc_agent_case_anchor_changed")
        return result

    at = clock()
    authorize(at)
    require(timestamp(task["evidence"]["evaluated_at"]) <= timestamp(at), "soc_agent_evidence_in_future")
    evidence = tuple(task["evidence"][field] for field in REVIEW_FIELDS)
    inputs = tuple(task["inputs"][field] for field in ROLE_FIELDS[role])
    report = _review(role, cases, case_id, evidence, inputs)
    require(report["case_anchor"] == task["case_anchor"], "soc_agent_result_scope_mismatch")
    model_review = None
    if ai_task:
        model_review = review_with_model(cases, task, report, model_policy, model_chat,
                                         lambda: authorize(clock()))
    decision = authorize(clock())
    result = {
        "record_type": "soc_agent_result",
        "contract_version": "1.0",
        "mode": "advisory",
        "tenant_id": tenant,
        "case_id": case_id,
        "case_anchor": task["case_anchor"],
        "case_revision": decision["case_revision"],
        "participant_id": decision["participant_id"],
        "role": role,
        "task_digest": request["payload_digest"],
        "authorization_digest": decision["decision_digest"],
        "approval_digest": decision["approval_digest"],
        "evaluated_at": decision["checked_at"],
        "result": report,
        "live_authorization": False,
    }
    if ai_task:
        result["contract_version"] = "1.1"
        result["model_review"] = model_review
    return {**result, "result_digest": digest(result)}
