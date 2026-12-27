"""Review accountable local SOC operating roles without granting capabilities."""
from defense.discovery import require
from defense.engine import digest
from defense.inventory_adapters import exact, identifier, sequence

ROLES = {"case_lead", "response_reviewer", "evidence_custodian", "escalation_owner"}
MODES = {"internal", "co_managed", "provider_assisted"}


def review_operating_model(participants, cases, model, case_id):
    exact(model, "record_type contract_version tenant_id model_id mode assignments", "invalid_soc_operating_model")
    tenant = participants.tenant_id
    require(model["record_type"] == "soc_operating_model" and model["contract_version"] == "1.0"
            and model["tenant_id"] == cases.tenant_id == tenant and model["mode"] in MODES,
            "soc_operating_model_scope_mismatch")
    identifier(model["model_id"])
    case = cases.inspect(identifier(case_id))
    sequence(model["assignments"], len(ROLES), "soc_operating_model_role_limit")
    owners, output = {}, []
    for assignment in model["assignments"]:
        exact(assignment, "role participant_id", "invalid_soc_role_assignment")
        role, pid = identifier(assignment["role"]), identifier(assignment["participant_id"])
        require(role in ROLES and role not in owners, "soc_role_duplicate_or_unknown")
        owners[role] = pid
    conflicting = owners.get("response_reviewer") in {
        pid for role, pid in owners.items() if role in {"case_lead", "escalation_owner"}}
    for role in sorted(ROLES):
        pid = owners.get(role)
        status = "unassigned"
        if pid is not None:
            entry = participants.inspect(pid)
            current = entry["participant"]
            status = "configured"
            if current["kind"] != "human" or entry["effective_status"] != "active":
                status = "ineligible_participant"
            elif role == "response_reviewer" and conflicting:
                status = "reviewer_not_independent"
            elif role == "case_lead" and case["state"].get("assignment", {}).get("lead_id") != pid:
                status = "case_assignment_mismatch"
        output.append({"role": role, "participant_id": pid, "status": status})
    result = {"record_type": "soc_ownership_review", "contract_version": "1.0", "tenant_id": tenant,
              "case_id": case_id, "case_anchor": case["anchor"], "operating_mode": model["mode"],
              "policy_digest": digest(model), "roles": output,
              "review_required": any(item["status"] != "configured" for item in output),
              "live_authorization": False}
    return {**result, "review_digest": digest(result)}
