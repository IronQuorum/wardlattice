"""Review dependencies among pre-approved defensive fixture runs."""
import re

from defense.discovery import require
from defense.engine import digest, timestamp
from defense.inventory_adapters import exact, identifier, sequence
from defense.soc_validation_exchange import validate_lab_report
from defense.threat_model import model

HASH = re.compile("[0-9a-f]{64}")


def coordinate_reviews(participants, cases, threat_inputs, policy, plan, run_reports, at):
    """Return a case-scoped review board without scheduling or dispatching work."""
    now = timestamp(at)
    tenant = cases.tenant_id
    exact(policy, "tenant_id enabled approved_plan_digest max_evidence_age_seconds", "invalid_fixture_coordination_policy")
    require(policy["enabled"] is True and policy["tenant_id"] == tenant == participants.tenant_id,
            "fixture_coordination_disabled_or_tenant_mismatch")
    max_age = policy["max_evidence_age_seconds"]
    require(type(max_age) is int and 1 <= max_age <= 86400, "invalid_fixture_coordination_evidence_age")
    exact(plan, "record_type contract_version tenant_id case_id case_anchor threat_model_digest steps",
          "invalid_fixture_coordination_plan")
    require(plan["record_type"] == "soc_fixture_coordination_plan" and plan["contract_version"] == "1.0"
            and plan["tenant_id"] == tenant and digest(plan) == policy["approved_plan_digest"],
            "fixture_coordination_plan_binding_mismatch")
    state = cases.inspect(identifier(plan["case_id"]))
    require(plan["case_anchor"] == state["anchor"], "fixture_coordination_case_changed")
    threats = model(*threat_inputs)
    require(threats["tenant_id"] == tenant and digest(threats) == plan["threat_model_digest"]
            and timestamp(threat_inputs[-1]) <= now, "fixture_coordination_threat_model_changed")
    scenarios = {row["scenario_id"] for row in threats["scenarios"]}
    sequence(plan["steps"], 32, "fixture_coordination_step_limit")
    require(bool(plan["steps"]) and isinstance(run_reports, dict) and len(run_reports) <= len(plan["steps"]),
            "invalid_fixture_coordination_reports")
    statuses, times, runs = {}, {}, set()
    results = []
    for step in plan["steps"]:
        exact(step, "step_id scenario_id agent_id run_id lab_plan_digest depends_on", "invalid_fixture_coordination_step")
        step_id, scenario_id, agent_id, run_id = (identifier(step[k]) for k in ("step_id", "scenario_id", "agent_id", "run_id"))
        require(step_id not in statuses and run_id not in runs and scenario_id in scenarios
                and isinstance(step["lab_plan_digest"], str) and HASH.fullmatch(step["lab_plan_digest"]) is not None,
                "invalid_fixture_coordination_step_binding")
        runs.add(run_id)
        sequence(step["depends_on"], 31, "fixture_coordination_dependency_limit")
        dependency_ids = [identifier(dep) for dep in step["depends_on"]]
        require(len(dependency_ids) == len(set(dependency_ids)) and set(dependency_ids) <= statuses.keys(),
                "fixture_coordination_dependencies_not_ordered")
        held = [dep for dep in dependency_ids if statuses[dep] != "reviewed"]
        report_digest = None
        status = "awaiting_evidence"
        if held:
            require(step_id not in run_reports, "fixture_coordination_evidence_before_prerequisite")
            status = "prerequisite_pending"
        elif step_id in run_reports:
            report = run_reports[step_id]
            validate_lab_report(report)
            actor = participants.inspect(agent_id)
            participant = actor["participant"]
            seen = timestamp(report["evaluated_at"])
            require(actor["effective_status"] == "active" and participant["kind"] == "agent"
                    and report["tenant_id"] == tenant and report["case_id"] == plan["case_id"]
                    and report["case_anchor"] == plan["case_anchor"] and report["agent_id"] == agent_id
                    and type(report["agent_revision"]) is int and report["agent_revision"] == participant["revision"]
                    and type(report["owner_revision"]) is int and report["owner_revision"] == participant["owner_revision"]
                    and report["run_id"] == run_id and report["plan_digest"] == step["lab_plan_digest"],
                    "fixture_coordination_evidence_scope_or_actor_changed")
            require(max([timestamp(threat_inputs[-1])] + [times[dep] for dep in dependency_ids]) <= seen <= now
                    and (now - seen).total_seconds() <= max_age, "fixture_coordination_evidence_timeline_invalid")
            times[step_id], status, report_digest = seen, "reviewed", report["report_digest"]
        statuses[step_id] = status
        results.append({"step_id": step_id, "scenario_id": scenario_id, "agent_id": agent_id, "status": status,
                        "blocked_by": held, "report_digest": report_digest})
    require(run_reports.keys() <= statuses.keys(), "fixture_coordination_unknown_step")
    output = {"record_type": "soc_fixture_coordination_review", "contract_version": "1.0", "tenant_id": tenant,
              "case_id": plan["case_id"], "case_anchor": plan["case_anchor"], "plan_digest": digest(plan),
              "threat_model_digest": plan["threat_model_digest"], "steps": results, "status": "reviewed" if all(s == "reviewed" for s in statuses.values()) else "pending",
              "checked_at": at, "live_authorization": False}
    return {**output, "review_digest": digest(output)}
