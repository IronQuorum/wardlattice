"""Run an allowlisted defensive validation fixture after case-scope review."""
import re

from defense.discovery import require
from defense.engine import digest, timestamp
from defense.incident_autonomy import decide
from defense.incident_validation import validate_scenario
from defense.inventory_adapters import exact, identifier, sequence
from defense.signed_approval import _bytes
from defense.soc_workload_isolation import assess_isolation

HASH = re.compile("[0-9a-f]{64}")


def fixture_digest(replay):
    return digest(replay)


def review_fixture(participants, cases, policy, plan, access, isolation, replay, at):
    """Evaluate static fixtures in the existing temporary incident store."""
    tenant = cases.tenant_id
    exact(policy, "tenant_id enabled fixture_digests", "invalid_soc_fixture_lab_policy")
    require(policy["tenant_id"] == participants.tenant_id == tenant and policy["enabled"] is True,
            "soc_fixture_lab_stopped_or_out_of_scope")
    sequence(policy["fixture_digests"], 64, "soc_fixture_allowlist_limit")
    require(all(isinstance(item, str) and HASH.fullmatch(item) for item in policy["fixture_digests"])
            and len(set(policy["fixture_digests"])) == len(policy["fixture_digests"]),
            "invalid_soc_fixture_allowlist")
    exact(plan, "record_type contract_version tenant_id case_id case_anchor run_id policy_digest "
          "fixture_digest workload_request_digest workload_policy_digest", "invalid_soc_fixture_lab_plan")
    pinned_fixture = fixture_digest(replay)
    require(plan["record_type"] == "soc_fixture_lab_plan" and plan["contract_version"] == "1.0"
            and plan["tenant_id"] == tenant and plan["policy_digest"] == digest(policy)
            and plan["fixture_digest"] == pinned_fixture and pinned_fixture in policy["fixture_digests"],
            "soc_fixture_lab_plan_binding_mismatch")
    identifier(plan["run_id"])
    case_id = identifier(plan["case_id"])
    current = cases.inspect(case_id)
    require(current["anchor"] == plan["case_anchor"], "soc_fixture_lab_case_anchor_changed")
    capability_policy, autonomy_policy, request, auth, grant, approval = access
    require(request["case_id"] == case_id and request["capability"] == "case.review.recommend"
            and request["payload_digest"] == digest(plan), "soc_fixture_lab_capability_mismatch")
    authorization = decide(participants, cases, capability_policy, autonomy_policy, request, auth, grant, at, approval)
    require(authorization["decision"] == "approved_local_review" and authorization["approval_digest"] is not None,
            "soc_fixture_lab_approval_required")
    workload_policy, workload_request, signed_isolation = isolation
    require(plan["workload_request_digest"] == digest(workload_request)
            and plan["workload_policy_digest"] == digest(workload_policy)
            and workload_request["case_id"] == case_id and workload_request["case_anchor"] == plan["case_anchor"]
            and workload_request["agent_id"] == authorization["participant_id"], "soc_fixture_lab_workload_mismatch")
    reviewer = next((item for item in autonomy_policy["reviewer_keys"] if item["key_id"] == approval["key_id"]), None)
    authorities = capability_policy["identity_keys"] + capability_policy["capability_keys"]
    require(reviewer is not None and workload_policy["attestor_id"] != reviewer["participant_id"]
            and all(workload_policy["key_id"] != item["key_id"]
                    and _bytes(workload_policy["public_key"], 32) != _bytes(item["public_key"], 32)
                    for item in [reviewer, *authorities]),
            "soc_fixture_lab_attestor_not_independent")
    isolated = assess_isolation(participants, cases, workload_policy, workload_request, signed_isolation, at)
    require(isolated["decision"] == "isolation_evidence_verified"
            and timestamp(replay[0][-1]) <= timestamp(at), "soc_fixture_lab_isolation_or_timeline_invalid")
    validation = validate_scenario(*replay)
    require(validation["tenant_id"] == tenant and validation["status"] == "passed"
            and cases.inspect(case_id)["anchor"] == current["anchor"], "soc_fixture_lab_validation_binding_failed")
    result = {"record_type": "soc_fixture_lab_report", "contract_version": "1.0", "mode": "synthetic_fixture",
              "tenant_id": tenant, "case_id": case_id, "case_anchor": current["anchor"], "run_id": plan["run_id"],
              "agent_id": isolated["agent_id"], "agent_revision": signed_isolation["payload"]["agent_revision"],
              "owner_revision": signed_isolation["payload"]["owner_revision"],
              "plan_digest": digest(plan), "fixture_digest": pinned_fixture, "evaluated_at": at,
              "approval_digest": authorization["approval_digest"], "isolation_review_digest": isolated["review_digest"],
              "validation": validation, "live_authorization": False}
    return {**result, "report_digest": digest(result)}
