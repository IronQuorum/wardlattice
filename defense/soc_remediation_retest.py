"""Review an existing local visibility repair and bounded synthetic retest evidence."""
from defense.discovery import require
from defense.engine import digest, timestamp
from defense.inventory_adapters import exact, identifier
from defense.outcome_verification import followup, readback
from defense.post_incident_learning import _reviewer
from defense.signed_approval import REMEDIATION_RETEST_DOMAIN, _signature
from defense.visibility_remediation import CHANGES

SCOPE = ("tenant_id", "case_id", "scenario_id", "asset_id", "signal_id", "detection_id", "fixture_id")


def _check_report(report, case):
    require(isinstance(report, dict) and report.get("record_type") == "soc_purple_fixture_review"
            and report.get("contract_version") == "1.0" and report.get("mode") == "synthetic_fixture"
            and report.get("live_authorization") is False
            and report.get("review_digest") == digest({k: v for k, v in report.items() if k != "review_digest"}),
            "retest_invalid_fixture_report")
    require(report["tenant_id"] == case["state"]["tenant_id"] and report["case_id"] == case["state"]["case_id"]
            and any(event["event_digest"] == report["case_anchor"]
                    and timestamp(event["request"]["at"]) <= timestamp(report["evaluated_at"]) for event in case["history"]),
            "retest_case_anchor_mismatch")


def review_retest(cases, participants, case_id, review_policy, signed, before, after, local_execution, post_receipts, at):
    """Read existing evidence and emit only independently reviewed advisory feedback."""
    now = timestamp(at)
    case = cases.inspect(case_id)
    tenant = cases.tenant_id
    require(participants.tenant_id == tenant, "retest_tenant_mismatch")
    _check_report(before, case)
    _check_report(after, case)
    require(all(before[key] == after[key] for key in SCOPE) and type(before["expected_match"]) is bool
            and before["expected_match"] is after["expected_match"]
            and "signal_evidence_incomplete" in before["review_reasons"], "retest_fixture_scope_mismatch")

    path, execution_policy, execution_id, visibility_args, approval_store, request_id = local_execution
    new_bundle, new_evidence, new_at = post_receipts
    observed = readback(path, execution_policy, execution_id)
    record = observed["record"]
    proposal = record["decision"]["proposal"]
    require(observed["state"] == "active" and record["tenant_id"] == tenant and record["action"] in CHANGES
            and record["production_executed"] is False and proposal["asset_id"] == after["asset_id"]
            and proposal["signal_id"] == after["signal_id"] and proposal["assurance_digest"] == before["assurance_digest"],
            "retest_local_readback_scope_mismatch")
    require(timestamp(before["evaluated_at"]) <= timestamp(record["dispatched_at"])
            < timestamp(new_at) <= timestamp(after["evaluated_at"]) <= now, "retest_timeline_mismatch")
    evaluated = followup(path, execution_policy, execution_id, visibility_args, approval_store, request_id,
                         new_bundle, new_evidence, new_at)
    signal = evaluated["signal_followup"]
    require(evaluated["readback_digest"] == digest(observed) and signal["new_assurance_digest"] == after["assurance_digest"],
            "retest_followup_binding_mismatch")

    exact(signed, "key_id payload signature", "invalid_retest_review_envelope")
    key = _reviewer(review_policy, tenant, signed["key_id"])
    claim = signed["payload"]
    exact(claim, "record_type contract_version tenant_id case_id case_anchor policy_digest before_digest after_digest "
          "followup_digest reviewer_id reviewer_revision issued_at expires_at", "invalid_retest_review")
    _signature(key["public_key"], REMEDIATION_RETEST_DOMAIN, claim, signed["signature"])
    require(claim["record_type"] == "soc_remediation_retest_review" and claim["contract_version"] == "1.0"
            and claim["tenant_id"] == tenant and claim["case_id"] == case_id and claim["case_anchor"] == case["anchor"]
            and claim["policy_digest"] == digest(review_policy) and claim["before_digest"] == before["review_digest"]
            and claim["after_digest"] == after["review_digest"] and claim["followup_digest"] == digest(evaluated)
            and "review_detection_mapping" in key["topics"], "retest_review_binding_mismatch")
    reviewer = identifier(claim["reviewer_id"])
    participants_in_case = {event["request"]["actor_id"] for event in case["history"]}
    participants_in_case.update(event["request"][field] for event in case["history"] if event["kind"] == "handoff"
                                for field in ("sender_id", "recipient_id"))
    participants_in_case.update(case["state"].get("assignment", {}).values())
    require(reviewer == key["reviewer_id"] and reviewer not in participants_in_case
            and reviewer not in (record["approval_subject"], proposal["proposer_id"])
            and digest(key["public_key"]) != record["approval_signer_key_digest"], "retest_review_not_independent")
    person = participants.inspect(reviewer)
    actor = person["participant"]
    require(person["effective_status"] == "active" and actor["kind"] == "human"
            and type(claim["reviewer_revision"]) is int and actor["revision"] == claim["reviewer_revision"],
            "retest_reviewer_inactive")
    issued, expiration = map(timestamp, (claim["issued_at"], claim["expires_at"]))
    require(max(timestamp(after["evaluated_at"]), timestamp(case["state"]["updated_at"]), timestamp(actor["at"]))
            <= issued <= now < expiration and (expiration - issued).total_seconds() <= review_policy["max_review_seconds"],
            "retest_review_expired")
    require(cases.inspect(case_id)["anchor"] == case["anchor"]
            and digest(readback(path, execution_policy, execution_id)) == digest(observed), "retest_source_changed")

    visible = (signal["status"] == "post_plan_signal_observed" and after["status"] == "linked_fixture_evidence"
               and after["observed_match"] is after["expected_match"] and after["review_reasons"] == [])
    output = {"record_type": "soc_remediation_retest_result", "contract_version": "1.0", "tenant_id": tenant,
              "case_id": case_id, "case_anchor": case["anchor"], "execution_id": execution_id,
              "before_digest": before["review_digest"], "after_digest": after["review_digest"],
              "followup_digest": digest(evaluated), "review_digest": digest(signed),
              "status": "reviewed_fixture_improvement" if visible else "reviewed_recovery_not_established",
              "candidate": {"topic": "review_detection_mapping", "detection_id": after["detection_id"],
                            "requires_separate_review": True, "training_eligible": False} if visible else None,
              "production_remediation_verified": False, "incident_closed": False, "live_authorization": False}
    return {**output, "report_digest": digest(output)}
