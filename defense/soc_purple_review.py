"""Correlate existing synthetic lab, telemetry mapping and Sigma replay evidence."""
from defense.continuous_risk import CASE_FIELDS
from defense.discovery import require
from defense.engine import digest, timestamp
from defense.inventory_adapters import exact, identifier
from defense.threat_coverage import evaluate
from scripts.run_detection_tests import evaluate_condition


def correlate_fixture(coverage_case, catalog, coordination, plan, rule, event):
    """Review one case-bound synthetic fixture against a configured detection."""
    exact(plan, "record_type contract_version mode coordination_digest case_inputs_digest catalog_digest step_id "
          "asset_id signal_id rule_id rule_digest fixture_id event_digest", "invalid_purple_fixture_plan")
    exact(coverage_case, CASE_FIELDS, "invalid_purple_coverage_case")
    require(plan["record_type"] == "soc_purple_fixture_plan" and plan["contract_version"] == "1.0"
            and plan["mode"] == "synthetic_fixture" and plan["case_inputs_digest"] == digest(coverage_case)
            and plan["catalog_digest"] == digest(catalog) and plan["coordination_digest"] == digest(coordination)
            and plan["rule_digest"] == digest(rule) and plan["event_digest"] == digest(event),
            "purple_fixture_plan_binding_mismatch")
    require(isinstance(coordination, dict) and coordination.get("record_type") == "soc_fixture_coordination_review"
            and coordination.get("live_authorization") is False
            and coordination.get("review_digest") == digest({k: v for k, v in coordination.items() if k != "review_digest"}),
            "purple_fixture_coordination_invalid")
    sid, aid, signal_id, rule_id, fixture_id = (identifier(plan[name]) for name in
                                                ("step_id", "asset_id", "signal_id", "rule_id", "fixture_id"))
    step = next((item for item in coordination["steps"] if item["step_id"] == sid), None)
    require(step is not None and step["status"] == "reviewed" and step["report_digest"] is not None,
            "purple_fixture_step_not_reviewed")

    coverage = evaluate(*(coverage_case[name] for name in CASE_FIELDS.split()[:7]), catalog,
                        *(coverage_case[name] for name in CASE_FIELDS.split()[7:]))
    require(coverage["tenant_id"] == coordination["tenant_id"]
            and coverage["threat_model_digest"] == coordination["threat_model_digest"]
            and timestamp(coverage["evaluated_at"]) <= timestamp(coordination["checked_at"]),
            "purple_fixture_coverage_binding_mismatch")
    row = next((item for item in coverage["results"] if item["scenario"]["scenario_id"] == step["scenario_id"]), None)
    require(row is not None, "purple_fixture_scenario_missing")
    delivered = next((item for item in row["signals"] if item["asset_id"] == aid and item["signal_id"] == signal_id),
                     None)
    mapped = next((item for item in row["detections"] if item["asset_id"] == aid and item["detection_id"] == rule_id),
                  None)
    entry = next((item for item in catalog["detections"] if item["id"] == rule_id), None)
    require(entry is not None and isinstance(rule, dict) and rule.get("id") == rule_id and isinstance(event, dict)
            and entry.get("type", "sigma") == "sigma" and entry["lifecycle"] != "deprecated",
            "purple_fixture_detection_not_configured")
    positive, negative = entry["testing"]["positive"], entry["testing"]["negative"]
    require((fixture_id in positive) != (fixture_id in negative), "purple_fixture_unknown_or_ambiguous_catalog_case")
    expected = fixture_id in positive
    observed, reasons = None, []
    if mapped is None:
        reasons.append("detection_not_mapped")
    elif mapped["status"] != "prerequisites_observed":
        reasons.append("detection_mapping_requires_review")
    if delivered is None or delivered["status"] != "usable_observed" or delivered["review_required"]:
        reasons.append("signal_evidence_incomplete")
    try:
        observed = evaluate_condition(event, rule)
        if observed != expected:
            reasons.append("fixture_replay_expectation_failed")
    except ValueError:
        reasons.append("fixture_replay_unsupported")
    report = {"record_type": "soc_purple_fixture_review", "contract_version": "1.0", "mode": "synthetic_fixture",
              "tenant_id": coordination["tenant_id"], "case_id": coordination["case_id"],
              "case_anchor": coordination["case_anchor"], "plan_digest": digest(plan),
              "fixture_report_digest": step["report_digest"], "coverage_digest": digest(coverage),
              "assurance_digest": coverage["assurance_digest"],
              "step_id": sid, "scenario_id": step["scenario_id"], "asset_id": aid, "signal_id": signal_id,
              "detection_id": rule_id, "fixture_id": fixture_id, "expected_match": expected,
              "observed_match": observed, "review_reasons": reasons,
              "status": "linked_fixture_evidence" if not reasons else "review_required",
              "evaluated_at": coordination["checked_at"], "live_authorization": False}
    return {**report, "review_digest": digest(report)}
