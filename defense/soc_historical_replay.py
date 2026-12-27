"""Compare as-of defensive case metrics with declared regression expectations."""
from defense.discovery import require
from defense.engine import digest, timestamp
from defense.incident_metrics import MAX_REPORT_CASES, dashboard_windows
from defense.inventory_adapters import exact, identifier, sequence

COUNTS = {"included_cases", "cases_reopened", "cases_with_human_lead", "cases_with_disposition_reference",
          "completed_triages", "completed_resolutions"}


def replay_metrics(cases, policy, plan):
    exact(plan, "record_type contract_version tenant_id plan_id policy_digest checkpoints",
          "invalid_soc_replay_plan")
    require(plan["record_type"] == "soc_historical_replay_plan" and plan["contract_version"] == "1.0"
            and plan["tenant_id"] == cases.tenant_id and plan["policy_digest"] == digest(policy),
            "soc_replay_scope_mismatch")
    identifier(plan["plan_id"])
    sequence(plan["checkpoints"], 16, "soc_replay_checkpoint_limit")
    checkpoints = plan["checkpoints"]
    require(bool(checkpoints), "soc_replay_empty")
    identifiers = set()
    prior = None
    for checkpoint in checkpoints:
        exact(checkpoint, "checkpoint_id window_start as_of expected_counts", "invalid_soc_replay_checkpoint")
        key = identifier(checkpoint["checkpoint_id"])
        at = timestamp(checkpoint["as_of"])
        require(key not in identifiers and (prior is None or at > prior), "soc_replay_checkpoint_order")
        identifiers.add(key)
        prior = at
        expected = checkpoint["expected_counts"]
        require(isinstance(expected, dict) and bool(expected) and set(expected) <= COUNTS
                and all(type(value) is int and 0 <= value <= MAX_REPORT_CASES for value in expected.values()),
                "invalid_soc_replay_counts")
    reports = dashboard_windows(cases, policy, [(point["window_start"], point["as_of"]) for point in checkpoints])
    results = []
    for checkpoint, report in zip(checkpoints, reports):
        metrics = report["metrics"]
        counts = {key: metrics[key] for key in COUNTS if key in metrics}
        counts.update(completed_triages=metrics["time_to_first_triage"]["completed"],
                      completed_resolutions=metrics["time_to_first_resolution"]["completed"])
        mismatches = {key: {"expected": expected, "observed": counts[key]}
                      for key, expected in sorted(checkpoint["expected_counts"].items()) if counts[key] != expected}
        results.append({"checkpoint_id": checkpoint["checkpoint_id"], "as_of": checkpoint["as_of"],
                        "dashboard_digest": report["report_digest"], "counts": counts, "mismatches": mismatches})
    output = {"record_type": "soc_historical_replay_report", "contract_version": "1.0",
              "tenant_id": cases.tenant_id, "plan_digest": digest(plan), "checkpoints": results,
              "status": "failed" if any(item["mismatches"] for item in results) else "passed",
              "live_authorization": False}
    return {**output, "replay_digest": digest(output)}
