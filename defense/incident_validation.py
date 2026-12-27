"""Validate defensive incident handling in an isolated synthetic case store."""
from pathlib import Path
import tempfile

from defense.discovery import require
from defense.engine import digest
from defense.incident_cases import IncidentCases
from defense.incident_correlation import correlate, materialize
from defense.incident_evidence_graph import evidence_graph
from defense.incident_playbooks import dry_run, rollback
from defense.incident_triage import triage
from defense.inventory_adapters import exact, identifier, sequence

MAX_VALIDATION_CASES = 32


def validate_scenario(review_inputs, scenario, playbook_policy, playbook):
    """Check correlation, triage, case evidence and synthetic rollback with no existing store."""
    exact(scenario, "record_type contract_version mode tenant_id scenario_id expected_case_count "
          "expected_unmatched_reasons expected_simulated_steps", "invalid_incident_validation_scenario")
    require(scenario["record_type"] == "incident_validation_scenario" and scenario["contract_version"] == "1.0"
            and scenario["mode"] == "synthetic_fixture", "incident_validation_fixture_only")
    scenario_id = identifier(scenario["scenario_id"])
    expected = scenario["expected_case_count"]
    simulated = scenario["expected_simulated_steps"]
    require(type(expected) is int and 0 <= expected <= MAX_VALIDATION_CASES
            and type(simulated) is int and 0 <= simulated <= 64 and (expected > 0 or simulated == 0), "incident_validation_expectation_bounds")
    sequence(scenario["expected_unmatched_reasons"], 32, "incident_validation_unmatched_limit")
    expected_reasons = {identifier(item) for item in scenario["expected_unmatched_reasons"]}
    require(len(expected_reasons) == len(scenario["expected_unmatched_reasons"]),
            "incident_validation_duplicate_expectation")

    (bundle, profile, discovery_at, correlation_policy, alerts, _identity_policy, _identity_claims,
     _context_policy, _context_claims, at) = review_inputs
    correlation_inputs = (bundle, profile, discovery_at, correlation_policy, alerts, at)
    plan = correlate(*correlation_inputs)
    tenant = plan["tenant_id"]
    require(scenario["tenant_id"] == tenant, "incident_validation_tenant_mismatch")
    proposals = sum(group["case_creation"] is not None for group in plan["groups"])
    require(proposals == expected, "incident_validation_case_count_mismatch")
    require({row["reason"] for row in plan["unmatched_alerts"]} == expected_reasons,
            "incident_validation_unmatched_reason_mismatch")

    checks = []
    with tempfile.TemporaryDirectory(prefix="wardlattice-incident-fixture-") as temporary:
        cases = IncidentCases.initialize(Path(temporary) / "simulation.sqlite", tenant)
        applied = materialize(cases, *correlation_inputs)
        repeated = materialize(cases, *correlation_inputs)
        require(applied == repeated and len(cases.list(limit=MAX_VALIDATION_CASES)["cases"]) == expected,
                "incident_validation_case_replay_mismatch")
        for created in applied["case_creations"]:
            case_id = created["case_id"]
            before = cases.inspect(case_id)
            brief = triage(cases, case_id, *review_inputs)
            graph = evidence_graph(cases, case_id, *review_inputs)
            require(brief["case_anchor"] == graph["case_anchor"] == before["anchor"]
                    and graph["triage_review_digest"] == brief["review_digest"],
                    "incident_validation_evidence_binding_mismatch")
            initial = {"record_type": "incident_playbook_simulation_state", "contract_version": "1.0",
                       "tenant_id": tenant, "case_id": case_id, "case_anchor": before["anchor"], "markers": []}
            run = dry_run(cases, case_id, review_inputs, playbook_policy, playbook, initial)
            count = sum(step["status"] == "simulated" for step in run["steps"])
            require(count == simulated, "incident_validation_step_count_mismatch")
            restored = rollback(cases, case_id, review_inputs, playbook_policy, playbook, initial, run, run["after"])
            require(restored["after"] == initial and cases.inspect(case_id) == before,
                    "incident_validation_rollback_or_state_mismatch")
            checks.append({"case_id": case_id, "case_anchor": before["anchor"],
                           "triage_digest": brief["review_digest"], "evidence_graph_digest": graph["evidence_graph_digest"],
                           "simulation_digest": run["simulation_digest"], "rollback_digest": restored["rollback_digest"],
                           "simulated_steps": count, "case_preserved": True})

    result = {"record_type": "incident_validation_report", "contract_version": "1.0", "mode": "synthetic_fixture",
              "tenant_id": tenant, "scenario_id": scenario_id, "status": "passed", "correlation_digest": plan["plan_digest"],
              "case_count": proposals, "unmatched_reasons": sorted(expected_reasons), "case_checks": checks,
              "case_creation_replay": "verified", "live_authorization": False}
    return {**result, "validation_digest": digest(result)}
