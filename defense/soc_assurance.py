"""Run synthetic regression cases against the workload isolation review gate."""
from defense.discovery import require
from defense.engine import ContractError, digest
from defense.inventory_adapters import exact, identifier, sequence
from defense.soc_workload_isolation import assess_isolation

REQUIRED = {"verified", "workload_isolation_controls_not_met", "workload_resource_limit_exceeded",
            "workload_isolation_evidence_binding_mismatch", "workload_isolation_evidence_expired"}


def assure(participants, cases, policy, suite):
    exact(suite, "record_type contract_version mode tenant_id suite_id cases", "invalid_soc_assurance_suite")
    require(suite["record_type"] == "soc_isolation_assurance_suite" and suite["contract_version"] == "1.0"
            and suite["mode"] == "synthetic_fixture" and suite["tenant_id"] == cases.tenant_id == participants.tenant_id,
            "soc_assurance_suite_scope_mismatch")
    identifier(suite["suite_id"])
    sequence(suite["cases"], 64, "soc_assurance_suite_limit")
    seen, exercised, results = set(), set(), []
    for row in suite["cases"]:
        exact(row, "case_id request evidence checked_at expected", "invalid_soc_assurance_case")
        cid = identifier(row["case_id"])
        expected = identifier(row["expected"])
        require(cid not in seen and expected in REQUIRED, "invalid_soc_assurance_expectation")
        seen.add(cid)
        exercised.add(expected)
        try:
            report = assess_isolation(participants, cases, policy, row["request"], row["evidence"], row["checked_at"])
            actual, receipt = "verified", report["review_digest"]
        except ContractError as exc:
            actual, receipt = str(exc), None
        results.append({"case_id": cid, "expected": expected, "actual": actual, "passed": actual == expected,
                        "review_digest": receipt})
    missing = sorted(REQUIRED - exercised)
    payload = {"record_type": "soc_isolation_assurance_report", "contract_version": "1.0",
               "tenant_id": suite["tenant_id"], "suite_id": suite["suite_id"], "suite_digest": digest(suite),
               "cases": results, "missing_expectations": missing,
               "status": "passed" if not missing and all(row["passed"] for row in results) else "failed",
               "live_authorization": False}
    return {**payload, "report_digest": digest(payload)}
