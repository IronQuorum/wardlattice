"""Serialize minimized, offline validation results for evidence consumers."""
import re

from defense.discovery import require
from defense.engine import digest, timestamp
from defense.inventory_adapters import exact, sequence

HASH = re.compile("[0-9a-f]{64}")
SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
DRIVER = "Wardlattice synthetic validation"
RULES = {"case_replay": "Incident case expectations verified",
         "case_evidence": "Triage, evidence linkage and rollback verified"}


def _hashed(value):
    return isinstance(value, str) and HASH.fullmatch(value) is not None


def validate_lab_report(report):
    exact(report, "record_type contract_version mode tenant_id case_id case_anchor run_id plan_digest fixture_digest "
          "evaluated_at agent_id agent_revision owner_revision approval_digest isolation_review_digest validation live_authorization report_digest",
          "invalid_validation_export_report")
    require(report["record_type"] == "soc_fixture_lab_report" and report["contract_version"] == "1.0"
            and report["mode"] == "synthetic_fixture" and report["live_authorization"] is False
            and report["report_digest"] == digest({k: v for k, v in report.items() if k != "report_digest"}),
            "validation_export_report_digest_mismatch")
    for field in ("report_digest", "plan_digest", "fixture_digest", "approval_digest", "isolation_review_digest"):
        require(_hashed(report[field]), "invalid_validation_export_digest")
    timestamp(report["evaluated_at"])
    run = report["validation"]
    exact(run, "record_type contract_version mode tenant_id scenario_id status correlation_digest case_count "
          "unmatched_reasons case_checks case_creation_replay live_authorization validation_digest",
          "invalid_validation_export_fixture")
    require(run["record_type"] == "incident_validation_report" and run["contract_version"] == "1.0"
            and run["tenant_id"] == report["tenant_id"] and run["mode"] == "synthetic_fixture"
            and run["status"] == "passed" and run["case_creation_replay"] == "verified"
            and run["live_authorization"] is False
            and run["validation_digest"] == digest({k: v for k, v in run.items() if k != "validation_digest"}),
            "invalid_validation_export_fixture_binding")
    sequence(run["case_checks"], 32, "validation_export_case_limit")
    require(type(run["case_count"]) is int and run["case_count"] == len(run["case_checks"]),
            "validation_export_case_count_mismatch")
    return run


def export_sarif(report):
    run = validate_lab_report(report)
    results = [{"ruleId": "case_replay", "kind": "pass", "level": "none", "message": {"text": RULES["case_replay"]},
                "properties": {"caseCount": run["case_count"], "validationDigest": run["validation_digest"]}}]
    seen = set()
    for item in run["case_checks"]:
        exact(item, "case_id case_anchor triage_digest evidence_graph_digest simulation_digest rollback_digest "
              "simulated_steps case_preserved", "invalid_validation_export_check")
        require(item["case_preserved"] is True and type(item["simulated_steps"]) is int
                and 0 <= item["simulated_steps"] <= 64
                and all(_hashed(item[key]) for key in ("case_anchor", "triage_digest", "evidence_graph_digest",
                                                       "simulation_digest", "rollback_digest"))
                and item["case_anchor"] not in seen, "invalid_validation_export_check")
        seen.add(item["case_anchor"])
        results.append({"ruleId": "case_evidence", "kind": "pass", "level": "none",
                        "message": {"text": RULES["case_evidence"]},
                        "properties": {"evidenceGraphDigest": item["evidence_graph_digest"],
                                       "triageDigest": item["triage_digest"],
                                       "rollbackDigest": item["rollback_digest"], "simulatedSteps": item["simulated_steps"]}})
    return {"$schema": SCHEMA, "version": "2.1.0", "runs": [
        {"tool": {"driver": {"name": DRIVER, "rules": [{"id": key, "shortDescription": {"text": description}}
                                                      for key, description in RULES.items()]}},
         "properties": {"sourceReportDigest": report["report_digest"], "fixtureDigest": report["fixture_digest"],
                        "dataClass": "synthetic_fixture"}, "results": results}
    ]}


def verify_sarif_readback(report, document):
    """Compare a consumer round trip against the trusted local review report."""
    expected = export_sarif(report)
    require(digest(document) == digest(expected), "validation_export_readback_mismatch")
    return {"record_type": "validation_export_readback", "contract_version": "1.0",
            "source_report_digest": report["report_digest"], "document_digest": digest(expected),
            "live_authorization": False}
