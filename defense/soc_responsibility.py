"""Review control accountability across tenant, platform and MDR parties."""
from defense.discovery import require
from defense.engine import digest
from defense.inventory_adapters import exact, identifier, sequence

CONTROLS = {"identity", "tenant_isolation", "data_retention", "workload_isolation",
            "detection_content", "incident_response", "independent_review", "audit_custody"}
PARTIES = {"tenant", "platform", "provider"}


def review_responsibility(ownership, agreement):
    require(isinstance(ownership, dict) and ownership.get("record_type") == "soc_ownership_review"
            and ownership.get("review_digest") == digest({k: v for k, v in ownership.items() if k != "review_digest"}),
            "soc_responsibility_ownership_digest_mismatch")
    exact(agreement, "record_type contract_version tenant_id agreement_id operating_mode ownership_review_digest controls",
          "invalid_soc_responsibility_agreement")
    require(agreement["record_type"] == "soc_responsibility_agreement" and agreement["contract_version"] == "1.0"
            and agreement["tenant_id"] == ownership["tenant_id"]
            and agreement["ownership_review_digest"] == ownership["review_digest"]
            and agreement["operating_mode"] == ownership["operating_mode"], "soc_responsibility_binding_mismatch")
    identifier(agreement["agreement_id"])
    sequence(agreement["controls"], len(CONTROLS), "soc_responsibility_control_limit")
    by_id = {}
    for record in agreement["controls"]:
        exact(record, "control accountable operator verifier evidence_ref", "invalid_soc_responsibility_control")
        cid, owner, operator, verifier = [identifier(record[key])
                                          for key in ("control", "accountable", "operator", "verifier")]
        require(cid in CONTROLS and cid not in by_id and {owner, operator, verifier} <= PARTIES,
                "invalid_soc_responsibility_control")
        require(agreement["operating_mode"] != "internal" or "provider" not in (owner, operator, verifier),
                "soc_responsibility_unexpected_provider")
        if record["evidence_ref"] is not None:
            identifier(record["evidence_ref"])
        issues = []
        if cid in {"identity", "tenant_isolation", "independent_review", "incident_response"} and owner != "tenant":
            issues.append("tenant_accountability_required")
        if verifier == operator:
            issues.append("verification_not_independent")
        if record["evidence_ref"] is None:
            issues.append("evidence_reference_missing")
        by_id[cid] = {**record, "gaps": issues}
    rows = [by_id.get(cid, {"control": cid, "gaps": ["responsibility_unassigned"]}) for cid in sorted(CONTROLS)]
    result = {"record_type": "soc_responsibility_review", "contract_version": "1.0",
              "tenant_id": agreement["tenant_id"], "case_id": ownership["case_id"],
              "ownership_review_digest": ownership["review_digest"], "agreement_digest": digest(agreement),
              "controls": rows, "review_required": ownership["review_required"] or any(row["gaps"] for row in rows),
              "live_authorization": False}
    return {**result, "review_digest": digest(result)}
