"""Review independently attested MDR controls for a tenant provider policy."""
import re

from defense.discovery import require
from defense.engine import digest, timestamp
from defense.inventory_adapters import exact, identifier, sequence
from defense.mdr_provider_exchange import _provider
from defense.signed_approval import MDR_ASSURANCE_DOMAIN, _bytes, _signature

CONTROLS = {"access_revocation", "tenant_isolation", "evidence_custody", "retention", "handoff", "incident_escalation"}
HASH = re.compile("[0-9a-f]{64}")


def review_provider(exchange_policy, policy, signed, at):
    exact(policy, "tenant_id provider_id reviewer_id key_id public_key max_age_seconds exchange_policy_digest",
          "invalid_mdr_assurance_policy")
    provider = _provider(exchange_policy, policy["tenant_id"], policy["provider_id"])
    require(policy["exchange_policy_digest"] == digest(exchange_policy)
            and identifier(policy["reviewer_id"]) != provider["provider_id"]
            and identifier(policy["key_id"]) not in {row["key_id"] for row in exchange_policy["providers"]}
            and _bytes(policy["public_key"], 32) not in {_bytes(row["public_key"], 32)
                                                        for row in exchange_policy["providers"]},
            "mdr_assurance_independence_failed")
    age = policy["max_age_seconds"]
    require(type(age) is int and 1 <= age <= 365 * 86400, "invalid_mdr_assurance_age")
    exact(signed, "key_id payload signature", "invalid_mdr_assurance_envelope")
    evidence = signed["payload"]
    exact(evidence, "record_type contract_version policy_digest issued_at expires_at controls",
          "invalid_mdr_assurance_evidence")
    require(signed["key_id"] == policy["key_id"] and evidence["record_type"] == "mdr_control_assessment"
            and evidence["contract_version"] == "1.0" and evidence["policy_digest"] == digest(policy),
            "mdr_assurance_binding_mismatch")
    _signature(policy["public_key"], MDR_ASSURANCE_DOMAIN, evidence, signed["signature"])
    issued, expiry, checked = map(timestamp, (evidence["issued_at"], evidence["expires_at"], at))
    require(issued <= checked < expiry and (expiry - issued).total_seconds() <= age, "mdr_assurance_stale")
    sequence(evidence["controls"], len(CONTROLS), "mdr_assurance_control_limit")
    controls = {}
    for row in evidence["controls"]:
        exact(row, "control outcome evidence_digest observed_at", "invalid_mdr_assurance_control")
        name = identifier(row["control"])
        observed = timestamp(row["observed_at"])
        require(name in CONTROLS and name not in controls and row["outcome"] in ("pass", "fail")
                and isinstance(row["evidence_digest"], str) and HASH.fullmatch(row["evidence_digest"]) is not None
                and observed <= issued and (checked - observed).total_seconds() <= age,
                "invalid_mdr_assurance_control")
        controls[name] = row
    gaps = {name: "failed" if name in controls else "missing" for name in sorted(CONTROLS)
            if name not in controls or controls[name]["outcome"] != "pass"}
    report = {"record_type": "mdr_assurance_review", "contract_version": "1.0",
              "tenant_id": policy["tenant_id"], "provider_id": policy["provider_id"],
              "reviewer_id": policy["reviewer_id"], "assessment_digest": digest(signed),
              "checked_at": at, "gaps": gaps, "live_authorization": False}
    return {**report, "review_digest": digest(report)}
