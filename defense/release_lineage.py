"""Reconcile independently signed source, build, desired and runtime evidence."""
from collections import defaultdict
from copy import deepcopy
import re

from defense.discovery import require, validate
from defense.engine import digest, timestamp
from defense.inventory_adapters import exact, identifier, sequence
from defense.signed_approval import RELEASE_LINEAGE_DOMAIN, _bytes, _signature

STAGES = {
    "source": "source_revision",
    "build": "source_revision artifact_digest",
    "deployment": "deployment_revision artifact_digest rollout_uid",
    "runtime": "artifact_digest rollout_uid",
}
REVISION = re.compile(r"[0-9a-f]{40}")
ARTIFACT = re.compile(r"sha256:[0-9a-f]{64}")
MAX_RECEIPTS = 128


def _authorities(policy):
    exact(policy, "record_type contract_version policy_id scope authorities", "invalid_release_policy")
    require(policy["record_type"] == "release_lineage_policy" and policy["contract_version"] == "1.0",
            "invalid_release_policy")
    identifier(policy["policy_id"])
    scope = policy["scope"]
    exact(scope, "tenant_id application workload repository_id environment cluster_uid namespace "
          "argo_application_uid container", "invalid_release_scope")
    for field in ("tenant_id", "repository_id", "environment", "namespace", "container"):
        identifier(scope[field])
    for field in ("cluster_uid", "argo_application_uid"):
        identifier(scope[field], "native_id")
    for field in ("application", "workload"):
        validate("asset_key", scope[field])
        require(scope[field]["tenant_id"] == scope["tenant_id"] and scope[field]["kind"] == field,
                "release_asset_scope_mismatch")
    exact(policy["authorities"], " ".join(STAGES), "invalid_release_authorities")
    keys, identities = set(), set()
    for authority in policy["authorities"].values():
        exact(authority, "key_id public_key max_age_seconds", "invalid_release_authority")
        key_id = identifier(authority["key_id"])
        key = _bytes(authority["public_key"], 32)
        age = authority["max_age_seconds"]
        require(key not in keys and key_id not in identities, "release_authority_not_independent")
        require(type(age) is int and 1 <= age <= 604800, "invalid_release_evidence_age")
        keys.add(key)
        identities.add(key_id)
    return policy["authorities"]


def _statement(stage, value):
    exact(value, STAGES[stage], "invalid_release_statement")
    for field in ("source_revision", "deployment_revision", "artifact_digest"):
        if field in value:
            pattern = ARTIFACT if field == "artifact_digest" else REVISION
            require(isinstance(value[field], str) and pattern.fullmatch(value[field]) is not None,
                    "invalid_release_immutable_identity")
    if "rollout_uid" in value:
        identifier(value["rollout_uid"], "native_id")
    return value


def reconcile_release(policy, bundle, as_of):
    """Return a bounded, deterministic account of one target rollout."""
    authorities = _authorities(policy)
    policy_digest = digest(policy)
    now = timestamp(as_of)
    exact(bundle, "record_type contract_version policy_digest release_id receipts", "invalid_release_bundle")
    require(bundle["record_type"] == "release_lineage_bundle" and bundle["contract_version"] == "1.0"
            and bundle["policy_digest"] == policy_digest, "release_bundle_scope_mismatch")
    release_id = identifier(bundle["release_id"])
    sequence(bundle["receipts"], MAX_RECEIPTS, "release_receipt_limit")

    observations, fresh = defaultdict(list), defaultdict(dict)
    seen = set()
    for envelope in bundle["receipts"]:
        exact(envelope, "key_id payload signature", "invalid_release_receipt_envelope")
        payload = envelope["payload"]
        exact(payload, "record_type contract_version policy_digest release_id evidence_id stage "
              "occurred_at observed_at statement", "invalid_release_receipt")
        stage = identifier(payload["stage"])
        evidence_id = identifier(payload["evidence_id"])
        require(stage in authorities and envelope["key_id"] == authorities[stage]["key_id"]
                and payload["record_type"] == "release_lineage_receipt" and payload["contract_version"] == "1.0"
                and payload["policy_digest"] == policy_digest and payload["release_id"] == release_id,
                "release_receipt_scope_mismatch")
        require(evidence_id not in seen, "duplicate_release_evidence")
        seen.add(evidence_id)
        statement = _statement(stage, payload["statement"])
        _signature(authorities[stage]["public_key"], RELEASE_LINEAGE_DOMAIN, payload, envelope["signature"])
        occurred, observed = map(timestamp, (payload["occurred_at"], payload["observed_at"]))
        require(occurred <= observed <= now, "invalid_release_evidence_timeline")
        freshness_time = occurred if stage == "runtime" else observed
        current = (now - freshness_time).total_seconds() <= authorities[stage]["max_age_seconds"]
        observations[stage].append({"evidence_id": evidence_id, "receipt_digest": digest(envelope),
                                    "occurred_at": payload["occurred_at"], "observed_at": payload["observed_at"],
                                    "statement": deepcopy(statement), "fresh": current})
        if current:
            claim = (statement, payload["occurred_at"])
            claim_id = digest(statement if stage == "runtime" else claim)
            previous = fresh[stage].get(claim_id)
            if previous is None or claim[1] > previous[1]:
                fresh[stage][claim_id] = claim

    stages, issues, selected = {}, [], {}
    for stage in STAGES:
        rows = sorted(observations[stage], key=lambda row: row["evidence_id"])
        claims = fresh[stage]
        if len(claims) == 1:
            selected[stage] = next(iter(claims.values()))
            status = "observed"
        elif claims:
            status = "conflicting"
        else:
            status = "stale" if rows else "missing"
        if status != "observed":
            issues.append({"stage": stage, "reason": status})
        stages[stage] = {"status": status, "evidence": rows}

    for left, right, fields in (("source", "build", ("source_revision",)),
                                 ("build", "deployment", ("artifact_digest",)),
                                 ("deployment", "runtime", ("artifact_digest", "rollout_uid"))):
        if left not in selected or right not in selected:
            continue
        earlier, start = selected[left]
        later, end = selected[right]
        if any(earlier[field] != later[field] for field in fields):
            issues.append({"stage": right, "reason": "identity_conflict", "upstream": left})
        if start > end:
            issues.append({"stage": right, "reason": "timeline_conflict", "upstream": left})
    conflicting = any(issue["reason"] in ("conflicting", "identity_conflict", "timeline_conflict") for issue in issues)
    lineage = None
    if not issues:
        lineage = dict(selected["build"][0], **{
            "deployment_revision": selected["deployment"][0]["deployment_revision"],
            "rollout_uid": selected["runtime"][0]["rollout_uid"],
            "runtime_observed_at": selected["runtime"][1],
        })
    report = {"record_type": "release_lineage_review", "contract_version": "1.0", "mode": "advisory",
              "release_id": release_id, "as_of": as_of, "scope": deepcopy(policy["scope"]),
              "policy_digest": policy_digest, "stages": stages, "issues": issues, "lineage": lineage,
              "status": "conflicting" if conflicting else "incomplete" if issues else "confirmed",
              "live_authorization": False}
    return {**report, "review_digest": digest(report)}
