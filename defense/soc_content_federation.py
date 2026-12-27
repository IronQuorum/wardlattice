"""Verify a locally supplied package without interpreting its artifacts."""
from hashlib import sha256
import re

from defense.discovery import require
from defense.engine import digest, timestamp
from defense.inventory_adapters import exact, identifier, sequence
from defense.signed_approval import _signature, DETECTION_PACKAGE_DOMAIN

FILENAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}\.(yaml|yml|json)")
TYPES = {"sigma_rule", "telemetry_mapping", "test_fixture"}
MAX_ARTIFACT = 262144


def verify_package(policy, envelope, artifacts, previous_revision, at):
    exact(policy, "tenant_id publisher_id key_id public_key package_id max_age_seconds",
          "invalid_federation_policy")
    for field in ("tenant_id", "publisher_id", "key_id", "package_id"):
        identifier(policy[field])
    age = policy["max_age_seconds"]
    require(type(age) is int and 1 <= age <= 31 * 86400, "invalid_federation_max_age")
    require(type(previous_revision) is int and previous_revision >= 0, "invalid_federation_previous_revision")
    exact(envelope, "key_id payload signature", "invalid_federation_envelope")
    payload = envelope["payload"]
    exact(payload, "record_type contract_version policy_digest revision issued_at expires_at artifacts",
          "invalid_federation_manifest")
    require(envelope["key_id"] == policy["key_id"] and payload["record_type"] == "detection_package"
            and payload["contract_version"] == "1.0" and payload["policy_digest"] == digest(policy),
            "federation_scope_mismatch")
    _signature(policy["public_key"], DETECTION_PACKAGE_DOMAIN, payload, envelope["signature"])
    issued, expires, checked = map(timestamp, (payload["issued_at"], payload["expires_at"], at))
    require(issued <= checked < expires and (expires - issued).total_seconds() <= age, "federation_manifest_expired")
    revision = payload["revision"]
    require(type(revision) is int and previous_revision < revision <= 2**63 - 1, "federation_revision_not_newer")
    sequence(payload["artifacts"], 128, "federation_artifact_limit")
    require(isinstance(artifacts, dict) and 0 < len(artifacts) == len(payload["artifacts"]),
            "federation_artifact_set_mismatch")
    seen = set()
    for entry in payload["artifacts"]:
        exact(entry, "filename kind sha256", "invalid_federation_artifact")
        name = entry["filename"]
        require(isinstance(name, str) and FILENAME.fullmatch(name) is not None, "invalid_federation_filename")
        require(name.casefold() not in seen, "federation_duplicate_filename")
        seen.add(name.casefold())
        kind = identifier(entry["kind"])
        require(kind in TYPES, "invalid_federation_artifact_kind")
        data = artifacts.get(name)
        require(isinstance(data, bytes) and 0 < len(data) <= MAX_ARTIFACT,
                "federation_artifact_missing_or_oversized")
        require(entry["sha256"] == sha256(data).hexdigest(), "federation_artifact_digest_mismatch")
    return {"record_type": "detection_package_review", "contract_version": "1.0",
            "tenant_id": policy["tenant_id"], "package_id": policy["package_id"],
            "publisher_id": policy["publisher_id"], "revision": revision,
            "manifest_digest": digest(payload), "artifact_count": len(seen),
            "verified_at": at, "promotion_authorized": False}
