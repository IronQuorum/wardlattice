"""Verify a case-journal backup restore in an isolated temporary workspace."""
from hashlib import sha256
from pathlib import Path
from sqlite3 import DatabaseError
from tempfile import TemporaryDirectory
from time import monotonic_ns

from defense.discovery import require
from defense.engine import ContractError, digest, timestamp
from defense.incident_cases import IncidentCases
from defense.inventory_adapters import exact, identifier

MAX_DB_BYTES = 32 * 1024 * 1024
MAX_CASES = 256


def rehearse_restore(snapshot, manifest, policy, incident_at, rehearsal_at):
    exact(manifest, "record_type contract_version tenant_id captured_at sqlite_sha256 case_anchors",
          "invalid_case_backup_manifest")
    exact(policy, "tenant_id max_data_loss_seconds max_restore_millis", "invalid_case_recovery_policy")
    require(manifest["record_type"] == "case_backup_manifest" and manifest["contract_version"] == "1.0"
            and manifest["tenant_id"] == policy["tenant_id"], "case_recovery_scope_mismatch")
    tenant = identifier(policy["tenant_id"])
    rpo, rto = policy["max_data_loss_seconds"], policy["max_restore_millis"]
    require(type(rpo) is int and 0 <= rpo <= 90 * 86400 and type(rto) is int and 1 <= rto <= 600000,
            "invalid_case_recovery_objectives")
    captured, incident, checked = map(timestamp, (manifest["captured_at"], incident_at, rehearsal_at))
    require(captured <= incident <= checked, "invalid_case_recovery_timeline")
    anchors = manifest["case_anchors"]
    require(isinstance(anchors, dict) and len(anchors) <= MAX_CASES, "invalid_case_backup_anchor_count")
    for case_id, anchor in anchors.items():
        identifier(case_id)
        require(isinstance(anchor, str) and len(anchor) == 64 and all(c in "0123456789abcdef" for c in anchor),
                "invalid_case_backup_anchor")
    require(isinstance(snapshot, bytes) and 0 < len(snapshot) <= MAX_DB_BYTES
            and snapshot.startswith(b"SQLite format 3\0"), "invalid_case_backup")
    started = monotonic_ns()
    require(manifest["sqlite_sha256"] == sha256(snapshot).hexdigest(), "case_backup_hash_mismatch")

    try:
        with TemporaryDirectory(prefix="wardlattice-recovery-") as temporary:
            path = Path(temporary) / "case-restore.sqlite"
            path.write_bytes(snapshot)
            cases = IncidentCases(path, tenant)
            with cases._connect() as connection:
                require(connection.execute("PRAGMA quick_check(1)").fetchall() == [("ok",)],
                        "case_backup_consistency_check_failed")
                ids = dict.fromkeys(row[0] for row in connection.execute(
                    "SELECT case_id FROM case_ids UNION SELECT case_id FROM case_events LIMIT ?", (MAX_CASES + 1,)))
                require(ids.keys() == anchors.keys(), "case_backup_case_set_mismatch")
                for case_id in sorted(ids):
                    journal = cases._read(connection, case_id)
                    require(journal["anchor"] == anchors[case_id]
                            and timestamp(journal["state"]["updated_at"]) <= captured,
                            "case_backup_journal_mismatch")
                orphans = connection.execute("SELECT 1 FROM case_events e LEFT JOIN case_ids c "
                                             "ON e.case_id=c.case_id WHERE c.case_id IS NULL LIMIT 1").fetchone()
                require(orphans is None, "case_backup_case_index_mismatch")
    except DatabaseError:
        raise ContractError("case_backup_database_invalid") from None

    elapsed = (monotonic_ns() - started + 999999) // 1000000
    age = int((incident - captured).total_seconds())
    report = {"record_type": "case_backup_restore_rehearsal", "contract_version": "1.0", "tenant_id": tenant,
              "manifest_digest": digest(manifest), "policy_digest": digest(policy), "incident_at": incident_at,
              "rehearsed_at": rehearsal_at, "verified_cases": len(anchors), "snapshot_age_seconds": age,
              "restore_elapsed_millis": elapsed, "recovery_point_target_met": age <= rpo,
              "local_restore_target_met": elapsed <= rto, "live_authorization": False}
    return {**report, "rehearsal_digest": digest(report)}
