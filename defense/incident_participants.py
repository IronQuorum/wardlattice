"""Tenant-bound directory for human and agent incident participants."""
from __future__ import annotations

from contextlib import contextmanager
import json
import os
from pathlib import Path
import sqlite3

from defense.discovery import require
from defense.engine import digest, timestamp
from defense.inventory_adapters import exact, identifier

KINDS = {"human", "agent"}
TRANSITIONS = {"active": {"suspended", "retired"}, "suspended": {"active", "retired"}, "retired": set()}
MAX_PARTICIPANTS = 4096
MAX_REVISIONS = 256
MAX_RECORD_BYTES = 16 * 1024


class ParticipantRegistry:
    """One tenant and exact issuer/subject bindings. Authentication belongs to the caller."""

    def __init__(self, path, tenant_id):
        self.path = Path(path).resolve()
        self.tenant_id = identifier(tenant_id)

    @contextmanager
    def _connect(self, write=False, initialize=False):
        conn = sqlite3.connect(self.path.as_uri() + ("?mode=rw" if write else "?mode=ro"),
                               uri=True, timeout=5, isolation_level=None)
        try:
            conn.execute("PRAGMA trusted_schema=OFF")
            conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            if not initialize:
                bound = conn.execute("SELECT tenant_id FROM participant_metadata WHERE singleton=1").fetchone()
                require(bound == (self.tenant_id,), "participant_registry_tenant_mismatch")
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    @classmethod
    def initialize(cls, path, tenant_id):
        registry = cls(path, tenant_id)
        fd = os.open(registry.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        try:
            with registry._connect(write=True, initialize=True) as conn:
                conn.execute("CREATE TABLE participant_metadata(singleton INTEGER PRIMARY KEY, tenant_id TEXT NOT NULL)")
                conn.execute("INSERT INTO participant_metadata VALUES(1, ?)", (registry.tenant_id,))
                conn.execute("""CREATE TABLE participant_bindings(
                    participant_id TEXT PRIMARY KEY, issuer TEXT NOT NULL, subject TEXT NOT NULL,
                    UNIQUE(issuer, subject))""")
                conn.execute("""CREATE TABLE participant_revisions(
                    participant_id TEXT NOT NULL, revision INTEGER NOT NULL, record_digest TEXT NOT NULL,
                    record_json TEXT NOT NULL, PRIMARY KEY(participant_id, revision))""")
        except BaseException:
            registry.path.unlink(missing_ok=True)
            raise
        return registry

    def _read(self, conn, participant_id):
        binding = conn.execute("SELECT issuer,subject FROM participant_bindings WHERE participant_id=?",
                               (participant_id,)).fetchone()
        if binding is None:
            return []
        rows = conn.execute(
            """SELECT revision, record_digest,
               CASE WHEN length(CAST(record_json AS BLOB)) <= ? THEN record_json END
               FROM participant_revisions WHERE participant_id=? ORDER BY revision LIMIT ?""",
            (MAX_RECORD_BYTES, participant_id, MAX_REVISIONS + 1),
        )
        history = []
        previous = None
        for revision, row_digest, encoded in rows:
            require(encoded is not None and revision == len(history) + 1
                    and revision <= MAX_REVISIONS, "participant_history_invalid")
            record = json.loads(encoded)
            require(digest(record) == row_digest and record["revision"] == revision
                    and record["previous_digest"] == previous and record["tenant_id"] == self.tenant_id
                    and record["participant_id"] == participant_id
                    and (record["issuer"], record["subject"]) == binding, "participant_history_invalid")
            history.append({**record, "record_digest": row_digest})
            previous = row_digest
        require(history, "participant_history_missing")
        return history

    def _write_record(self, conn, record):
        encoded = json.dumps(record, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
        require(record["revision"] <= MAX_REVISIONS and len(encoded) <= MAX_RECORD_BYTES,
                "participant_revision_capacity")
        record_digest = digest(record)
        conn.execute("INSERT INTO participant_revisions VALUES(?, ?, ?, ?)",
                     (record["participant_id"], record["revision"], record_digest, encoded))
        return {**record, "record_digest": record_digest}

    def _owner_revision(self, conn, kind, owner_id, participant_id, at):
        if kind == "human":
            require(owner_id is None, "human_participant_cannot_have_owner")
            return None
        identifier(owner_id)
        require(owner_id != participant_id, "agent_participant_cannot_own_itself")
        history = self._read(conn, owner_id)
        require(history and history[-1]["kind"] == "human" and history[-1]["status"] == "active"
                and timestamp(history[-1]["at"]) <= at,
                "agent_participant_requires_active_human_owner")
        return history[-1]["revision"]

    def register(self, record):
        exact(record, "tenant_id participant_id kind issuer subject owner_id managed_by at",
              "invalid_participant_registration")
        require(record["tenant_id"] == self.tenant_id, "participant_registry_tenant_mismatch")
        participant_id = identifier(record["participant_id"])
        issuer = identifier(record["issuer"], "native_id")
        subject = identifier(record["subject"], "native_id")
        identifier(record["managed_by"])
        require(record["managed_by"] != participant_id, "participant_cannot_register_itself")
        kind = record["kind"]
        require(isinstance(kind, str) and kind in KINDS, "invalid_participant_kind")
        at = timestamp(record["at"])
        with self._connect(write=True) as conn:
            duplicate = conn.execute("SELECT 1 FROM participant_bindings WHERE participant_id=? OR "
                                     "(issuer=? AND subject=?)", (participant_id, issuer, subject)).fetchone()
            require(duplicate is None, "participant_binding_exists")
            require(conn.execute("SELECT COUNT(*) FROM participant_bindings").fetchone()[0] < MAX_PARTICIPANTS,
                    "participant_registry_capacity")
            owner_revision = self._owner_revision(conn, kind, record["owner_id"], participant_id, at)
            conn.execute("INSERT INTO participant_bindings VALUES(?, ?, ?)", (participant_id, issuer, subject))
            return self._write_record(conn, {**record, "revision": 1, "status": "active",
                                             "owner_revision": owner_revision, "previous_digest": None})

    def set_status(self, change):
        exact(change, "tenant_id participant_id expected_revision status managed_by at",
              "invalid_participant_status_change")
        require(change["tenant_id"] == self.tenant_id, "participant_registry_tenant_mismatch")
        participant_id = identifier(change["participant_id"])
        require(identifier(change["managed_by"]) != participant_id, "participant_cannot_manage_itself")
        at = timestamp(change["at"])
        with self._connect(write=True) as conn:
            history = self._read(conn, participant_id)
            require(history, "participant_not_found")
            prior = history[-1]
            require(type(change["expected_revision"]) is int and change["expected_revision"] == prior["revision"],
                    "participant_revision_mismatch")
            status = change["status"]
            require(isinstance(status, str) and status in TRANSITIONS[prior["status"]],
                    "invalid_participant_status_transition")
            require(at >= timestamp(prior["at"]), "participant_clock_regressed")
            owner_revision = prior["owner_revision"]
            if status == "active":
                owner_revision = self._owner_revision(conn, prior["kind"], prior["owner_id"], participant_id, at)
            record = {key: value for key, value in prior.items() if key != "record_digest"}
            record.update(revision=prior["revision"] + 1, status=status, managed_by=change["managed_by"],
                          at=change["at"], owner_revision=owner_revision, previous_digest=prior["record_digest"])
            return self._write_record(conn, record)

    def _current(self, conn, history):
        record = history[-1]
        status = record["status"]
        if status == "active" and record["kind"] == "agent":
            owner = self._read(conn, record["owner_id"])
            if not owner or owner[-1]["status"] != "active":
                status = "owner_inactive"
            elif owner[-1]["revision"] != record["owner_revision"]:
                status = "owner_review_required"
        return {"participant": record, "effective_status": status, "live_authorization": False}

    def inspect(self, participant_id):
        identifier(participant_id)
        with self._connect() as conn:
            history = self._read(conn, participant_id)
            require(history, "participant_not_found")
            return {**self._current(conn, history), "history": history}

    def resolve(self, issuer, subject, kind):
        identifier(issuer, "native_id")
        identifier(subject, "native_id")
        require(isinstance(kind, str) and kind in KINDS, "invalid_participant_kind")
        with self._connect() as conn:
            row = conn.execute("SELECT participant_id FROM participant_bindings WHERE issuer=? AND subject=?",
                               (issuer, subject)).fetchone()
            require(row is not None, "participant_not_found")
            view = self._current(conn, self._read(conn, row[0]))
            require(view["participant"]["kind"] == kind, "participant_kind_mismatch")
            require(view["effective_status"] == "active", "participant_not_active")
            return view
