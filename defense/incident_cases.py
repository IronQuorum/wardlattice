"""Tenant-scoped incident case lifecycle with a local append-only journal."""
from __future__ import annotations

from contextlib import contextmanager
from copy import deepcopy
import json
import os
from pathlib import Path
import re
import sqlite3

from defense.engine import digest, timestamp
from defense.discovery import require
from defense.inventory_adapters import exact, identifier, sequence

MAX_CASES = 4096
MAX_CASE_EVENTS = 256
MAX_EVENT_BYTES = 48 * 1024
MAX_EVIDENCE = 1024
SEVERITIES = {"low", "medium", "high", "critical"}
EVIDENCE_KINDS = {"alert", "behavioral_finding", "investigation", "disposition"}
RELEASE_IMPACT_KIND = "release_impact"
TRANSITIONS = {
    "open": {"triaged"},
    "triaged": {"investigating"},
    "investigating": {"resolved"},
    "resolved": {"closed", "investigating"},
    "closed": {"investigating"},
}


def _text(value, maximum):
    require(isinstance(value, str) and 1 <= len(value) <= maximum
            and value.strip() == value and value.isprintable(), "invalid_case_text")


def _evidence(refs, allowed):
    sequence(refs, 64, "case_evidence_per_event_limit")
    keys = set()
    for ref in refs:
        exact(ref, "kind digest", "invalid_case_evidence_ref")
        require(isinstance(ref["kind"], str) and ref["kind"] in allowed
                and isinstance(ref["digest"], str) and re.fullmatch(r"[0-9a-f]{64}", ref["digest"]),
                "invalid_case_evidence_ref")
        key = (ref["kind"], ref["digest"])
        require(key not in keys, "duplicate_case_evidence_ref")
        keys.add(key)
    return keys


def _apply(state, kind, request, tenant):
    common = "tenant_id case_id request_id actor_id at evidence"
    fields = {
        "create": " severity summary",
        "transition": " expected_revision status rationale",
        "handoff": " expected_revision mode sender_id recipient_id verification_digest",
        RELEASE_IMPACT_KIND: " expected_revision expected_anchor application_id workload_id environment "
                             "owner_id plan_digest authorization_digest",
    }.get(kind)
    require(fields is not None, "invalid_case_event_kind")
    exact(request, common + fields, "invalid_case_request")
    require(request["tenant_id"] == tenant, "case_tenant_mismatch")
    for field in ("case_id", "request_id", "actor_id"):
        identifier(request[field])
    when = timestamp(request["at"])
    allowed = {RELEASE_IMPACT_KIND} if kind == RELEASE_IMPACT_KIND else EVIDENCE_KINDS
    supplied = _evidence(request["evidence"], allowed)
    if kind == "create":
        require(state is None, "incident_case_already_exists")
        _text(request["summary"], 256)
        require(isinstance(request["severity"], str) and request["severity"] in SEVERITIES,
                "invalid_case_severity")
        return {"tenant_id": tenant, "case_id": request["case_id"], "revision": 1, "status": "open",
                "severity": request["severity"], "summary": request["summary"], "opened_at": request["at"],
                "updated_at": request["at"], "evidence": deepcopy(request["evidence"])}
    require(state is not None and state["case_id"] == request["case_id"],
            "incident_case_not_found")
    require(type(request["expected_revision"]) is int and request["expected_revision"] == state["revision"],
            "case_revision_mismatch")
    require(when >= timestamp(state["updated_at"]), "case_clock_regressed")
    if kind == "handoff":
        require(not supplied, "case_handoff_evidence_must_be_reference")
        sender = identifier(request["sender_id"])
        recipient = identifier(request["recipient_id"])
        mode = request["mode"]
        require(isinstance(request["verification_digest"], str)
                and re.fullmatch(r"[0-9a-f]{64}", request["verification_digest"]), "invalid_case_handoff_verification")
        require(state["status"] in ("open", "triaged", "investigating"), "case_handoff_case_not_active")
        current = state.get("assignment", {"lead_id": None, "delegate_id": None})
        if mode == "shift":
            require(sender != recipient and current["lead_id"] in (None, sender), "case_handoff_sender_not_lead")
            assignment = {"lead_id": recipient, "delegate_id": None}
        elif mode == "delegate_review":
            require(sender != recipient and current["lead_id"] == sender, "case_handoff_sender_not_lead")
            assignment = {"lead_id": sender, "delegate_id": recipient}
        elif mode == "takeover":
            require(sender == recipient and current["lead_id"] != recipient, "case_handoff_takeover_conflict")
            assignment = {"lead_id": recipient, "delegate_id": None}
        else:
            require(False, "invalid_case_handoff_mode")
        return {**state, "assignment": assignment, "updated_at": request["at"], "revision": state["revision"] + 1}
    if kind == RELEASE_IMPACT_KIND:
        for field in ("application_id", "workload_id", "environment", "owner_id"):
            identifier(request[field])
        require(all(isinstance(request[field], str) and re.fullmatch(r"[0-9a-f]{64}", request[field])
                    for field in ("expected_anchor", "plan_digest", "authorization_digest")),
                "invalid_release_impact_case_binding")
        require(state["status"] in ("open", "triaged", "investigating")
                and state.get("assignment", {}).get("lead_id") == request["owner_id"] == request["actor_id"]
                and len(supplied) == 1, "release_impact_case_scope_mismatch")
    else:
        status = request["status"]
        require(isinstance(status, str) and status in TRANSITIONS[state["status"]], "invalid_case_transition")
        _text(request["rationale"], 512)
    existing = {(ref["kind"], ref["digest"]) for ref in state["evidence"]}
    require(not existing & supplied and len(existing | supplied) <= MAX_EVIDENCE,
            "case_evidence_duplicate_or_limit")
    if kind == "transition" and status == "resolved":
        require(any(kind == "disposition" for kind, _ in supplied), "case_resolution_requires_disposition")
    return {**state, "status": request.get("status", state["status"]),
            "updated_at": request["at"], "revision": state["revision"] + 1,
            "evidence": state["evidence"] + deepcopy(request["evidence"])}


class IncidentCases:
    """One tenant per SQLite database. Callers authenticate participant identities."""
    def __init__(self, path, tenant_id):
        self.path = Path(path).resolve()
        self.tenant_id = identifier(tenant_id)

    @contextmanager
    def _connect(self, write=False, initialize=False):
        uri = self.path.as_uri() + ("?mode=rw" if write else "?mode=ro")
        conn = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            conn.execute("PRAGMA trusted_schema=OFF")
            conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            if not initialize:
                binding = conn.execute("SELECT tenant_id FROM case_metadata WHERE singleton=1").fetchone()
                require(binding == (self.tenant_id,), "case_store_tenant_mismatch")
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    @classmethod
    def initialize(cls, path, tenant_id):
        store = cls(path, tenant_id)
        fd = os.open(store.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        try:
            with store._connect(write=True, initialize=True) as conn:
                conn.execute("CREATE TABLE case_metadata(singleton INTEGER PRIMARY KEY, tenant_id TEXT NOT NULL)")
                conn.execute("INSERT INTO case_metadata VALUES(1, ?)", (store.tenant_id,))
                conn.execute("CREATE TABLE case_ids(case_id TEXT PRIMARY KEY)")
                conn.execute("""CREATE TABLE case_events(
                    case_id TEXT NOT NULL, revision INTEGER NOT NULL, request_id TEXT UNIQUE NOT NULL,
                    event_digest TEXT NOT NULL, event_json TEXT NOT NULL, PRIMARY KEY(case_id, revision))""")
        except BaseException:
            store.path.unlink(missing_ok=True)
            raise
        return store

    def _read(self, conn, case_id, through=MAX_CASE_EVENTS + 1):
        rows = conn.execute(
            """SELECT revision, request_id, event_digest,
               CASE WHEN length(CAST(event_json AS BLOB)) <= ? THEN event_json END
               FROM case_events WHERE case_id = ? AND revision <= ? ORDER BY revision""",
            (MAX_EVENT_BYTES, case_id, through),
        )
        state, history, anchor = None, [], None
        for revision, request_id, event_digest, encoded in rows:
            require(encoded is not None and revision == len(history) + 1
                    and revision <= MAX_CASE_EVENTS, "case_journal_invalid")
            event = json.loads(encoded)
            exact(event, "kind request previous_digest", "case_journal_invalid")
            require(digest(event) == event_digest and event["previous_digest"] == anchor
                    and event["request"]["case_id"] == case_id
                    and event["request"]["request_id"] == request_id, "case_journal_invalid")
            if event["kind"] == RELEASE_IMPACT_KIND:
                require(event["request"].get("expected_anchor") == anchor, "release_impact_case_anchor_mismatch")
            state = _apply(state, event["kind"], event["request"], self.tenant_id)
            require(state["revision"] == revision, "case_journal_invalid")
            history.append({**event, "event_digest": event_digest})
            anchor = event_digest
        return {"state": state, "anchor": anchor, "history": history, "live_authorization": False}

    def inspect(self, case_id, anchor=None):
        identifier(case_id)
        with self._connect() as conn:
            result = self._read(conn, case_id)
            require(result["state"] is not None, "incident_case_not_found")
            require(anchor is None or any(item["event_digest"] == anchor for item in result["history"]),
                    "case_anchor_missing")
            return result

    def list(self, *, after=None, limit=50):
        if after is not None:
            identifier(after)
        require(type(limit) is int and 1 <= limit <= 100, "invalid_case_page_size")
        with self._connect() as conn:
            ids = [row[0] for row in conn.execute(
                "SELECT case_id FROM case_ids WHERE case_id > ? ORDER BY case_id LIMIT ?", (after or "", limit + 1))]
            cases = [self._read(conn, case_id)["state"] for case_id in ids[:limit]]
            require(all(case is not None for case in cases), "case_journal_missing")
            return {"tenant_id": self.tenant_id, "cases": cases,
                    "next_after": ids[limit - 1] if len(ids) > limit else None}

    def _write(self, kind, request):
        require(isinstance(request, dict) and request.get("tenant_id") == self.tenant_id,
                "case_tenant_mismatch")
        case_id = identifier(request.get("case_id"))
        request_id = identifier(request.get("request_id"))
        with self._connect(write=True) as conn:
            old = conn.execute("SELECT case_id,revision FROM case_events WHERE request_id=?", (request_id,)).fetchone()
            if old is not None:
                require(old[0] == case_id, "case_request_id_conflict")
                original = self._read(conn, case_id, old[1])
                recorded = original["history"][-1]
                require(recorded["kind"] == kind and digest(recorded["request"]) == digest(request), "case_request_id_conflict")
                return original
            current = self._read(conn, case_id)
            if kind == RELEASE_IMPACT_KIND:
                require(request.get("expected_anchor") == current["anchor"], "release_impact_case_anchor_mismatch")
            state = _apply(current["state"], kind, request, self.tenant_id)
            revision = state["revision"]
            require(revision <= MAX_CASE_EVENTS, "case_journal_event_limit")
            if kind == "create":
                total = conn.execute("SELECT COUNT(*) FROM case_ids").fetchone()[0]
                require(total < MAX_CASES, "case_store_capacity")
                conn.execute("INSERT INTO case_ids VALUES(?)", (case_id,))
            event = {"kind": kind, "request": request, "previous_digest": current["anchor"]}
            encoded = json.dumps(event, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
            require(len(encoded) <= MAX_EVENT_BYTES, "case_journal_event_size")
            anchor = digest(event)
            conn.execute("INSERT INTO case_events VALUES(?, ?, ?, ?, ?)",
                         (case_id, revision, request_id, anchor, encoded))
            return self._read(conn, case_id)

    def create(self, request):
        return self._write("create", request)

    def transition(self, request):
        return self._write("transition", request)
