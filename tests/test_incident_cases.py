"""Synthetic case lifecycle, immutable audit, and concurrency boundaries."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from defense.engine import ContractError
from defense.incident_cases import IncidentCases
from scripts.run_incident_cases import main

TENANT = "fixture-tenant"
AT = "2026-12-26T12:00:00Z"
CASE_ID = "case-1"


def create_request(case_id=CASE_ID, request_id="request-1"):
    return {"tenant_id": TENANT, "case_id": case_id, "request_id": request_id, "actor_id": "analyst-1",
            "at": AT, "severity": "medium", "summary": "Review a synthetic finding",
            "evidence": [{"kind": "behavioral_finding", "digest": "a" * 64}]}


def transition_request(revision, status, **changes):
    return {"tenant_id": TENANT, "case_id": CASE_ID, "request_id": f"request-{revision + 1}",
            "actor_id": "analyst-2", "at": AT, "expected_revision": revision, "status": status,
            "rationale": "Reviewed synthetic case evidence", "evidence": [], **changes}


class IncidentCaseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "cases.sqlite"
        self.store = IncidentCases.initialize(self.path, TENANT)

    def test_lifecycle_including_closure_and_reopen(self):
        initial = self.store.create(create_request())
        self.assertEqual(initial["state"]["status"], "open")
        for revision, state in enumerate(("triaged", "investigating", "resolved", "closed", "investigating"), 1):
            request = transition_request(revision, state)
            if state == "resolved":
                request["evidence"] = [{"kind": "disposition", "digest": "b" * 64}]
            result = self.store.transition(request)
            self.assertEqual(result["state"]["status"], state)
            self.assertEqual(result["state"]["revision"], revision + 1)
        view = self.store.inspect(CASE_ID, initial["anchor"])
        self.assertEqual(view, result)
        self.assertFalse(view["live_authorization"])
        self.assertEqual(len(view["state"]["evidence"]), 2)

    def test_idempotent_exact_request_and_conflict(self):
        initial = self.store.create(create_request())
        request = transition_request(1, "triaged")
        triaged = self.store.transition(request)
        self.store.transition(transition_request(2, "investigating"))
        self.assertEqual(self.store.create(create_request()), initial)
        self.assertEqual(self.store.transition(request), triaged)
        for modified in (request | {"expected_revision": True}, request | {"case_id": "case-2"},
                         request | {"rationale": "Different rationale"}):
            with self.subTest(modified=modified), self.assertRaisesRegex(ContractError, "request_id_conflict"):
                self.store.transition(modified)

    def test_invalid_transition_evidence_and_tenant_leave_case_unchanged(self):
        initial = self.store.create(create_request())
        with self.assertRaisesRegex(ContractError, "transition"):
            self.store.transition(transition_request(1, "closed"))
        with self.assertRaisesRegex(ContractError, "tenant"):
            IncidentCases(self.path, "another-tenant").inspect(CASE_ID)
        with self.assertRaisesRegex(ContractError, "revision"):
            self.store.transition(transition_request(2, "triaged"))
        with self.assertRaisesRegex(ContractError, "evidence"):
            self.store.transition(transition_request(1, "triaged",
                                  evidence=create_request()["evidence"]))
        self.assertEqual(self.store.inspect(CASE_ID), initial)
        self.store.transition(transition_request(1, "triaged"))
        self.store.transition(transition_request(2, "investigating"))
        with self.assertRaisesRegex(ContractError, "disposition"):
            self.store.transition(transition_request(3, "resolved"))

    def test_serializes_competing_transitions(self):
        self.store.create(create_request())
        def submit(num):
            try:
                return self.store.transition(transition_request(1, "triaged", request_id=f"parallel-{num}"))
            except ContractError as exc:
                return str(exc)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(submit, (1, 2)))
        self.assertEqual(sum(isinstance(result, dict) for result in results), 1)
        self.assertIn("case_revision_mismatch", results)
        self.assertEqual(self.store.inspect(CASE_ID)["state"]["revision"], 2)

    def test_pagination_tamper_and_path_reuse(self):
        self.store.create(create_request("case-1", "req-1"))
        self.store.create(create_request("case-2", "req-2"))
        first = self.store.list(limit=1)
        self.assertEqual(first["next_after"], "case-1")
        self.assertEqual([r["case_id"] for r in self.store.list(after="case-1")["cases"]], ["case-2"])
        with self.assertRaises(FileExistsError):
            IncidentCases.initialize(self.path, TENANT)
        with self.assertRaisesRegex(ContractError, "anchor"):
            self.store.inspect("case-1", "0" * 64)
        with sqlite3.connect(self.path) as conn:
            conn.execute("UPDATE case_events SET event_digest=? WHERE case_id=?", ("d" * 64, "case-1"))
        with self.assertRaisesRegex(ContractError, "journal"):
            self.store.inspect("case-1")

    def test_cli_reads_back_case(self):
        file = self.path.with_suffix(".json")
        file.write_text(json.dumps(create_request()), encoding="utf-8")
        args = ["--database", str(self.path), "--tenant", TENANT]
        with redirect_stdout(StringIO()) as created:
            self.assertEqual(main(args + ["create", "--request", str(file)]), 0)
        with redirect_stdout(StringIO()) as inspected:
            self.assertEqual(main(args + ["inspect", "--case", CASE_ID]), 0)
        self.assertEqual(json.loads(created.getvalue()), json.loads(inspected.getvalue()))
