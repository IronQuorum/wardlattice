"""Local directory identity binding, human ownership, and lifecycle checks."""
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from defense.engine import ContractError
from defense.incident_participants import ParticipantRegistry
from scripts.run_incident_participants import main

TENANT = "fixture-tenant"
ISSUER = "https://identity.example.invalid/"
START = "2026-12-26T12:00:00Z"
LATER = "2026-12-26T12:01:00Z"


def registration(pid, kind, owner=None, **extra):
    return {"tenant_id": TENANT, "participant_id": pid, "kind": kind, "issuer": ISSUER,
            "subject": "subject-" + pid, "owner_id": owner, "managed_by": "fixture-admin",
            "at": START, **extra}


def status(pid, revision, target, **extra):
    return {"tenant_id": TENANT, "participant_id": pid, "expected_revision": revision,
            "status": target, "managed_by": "fixture-admin", "at": LATER, **extra}


class IncidentParticipantTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "participants.sqlite"
        self.registry = ParticipantRegistry.initialize(self.path, TENANT)

    def register_two(self):
        self.registry.register(registration("human-1", "human"))
        self.registry.register(registration("agent-1", "agent", "human-1"))

    def test_exact_human_and_agent_resolution(self):
        self.register_two()
        for pid, kind in (("human-1", "human"), ("agent-1", "agent")):
            result = self.registry.resolve(ISSUER, "subject-" + pid, kind)
            self.assertEqual(result["participant"]["participant_id"], pid)
            self.assertEqual(result["effective_status"], "active")
            self.assertFalse(result["live_authorization"])
        with self.assertRaisesRegex(ContractError, "kind_mismatch"):
            self.registry.resolve(ISSUER, "subject-agent-1", "human")
        with self.assertRaisesRegex(ContractError, "not_found"):
            self.registry.resolve(ISSUER.rstrip("/"), "subject-agent-1", "agent")
        with self.assertRaisesRegex(ContractError, "tenant"):
            ParticipantRegistry(self.path, "other-tenant").inspect("human-1")

    def test_owner_must_be_current_human(self):
        with self.assertRaises(ContractError):
            self.registry.register(registration("agent-1", "agent", "missing"))
        with self.assertRaises(ContractError):
            self.registry.register(registration("human-1", "human", "human-2"))
        self.register_two()
        for bad in (registration("agent-2", "agent", "agent-1"),
                    registration("agent-2", "agent", "human-1", at="2026-12-26T11:59:00Z"),
                    registration("agent-2", "agent", "human-1", managed_by="agent-2")):
            with self.subTest(bad=bad), self.assertRaises(ContractError):
                self.registry.register(bad)

    def test_owner_suspension_and_reactivation_require_new_agent_review(self):
        self.register_two()
        self.registry.set_status(status("human-1", 1, "suspended"))
        self.assertEqual(self.registry.inspect("agent-1")["effective_status"], "owner_inactive")
        self.registry.set_status(status("human-1", 2, "active"))
        self.assertEqual(self.registry.inspect("agent-1")["effective_status"], "owner_review_required")
        with self.assertRaisesRegex(ContractError, "not_active"):
            self.registry.resolve(ISSUER, "subject-agent-1", "agent")
        self.registry.set_status(status("agent-1", 1, "suspended"))
        child = self.registry.set_status(status("agent-1", 2, "active"))
        self.assertEqual(child["owner_revision"], 3)
        self.assertEqual(self.registry.inspect("agent-1")["effective_status"], "active")

    def test_retirement_binding_reuse_and_wrong_revision_rejected(self):
        self.register_two()
        with self.assertRaisesRegex(ContractError, "revision"):
            self.registry.set_status(status("human-1", 2, "suspended"))
        with self.assertRaisesRegex(ContractError, "manage_itself"):
            self.registry.set_status(status("human-1", 1, "retired", managed_by="human-1"))
        self.registry.set_status(status("human-1", 1, "retired"))
        with self.assertRaisesRegex(ContractError, "transition"):
            self.registry.set_status(status("human-1", 2, "active"))
        with self.assertRaisesRegex(ContractError, "binding_exists"):
            self.registry.register(registration("human-2", "human", subject="subject-human-1"))

    def test_corrupt_committed_record_detected(self):
        self.register_two()
        with sqlite3.connect(self.path) as conn:
            conn.execute("UPDATE participant_revisions SET record_digest=? WHERE participant_id=?",
                         ("0" * 64, "human-1"))
        with self.assertRaisesRegex(ContractError, "history"):
            self.registry.inspect("agent-1")

    def test_cli_registers_and_resolves_identity(self):
        file = self.path.with_suffix(".json")
        file.write_text(json.dumps(registration("human-1", "human")), encoding="utf-8")
        args = ["--database", str(self.path), "--tenant", TENANT]
        with redirect_stdout(StringIO()) as registered:
            self.assertEqual(main(args + ["register", "--request", str(file)]), 0)
        with redirect_stdout(StringIO()) as resolved:
            self.assertEqual(main(args + ["resolve", "--issuer", ISSUER,
                                           "--subject", "subject-human-1", "--kind", "human"]), 0)
        self.assertEqual(json.loads(registered.getvalue()), json.loads(resolved.getvalue())["participant"])
