"""Separate tenant databases and verify read-only, signed delegated scope."""
from base64 import b64encode
from copy import deepcopy
import json
import os
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from defense.engine import ContractError, digest
from defense.incident_capabilities import AUDIENCE
from defense.incident_cases import IncidentCases
from defense.incident_participants import ParticipantRegistry
from defense.signed_approval import (
    CASE_CAPABILITY_DOMAIN, CASE_IDENTITY_DOMAIN, TENANT_DELEGATION_DOMAIN, signing_message,
)
from defense.tenant_incident_access import delegated_review

ISSUED = "2026-12-26T12:00:00Z"
AT = "2026-12-26T12:00:30Z"
EXPIRES = "2026-12-26T12:01:00Z"
CASE = "case-1"
ISSUER = "https://lab.example.invalid/"


def public(key):
    return b64encode(key.public_key().public_bytes_raw()).decode("ascii")


def sign(key, key_id, domain, payload):
    return {"key_id": key_id, "payload": payload,
            "signature": b64encode(key.sign(signing_message(domain, payload))).decode("ascii")}


class DelegatedIncidentAccessTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.manifest = {"record_type": "incident_tenant_routes", "contract_version": "1.0",
                         "mode": "offline", "policy_id": "fixture-routing", "routes": []}
        self.configs = {}
        for tenant in ("team-a", "team-b"):
            broker, authority, delegator = [Ed25519PrivateKey.generate() for _ in range(3)]
            route = {"tenant_id": tenant, "case_store": f"{tenant}-case.sqlite",
                     "participant_store": f"{tenant}-participants.sqlite",
                     "capability_policy": f"{tenant}-capability.json", "autonomy_policy": f"{tenant}-autonomy.json",
                     "delegation_keys": [{"key_id": "delegator", "issuer_participant_id": "owner-admin",
                                           "public_key": public(delegator)}]}
            self.manifest["routes"].append(route)
            cases = IncidentCases.initialize(self.root / route["case_store"], tenant)
            cases.create({"tenant_id": tenant, "case_id": CASE, "request_id": "create", "actor_id": "owner-admin",
                          "at": ISSUED, "severity": "medium", "summary": "Separate synthetic case", "evidence": []})
            directory = ParticipantRegistry.initialize(self.root / route["participant_store"], tenant)
            for pid in ("owner-admin", "reviewer-human"):
                directory.register({"tenant_id": tenant, "participant_id": pid, "kind": "human", "issuer": ISSUER,
                                    "subject": "subject-" + pid, "owner_id": None, "managed_by": "operator",
                                    "at": ISSUED})
            capability = {"record_type": "incident_capability_policy", "contract_version": "1.0", "tenant_id": tenant,
                          "policy_id": "fixture-capability", "max_assertion_age_seconds": 120,
                          "identity_keys": [{"key_id": "broker", "issuer": ISSUER, "kind": "human",
                                             "public_key": public(broker)}],
                          "capability_keys": [{"key_id": "authority", "authority_id": "capability-owner", "kind": "human",
                                               "capabilities": ["case.read"], "public_key": public(authority)}]}
            autonomy = {"record_type": "incident_autonomy_policy", "contract_version": "1.0", "tenant_id": tenant,
                        "policy_id": "fixture-autonomy", "capability_policy_digest": digest(capability),
                        "max_approval_seconds": 120, "reviewer_keys": [],
                        "rules": [{"kind": "human", "capability": "case.read", "mode": "within_scope"}]}
            for name, record in (("capability_policy", capability), ("autonomy_policy", autonomy)):
                (self.root / route[name]).write_text(json.dumps(record), encoding="utf-8")
            self.configs[tenant] = route, capability, autonomy, broker, authority, delegator

    def credentials(self, tenant, **changes):
        route, cp, ap, broker, authority, delegator = self.configs[tenant]
        request = {"tenant_id": tenant, "case_id": CASE, "case_revision": 1, "request_id": "delegated-request",
                   "capability": "case.read", "payload_digest": digest({"case_id": CASE})}
        grant = sign(authority, "authority", CASE_CAPABILITY_DOMAIN, {
            "record_type": "incident_capability_grant", "contract_version": "1.0", "tenant_id": tenant,
            "audience": AUDIENCE, "grant_id": "fixture-grant", "policy_digest": digest(cp),
            "participant_id": "reviewer-human", "participant_revision": 1, "owner_revision": None,
            "kind": "human", "case_id": CASE, "capabilities": ["case.read"], "issued_at": ISSUED, "expires_at": EXPIRES})
        assertion = sign(broker, "broker", CASE_IDENTITY_DOMAIN, {
            "record_type": "incident_identity_assertion", "contract_version": "1.0", "tenant_id": tenant,
            "issuer": ISSUER, "subject": "subject-reviewer-human", "kind": "human", "audience": AUDIENCE,
            "request_digest": digest(request), "grant_digest": digest(grant), "issued_at": ISSUED, "expires_at": EXPIRES})
        claim = {"record_type": "incident_read_delegation", "contract_version": "1.0", "tenant_id": tenant,
                 "delegation_id": "fixture-delegation", "route_digest": digest(route), "participant_id": "reviewer-human",
                 "participant_revision": 1, "case_id": CASE, "case_revision": 1, "capability": "case.read",
                 "request_digest": digest(request), "grant_digest": digest(grant), "autonomy_policy_digest": digest(ap),
                 "issued_at": ISSUED, "expires_at": EXPIRES, **changes}
        return request, assertion, grant, sign(delegator, "delegator", TENANT_DELEGATION_DOMAIN, claim)

    def check(self, args, manifest=None, at=AT):
        return delegated_review(self.root, manifest or self.manifest, *args, at)

    def test_same_ids_in_two_tenants_resolve_only_with_their_own_credential_chain(self):
        a, b = self.credentials("team-a"), self.credentials("team-b")
        ra, rb = self.check(a), self.check(b)
        self.assertEqual((ra["tenant_id"], rb["tenant_id"]), ("team-a", "team-b"))
        self.assertEqual(ra["case_id"], rb["case_id"])
        self.assertNotEqual(ra["route_digest"], rb["route_digest"])
        self.assertFalse(ra["live_authorization"])
        with self.assertRaises(ContractError):
            self.check((*a[:3], b[3]))
        with self.assertRaises(ContractError):
            self.check((a[0] | {"tenant_id": "team-b"}, *a[1:]))

    def test_route_alias_traversal_and_cross_tenant_files_rejected(self):
        for filename in ("../team-a-case.sqlite", "team-b-case.sqlite"):
            manifest = deepcopy(self.manifest)
            manifest["routes"][0]["case_store"] = filename
            with self.subTest(filename=filename), self.assertRaisesRegex(ContractError, "file_conflict"):
                self.check(self.credentials("team-a"), manifest)
        original = self.root / "team-a-case.sqlite"
        alias = self.root / "alias.sqlite"
        os.link(original, alias)
        manifest = deepcopy(self.manifest)
        manifest["routes"][1]["case_store"] = alias.name
        with self.assertRaisesRegex(ContractError, "file_alias"):
            self.check(self.credentials("team-a"), manifest)

    def test_delegation_case_revision_policy_and_expiry_are_bound(self):
        for change in ({"case_revision": 2}, {"route_digest": "0" * 64},
                       {"autonomy_policy_digest": "0" * 64}, {"participant_revision": 2}):
            with self.subTest(change=change), self.assertRaises(ContractError):
                self.check(self.credentials("team-a", **change))
        with self.assertRaisesRegex(ContractError, "expired"):
            self.check(self.credentials("team-a"), at=EXPIRES)
        req, auth, grant, delegation = self.credentials("team-a")
        with self.assertRaisesRegex(ContractError, "read_only"):
            self.check((req | {"capability": "case.transition"}, auth, grant, delegation))

    def test_swapped_case_databases_cannot_cross_tenant_boundary(self):
        first, second = self.manifest["routes"]
        first["case_store"], second["case_store"] = second["case_store"], first["case_store"]
        with self.assertRaisesRegex(ContractError, "tenant_mismatch"):
            self.check(self.credentials("team-a"))
