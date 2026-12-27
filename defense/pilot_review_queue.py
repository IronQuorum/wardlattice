"""Tenant-scoped review queue for verified release impact dossiers."""
from copy import deepcopy
from html import escape
import json
import re
import sqlite3

import jwt

from defense.discovery import require
from defense.engine import ContractError, digest, timestamp
from defense.incident_cases import RELEASE_IMPACT_KIND
from defense.inventory_adapters import exact, identifier, sequence

SHA = re.compile(r"[0-9a-f]{64}")
APP = re.compile(r"asset-[0-9a-f]{64}")
MAX_ROWS = 4096


def _digest(value):
    require(isinstance(value, str) and SHA.fullmatch(value), "invalid_pilot_review_digest")
    return value


class ReviewAccess:
    """Verify JWTs using explicitly pinned issuer keys and local app assignments."""
    def __init__(self, policy):
        self.policy = deepcopy(policy)
        exact(policy, "record_type contract_version tenant_id issuer audience tenant_claim issuer_tenant "
              "scope_claim required_scope max_token_seconds keys people", "invalid_review_access_policy")
        require(policy["record_type"] == "pilot_review_access" and policy["contract_version"] == "1.0"
                and isinstance(policy["issuer"], str) and policy["issuer"].startswith("https://")
                and len(policy["issuer"]) <= 256 and isinstance(policy["audience"], str)
                and 1 <= len(policy["audience"]) <= 256 and policy["tenant_claim"] in ("tid", "tenant_id")
                and policy["scope_claim"] in ("scope", "scp"),
                "invalid_review_access_policy")
        self.tenant_id = identifier(policy["tenant_id"])
        identifier(policy["issuer_tenant"], "native_id")
        identifier(policy["required_scope"])
        age = policy["max_token_seconds"]
        require(type(age) is int and 1 <= age <= 3600, "invalid_review_token_age")
        self.keys, self.people, self.owners = {}, {}, {}
        sequence(policy["keys"], 16, "review_signing_key_limit")
        require(bool(policy["keys"]), "review_signing_key_required")
        for key in policy["keys"]:
            exact(key, "kid kty alg n e", "invalid_review_signing_key")
            kid = identifier(key["kid"], "native_id")
            require(kid not in self.keys and key["kty"] == "RSA" and key["alg"] == "RS256"
                    and isinstance(key["n"], str) and 340 <= len(key["n"]) <= 1400
                    and isinstance(key["e"], str) and 1 <= len(key["e"]) <= 8, "invalid_review_signing_key")
            try:
                public = jwt.PyJWK.from_dict(key, algorithm="RS256").key
            except (jwt.PyJWTError, ValueError, TypeError, OverflowError):
                raise ContractError("invalid_review_signing_key") from None
            require(public.key_size >= 2048, "invalid_review_signing_key")
            self.keys[kid] = public
        sequence(policy["people"], 1024, "review_people_limit")
        for person in policy["people"]:
            exact(person, "subject participant_id role applications", "invalid_review_person")
            subject, owner = identifier(person["subject"], "native_id"), identifier(person["participant_id"])
            require(subject not in self.people and owner not in self.owners and person["role"] in ("analyst", "lead"),
                    "invalid_review_person")
            apps = person["applications"]
            sequence(apps, 512, "review_application_scope_limit")
            require(all(isinstance(app, str) and APP.fullmatch(app) for app in apps)
                    and len(set(apps)) == len(apps), "invalid_review_application_scope")
            self.people[subject] = self.owners[owner] = deepcopy(person)

    def authenticate(self, token):
        require(isinstance(token, str) and 1 <= len(token) <= 8192, "review_authentication_required")
        try:
            header = jwt.get_unverified_header(token)
            key_id = identifier(header.get("kid"), "native_id")
            require(header.get("alg") == "RS256" and key_id in self.keys and not any(
                name in header for name in ("jwk", "jku", "x5u", "crit")), "invalid_review_token")
            claims = jwt.decode(token, self.keys[key_id], algorithms=["RS256"], issuer=self.policy["issuer"],
                                audience=self.policy["audience"], options={
                                    "require": ["iss", "sub", "aud", "iat", "nbf", "exp", self.policy["tenant_claim"],
                                                self.policy["scope_claim"]],
                                    "strict_aud": True,
                                })
        except (jwt.PyJWTError, TypeError, ValueError, RecursionError, OverflowError):
            raise ContractError("invalid_review_token") from None
        issued, start, end = (claims[key] for key in ("iat", "nbf", "exp"))
        scopes = claims[self.policy["scope_claim"]]
        require(isinstance(scopes, str) and self.policy["required_scope"] in scopes.split()
                and all(type(t) is int for t in (issued, start, end)) and issued <= start < end
                and end - issued <= self.policy["max_token_seconds"] and
                claims[self.policy["tenant_claim"]] == self.policy["issuer_tenant"], "invalid_review_token")
        person = self.people.get(identifier(claims["sub"], "native_id"))
        require(person is not None, "review_access_denied")
        return person


class PilotReviewQueue:
    """Keep minimal application review records and revision-checked ownership."""
    def __init__(self, path, access):
        self.access = access
        self.tenant_id = access.tenant_id
        self.db = sqlite3.connect(path, isolation_level=None, timeout=5)
        try:
            self.db.execute("PRAGMA trusted_schema=OFF")
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute("CREATE TABLE IF NOT EXISTS review_meta(id INTEGER PRIMARY KEY CHECK(id=1), tenant_id TEXT NOT NULL)")
            self.db.execute("""CREATE TABLE IF NOT EXISTS review_items(
                digest TEXT PRIMARY KEY, application_id TEXT NOT NULL, review_json TEXT NOT NULL,
                revision INTEGER NOT NULL, owner TEXT, case_id TEXT, case_anchor TEXT)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS review_assignments(
                digest TEXT NOT NULL, revision INTEGER NOT NULL, actor TEXT NOT NULL, owner TEXT NOT NULL, at TEXT NOT NULL,
                PRIMARY KEY(digest,revision))""")
            self.db.execute("INSERT OR IGNORE INTO review_meta VALUES(1,?)", (self.tenant_id,))
            require(self.db.execute("SELECT tenant_id FROM review_meta WHERE id=1").fetchone() == (self.tenant_id,),
                    "review_queue_tenant_mismatch")
            self.db.commit()
        except Exception:
            self.db.rollback()
            self.db.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.db.close()

    def register(self, impact):
        """Import a dossier from the operator-controlled W51 review output."""
        fingerprint = _digest(impact.get("review_digest"))
        require(impact.get("record_type") == "release_impact_review" and impact.get("contract_version") == "1.0"
                and impact.get("tenant_id") == self.tenant_id and impact.get("live_authorization") is False
                and fingerprint == digest({k: v for k, v in impact.items() if k != "review_digest"}),
                "review_dossier_binding_mismatch")
        app = impact["application_id"]
        require(isinstance(app, str) and APP.fullmatch(app), "invalid_review_application")
        require(impact["status"] in ("artifact_changed", "artifact_unchanged", "review_required"), "invalid_review_dossier_status")
        snapshot = impact["windows"]["after"]
        timestamp(snapshot["as_of"])
        counts = impact["coverage_delta"]
        gaps = impact["review_gaps"]
        sequence(gaps, 12, "review_gap_limit")
        for gap in gaps:
            exact(gap, "window reason", "invalid_review_gap")
            require(gap["window"] in ("before", "after"), "invalid_review_gap")
            identifier(gap["reason"])
        summary = {"digest": fingerprint, "application_id": app, "workload_id": identifier(impact["workload_id"]),
                   "environment": identifier(impact["environment"]), "status": impact["status"], "at": snapshot["as_of"],
                   "review_gaps": gaps,
                   "changes": {kind: len(counts[kind]["changes"]) if counts is not None else None
                               for kind in ("telemetry", "detections", "threats", "exposures")}}
        encoded = json.dumps(summary, sort_keys=True, separators=(",", ":"))
        self.db.execute("BEGIN IMMEDIATE")
        try:
            previous = self.db.execute("SELECT review_json FROM review_items WHERE digest=?", (fingerprint,)).fetchone()
            if previous is None:
                require(self.db.execute("SELECT COUNT(*) FROM review_items").fetchone()[0] < MAX_ROWS,
                        "review_queue_capacity")
                self.db.execute("INSERT INTO review_items VALUES(?,?,?,1,NULL,NULL,NULL)", (fingerprint, app, encoded))
            else:
                require(previous[0] == encoded, "review_dossier_changed")
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        return {"digest": fingerprint, "status": "registered" if previous is None else "already_registered"}

    @staticmethod
    def _item(row):
        return {**json.loads(row[0]), "revision": row[1], "owner": row[2], "case_id": row[3], "case_anchor": row[4]}

    def list_items(self, token):
        person = self.access.authenticate(token)
        apps = person["applications"]
        if not apps:
            return []
        rows = self.db.execute(f"SELECT review_json,revision,owner,case_id,case_anchor FROM review_items "
                               f"WHERE application_id IN ({','.join('?' for _ in apps)}) ORDER BY digest LIMIT ?",
                               (*apps, MAX_ROWS)).fetchall()
        return sorted((self._item(row) for row in rows), key=lambda item: (item["at"], item["digest"]), reverse=True)

    def assign(self, token, fingerprint, owner, expected_revision, at):
        person = self.access.authenticate(token)
        _digest(fingerprint)
        timestamp(at)
        require(type(expected_revision) is int and expected_revision >= 1, "invalid_review_revision")
        target = self.access.owners.get(identifier(owner))
        require(target is not None and (person["role"] == "lead" or owner == person["participant_id"]),
                "review_assignment_denied")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute("SELECT application_id,revision,owner FROM review_items WHERE digest=?",
                                  (fingerprint,)).fetchone()
            require(row is not None and row[0] in person["applications"] and row[0] in target["applications"],
                    "review_access_denied")
            app, revision, former = row
            require(revision == expected_revision, "review_revision_conflict")
            require(former in (None, owner) or person["role"] == "lead", "review_assignment_denied")
            if former != owner:
                self.db.execute("UPDATE review_items SET owner=?,revision=? WHERE digest=?", (owner, revision + 1, fingerprint))
                self.db.execute("INSERT INTO review_assignments VALUES(?,?,?,?,?)",
                                (fingerprint, revision + 1, person["participant_id"], owner, at))
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        return {"digest": fingerprint, "application_id": app, "owner": owner,
                "revision": revision + (former != owner), "live_authorization": False}

    def link_case(self, cases, fingerprint, case_id, anchor):
        """Project a recorded W52 attachment without granting any case authority."""
        _digest(fingerprint)
        _digest(anchor)
        require(cases.tenant_id == self.tenant_id, "review_queue_tenant_mismatch")
        case = cases.inspect(case_id, anchor=anchor)
        event = next(row for row in case["history"] if row["event_digest"] == anchor)
        require(event["kind"] == RELEASE_IMPACT_KIND
                and event["request"]["evidence"] == [{"kind": RELEASE_IMPACT_KIND, "digest": fingerprint}],
                "review_case_attachment_mismatch")
        request = event["request"]
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute("SELECT review_json,case_id,case_anchor FROM review_items WHERE digest=?",
                                  (fingerprint,)).fetchone()
            require(row is not None, "review_case_attachment_mismatch")
            item = json.loads(row[0])
            require(all(item[field] == request[field] for field in ("application_id", "workload_id", "environment")),
                    "review_case_attachment_mismatch")
            require(row[1:] in ((None, None), (case_id, anchor)), "review_case_already_linked")
            if row[1] is None:
                self.db.execute("UPDATE review_items SET case_id=?,case_anchor=?,revision=revision+1 WHERE digest=?",
                                (case_id, anchor, fingerprint))
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        return {"digest": fingerprint, "case_id": case_id, "case_anchor": anchor}


def render_review_queue(items):
    fields = ("application_id", "environment", "status", "owner", "at", "case_id")
    rows = ["<tr>" + "".join("<td>" + escape(str(item[field] or "—")) + "</td>" for field in fields) + "</tr>"
            for item in items]
    return ("""<!doctype html><html lang="en"><meta charset="utf-8"><title>Application reviews | Wardlattice</title>
<style>body{font:16px system-ui;margin:3rem auto;padding:0 1rem;max-width:78rem;color:#1c2733}table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:.7rem;border-bottom:1px solid #ccd6df;overflow-wrap:anywhere}th{background:#eaf0f5}</style>
<main><h1>Application reviews</h1><table><thead><tr><th>Application</th><th>Environment</th><th>Status</th>
<th>Owner</th><th>Observed</th><th>Case</th></tr></thead><tbody>""" + "".join(rows) + "</tbody></table></main></html>")
