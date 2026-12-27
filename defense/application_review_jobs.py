"""Durable, tenant/environment-partitioned advisory application review jobs."""
from copy import deepcopy
from datetime import timedelta
import re
from secrets import token_urlsafe
import sqlite3

from defense.discovery import require
from defense.engine import digest, timestamp
from defense.inventory_adapters import exact, identifier, sequence

ASSET = re.compile(r"asset-[0-9a-f]{64}")
HASH = re.compile(r"[0-9a-f]{64}")
MAX_JOBS = 50000
MAX_ROUTE_LINKS = 16384
MAX_ATTEMPTS = 5


def _matches(value, pattern, reason):
    require(isinstance(value, str) and pattern.fullmatch(value), reason)


def _config(policy):
    exact(policy, "record_type contract_version tenant_id environment graph_id lease_seconds routes",
          "invalid_application_job_policy")
    require(policy["record_type"] == "application_review_job_policy" and policy["contract_version"] == "1.0",
            "invalid_application_job_policy")
    for field in ("tenant_id", "environment", "graph_id"):
        identifier(policy[field])
    age = policy["lease_seconds"]
    require(type(age) is int and 1 <= age <= 300, "invalid_application_job_lease")
    routes = policy["routes"]
    require(isinstance(routes, dict) and len(routes) <= 4096, "application_job_route_limit")
    total = 0
    for asset, applications in routes.items():
        _matches(asset, ASSET, "invalid_routed_asset")
        sequence(applications, 64, "application_job_fanout_limit")
        for app in applications:
            _matches(app, ASSET, "invalid_routed_application")
        require(len(set(applications)) == len(applications), "duplicate_routed_application")
        total += len(applications)
    require(total <= MAX_ROUTE_LINKS, "application_job_route_limit")


class ApplicationReviewJobs:
    """Persist advisory work, lease attempts and result digests in one local partition."""
    def __init__(self, path, policy):
        self.policy = deepcopy(policy)
        _config(self.policy)
        self.db = sqlite3.connect(path, timeout=5, isolation_level=None)
        try:
            self.db.execute("PRAGMA trusted_schema=OFF")
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute("CREATE TABLE IF NOT EXISTS job_meta(id INTEGER PRIMARY KEY CHECK(id=1), policy_digest TEXT NOT NULL)")
            self.db.execute("""CREATE TABLE IF NOT EXISTS review_changes(
                change_id TEXT PRIMARY KEY, content_digest TEXT NOT NULL, evidence_digest TEXT NOT NULL,
                observed_at TEXT NOT NULL, applications INTEGER NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS application_jobs(
                job_id TEXT PRIMARY KEY, change_id TEXT NOT NULL, application_id TEXT NOT NULL, state TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0, worker TEXT, fence TEXT, deadline TEXT, result_digest TEXT)""")
            self.db.execute("CREATE INDEX IF NOT EXISTS application_job_state ON application_jobs(state,deadline,job_id)")
            self.db.execute("INSERT OR IGNORE INTO job_meta VALUES(1,?)", (digest(self.policy),))
            require(self.db.execute("SELECT policy_digest FROM job_meta WHERE id=1").fetchone()
                    == (digest(self.policy),), "application_job_policy_mismatch")
            self.db.commit()
        except Exception:
            self.db.rollback()
            self.db.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.db.close()

    def enqueue(self, change, now):
        exact(change, "tenant_id environment graph_id change_id affected_assets observed_at evidence_digest",
              "invalid_application_review_change")
        require(all(change[k] == self.policy[k] for k in ("tenant_id", "environment", "graph_id")),
                "application_job_change_scope_mismatch")
        cid = identifier(change["change_id"])
        _matches(change["evidence_digest"], HASH, "invalid_application_change_digest")
        assets = change["affected_assets"]
        sequence(assets, 128, "application_change_assets_limit")
        for asset in assets:
            _matches(asset, ASSET, "invalid_changed_asset")
        require(len(set(assets)) == len(assets) and timestamp(change["observed_at"]) <= timestamp(now),
                "invalid_application_review_change")
        apps = sorted({app for asset in assets for app in self.policy["routes"].get(asset, [])})
        unknown = sorted(asset for asset in assets if not self.policy["routes"].get(asset))
        binding = digest(change)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            prior = self.db.execute("SELECT content_digest,applications FROM review_changes WHERE change_id=?", (cid,)).fetchone()
            if prior is not None:
                require(prior == (binding, len(apps)), "application_change_replay_conflict")
            else:
                require(self.db.execute("SELECT COUNT(*) FROM review_changes").fetchone()[0] < MAX_JOBS
                        and self.db.execute("SELECT COUNT(*) FROM application_jobs").fetchone()[0] + len(apps) <= MAX_JOBS,
                        "application_job_capacity")
                self.db.execute("INSERT INTO review_changes VALUES(?,?,?,?,?)",
                                (cid, binding, change["evidence_digest"], change["observed_at"], len(apps)))
                self.db.executemany("INSERT INTO application_jobs(job_id,change_id,application_id,state) VALUES(?,?,?,'pending')",
                                    [(digest([change["tenant_id"], change["environment"], cid, app]), cid, app) for app in apps])
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        return {"status": "already_seen" if prior else "enqueued", "applications": len(apps),
                "unmapped_assets": unknown, "live_authorization": False}

    def claim(self, worker, now, limit=10):
        identifier(worker)
        at = timestamp(now)
        require(type(limit) is int and 1 <= limit <= 100, "invalid_application_job_batch")
        deadline = (at + timedelta(seconds=self.policy["lease_seconds"])).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute("""UPDATE application_jobs SET state='review_required'
                WHERE state='leased' AND deadline<=? AND attempts>=?""", (now, MAX_ATTEMPTS))
            rows = self.db.execute("""SELECT j.job_id,j.application_id,j.change_id,j.attempts,c.evidence_digest
                FROM application_jobs j JOIN review_changes c ON j.change_id=c.change_id
                WHERE (j.state='pending' OR (j.state='leased' AND j.deadline<=?))
                AND c.observed_at<=? ORDER BY c.observed_at,j.job_id LIMIT ?""", (now, now, limit)).fetchall()
            claims = []
            for job_id, app, cid, attempts, evidence in rows:
                fence = token_urlsafe(24)
                self.db.execute("""UPDATE application_jobs SET state='leased',attempts=?,worker=?,fence=?,deadline=?
                    WHERE job_id=?""", (attempts + 1, worker, fence, deadline, job_id))
                claims.append({"job_id": job_id, "application_id": app, "change_id": cid, "evidence_digest": evidence,
                               "worker": worker, "lease": fence, "deadline": deadline, "attempt": attempts + 1})
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        return claims

    def complete(self, job_id, worker, lease, result_digest, now):
        _matches(job_id, HASH, "invalid_application_job_id")
        _matches(result_digest, HASH, "invalid_application_job_result")
        require(isinstance(lease, str) and re.fullmatch(r"[A-Za-z0-9_-]{32}", lease),
                "invalid_application_job_fence")
        identifier(worker)
        timestamp(now)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute("SELECT state,worker,fence,deadline,result_digest FROM application_jobs WHERE job_id=?",
                                  (job_id,)).fetchone()
            require(row is not None and row[1:3] == (worker, lease), "application_job_lease_mismatch")
            if row[0] == "completed":
                require(row[4] == result_digest, "application_job_result_conflict")
                state = "already_completed"
            else:
                require(row[0] == "leased" and now < row[3], "application_job_lease_expired")
                self.db.execute("UPDATE application_jobs SET state='completed',result_digest=? WHERE job_id=?",
                                (result_digest, job_id))
                state = "completed"
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        return {"job_id": job_id, "status": state, "live_authorization": False}

    def status(self):
        counts = dict(self.db.execute("SELECT state,COUNT(*) FROM application_jobs GROUP BY state").fetchall())
        return {"tenant_id": self.policy["tenant_id"], "environment": self.policy["environment"], "counts": counts,
                "live_authorization": False}
