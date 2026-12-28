"""Serve an independently authorized canary response with local audit and stop."""
from copy import deepcopy
from datetime import timedelta
import re

from defense.discovery import require
from defense.engine import digest, timestamp
from defense.inventory_adapters import exact, identifier
from defense.signed_approval import DECOY_ACCESS_DOMAIN, _bytes, _signature
from defense.local_store import connect_local_store

HASH = re.compile(r"[0-9a-f]{64}")


def _policy(policy):
    exact(policy, "record_type contract_version tenant_id policy_id gateway_id route_id application_id decoy_id "
          "environment enabled reviewer_id key_id public_key max_ticket_seconds max_per_minute", "invalid_decoy_policy")
    require(policy["record_type"] == "ai_decoy_policy" and policy["contract_version"] == "1.0"
            and type(policy["enabled"]) is bool and policy["environment"] in ("synthetic", "staging"),
            "invalid_decoy_policy")
    for field in ("tenant_id", "policy_id", "gateway_id", "route_id", "application_id", "decoy_id",
                  "reviewer_id", "key_id"):
        identifier(policy[field])
    _bytes(policy["public_key"], 32)
    require(type(policy["max_ticket_seconds"]) is int and 1 <= policy["max_ticket_seconds"] <= 300
            and type(policy["max_per_minute"]) is int and 1 <= policy["max_per_minute"] <= 120,
            "invalid_decoy_policy_bounds")


def prepare_decoy_access(policy, report, request_id):
    """Pin the exact, corroborated synthetic or staging request for a reviewer."""
    _policy(policy)
    require(policy["enabled"] and isinstance(report, dict)
            and report.get("record_type") == "ai_gateway_signal_review" and report.get("contract_version") == "1.0"
            and report.get("tenant_id") == policy["tenant_id"] and report.get("gateway_id") == policy["gateway_id"]
            and report.get("live_authorization") is False
            and report.get("review_digest") == digest({k: v for k, v in report.items() if k != "review_digest"}),
            "decoy_review_binding_invalid")
    requested = identifier(request_id, "native_id")
    candidates = [item for item in report["observations"] if item["request_id"] == requested]
    require(len(candidates) == 1, "decoy_review_request_missing")
    item = candidates[0]
    require(all(item[field] == policy[field] for field in ("route_id", "application_id", "environment"))
            and item["status"] == "corroborated_ai_policy_signal", "decoy_review_outside_scope")
    timestamp(report["evaluated_at"])
    return {"policy_digest": digest(policy), "review_digest": report["review_digest"], "reviewed_at": report["evaluated_at"],
            "tenant_id": policy["tenant_id"], "decoy_id": policy["decoy_id"], "gateway_id": policy["gateway_id"],
            "route_id": policy["route_id"], "request_id": requested}


class DecoyJournal:
    """Consume each signed canary request once and retain only scoped evidence."""
    def __init__(self, path, policy):
        self.policy = deepcopy(policy)
        _policy(self.policy)
        self.db = connect_local_store(path)
        try:
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute("""CREATE TABLE IF NOT EXISTS decoy_config(
                id INTEGER PRIMARY KEY CHECK(id=1), policy_digest TEXT NOT NULL, stopped INTEGER NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS decoy_visits(
                request_id TEXT PRIMARY KEY, approval_id TEXT UNIQUE NOT NULL, accepted_at TEXT NOT NULL,
                ticket_digest TEXT NOT NULL, review_digest TEXT NOT NULL)""")
            self.db.execute("CREATE INDEX IF NOT EXISTS decoy_visits_time ON decoy_visits(accepted_at)")
            self.db.execute("INSERT OR IGNORE INTO decoy_config VALUES(1,?,0)", (digest(self.policy),))
            require(self.db.execute("SELECT policy_digest FROM decoy_config WHERE id=1").fetchone()
                    == (digest(self.policy),), "decoy_policy_changed")
            self.db.commit()
        except Exception:
            self.db.rollback()
            self.db.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.db.close()

    def stop(self):
        self.db.execute("UPDATE decoy_config SET stopped=1 WHERE id=1")

    def redeem(self, envelope, at):
        policy = self.policy
        exact(envelope, "key_id payload signature", "invalid_decoy_ticket")
        claim = envelope["payload"]
        exact(claim, "record_type contract_version policy_digest review_digest reviewed_at tenant_id decoy_id gateway_id "
              "route_id request_id reviewer_id approval_id issued_at expires_at", "invalid_decoy_ticket")
        require(policy["enabled"] and envelope["key_id"] == policy["key_id"]
                and claim["record_type"] == "ai_decoy_ticket" and claim["contract_version"] == "1.0"
                and claim["policy_digest"] == digest(policy)
                and all(claim[field] == policy[field] for field in ("tenant_id", "decoy_id", "gateway_id", "route_id", "reviewer_id")),
                "decoy_ticket_outside_scope")
        _signature(policy["public_key"], DECOY_ACCESS_DOMAIN, claim, envelope["signature"])
        rid, aid = identifier(claim["request_id"], "native_id"), identifier(claim["approval_id"])
        require(isinstance(claim["review_digest"], str) and HASH.fullmatch(claim["review_digest"]),
                "invalid_decoy_review_digest")
        reviewed, issued, expiry, now = map(timestamp, (claim["reviewed_at"], claim["issued_at"], claim["expires_at"], at))
        require(reviewed <= issued <= now < expiry and (expiry - reviewed).total_seconds() <= policy["max_ticket_seconds"],
                "decoy_ticket_stale")
        cutoff = (now - timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            require(self.db.execute("SELECT stopped FROM decoy_config WHERE id=1").fetchone() == (0,), "decoy_stopped")
            total, latest = self.db.execute("SELECT COUNT(*),MAX(accepted_at) FROM decoy_visits").fetchone()
            require(latest is None or at >= latest, "decoy_clock_regressed")
            require(total < 10000 and self.db.execute("SELECT COUNT(*) FROM decoy_visits WHERE accepted_at>?",
                                                      (cutoff,)).fetchone()[0] < policy["max_per_minute"],
                    "decoy_capacity_or_rate")
            require(self.db.execute("SELECT 1 FROM decoy_visits WHERE request_id=? OR approval_id=?",
                                    (rid, aid)).fetchone() is None, "decoy_ticket_consumed")
            self.db.execute("INSERT INTO decoy_visits VALUES(?,?,?,?,?)",
                            (rid, aid, at, digest(envelope), claim["review_digest"]))
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        return {"record_type": "synthetic_decoy_visit", "contract_version": "1.0", "decoy_id": policy["decoy_id"],
                "request_id": rid, "accepted_at": at, "review_digest": claim["review_digest"],
                "response": {"service": "fixture-support-agent", "status": "synthetic", "tools": []},
                "live_authorization": False}
