"""Resume signed, minimized Elastic evidence delivery without raw event intake."""
from copy import deepcopy
import json
import re
import sqlite3

from defense.discovery import require, validate
from defense.engine import digest, timestamp
from defense.inventory_adapters import exact, identifier, sequence
from defense.pilot_connections import _config, _credential, _elastic, _get, _request
from defense.release_lineage import reconcile_release
from defense.signed_approval import PILOT_EVIDENCE_DOMAIN, _bytes, _signature

HASH = re.compile(r"[0-9a-f]{64}")
MAX_PAGE_BYTES = 768 * 1024
MAX_SNAPSHOTS = 4096
MAX_ENTRIES = 256


def _hash(value):
    require(isinstance(value, str) and HASH.fullmatch(value), "invalid_pilot_evidence_digest")


def _policy(policy):
    exact(policy, "record_type contract_version tenant_id source_id key_id public_key telemetry_profile_digest "
          "max_page_age_seconds release_policy_digests", "invalid_pilot_intake_policy")
    require(policy["record_type"] == "pilot_intake_policy" and policy["contract_version"] == "1.0",
            "invalid_pilot_intake_policy")
    for field in ("tenant_id", "source_id", "key_id"):
        identifier(policy[field])
    _bytes(policy["public_key"], 32)
    _hash(policy["telemetry_profile_digest"])
    age = policy["max_page_age_seconds"]
    require(type(age) is int and 1 <= age <= 3600, "invalid_pilot_page_age")
    pins = policy["release_policy_digests"]
    sequence(pins, 64, "pilot_release_policy_limit")
    for value in pins:
        _hash(value)
    require(len(set(pins)) == len(pins), "duplicate_pilot_release_policy")


def _alert(row, cutoff):
    exact(row, "alert_id source_binding_id detector_id signal subject observed_at evidence_digest", "invalid_pilot_alert")
    for field in ("alert_id", "source_binding_id", "detector_id", "signal"):
        identifier(row[field])
    identifier(row["subject"], "native_id")
    _hash(row["evidence_digest"])
    require(timestamp(row["observed_at"]) <= cutoff, "pilot_future_alert")
    return (row["source_binding_id"], row["alert_id"])


def _delivery(row, cutoff, tenant):
    exact(row, "receipt_id expectation_id asset source_id monitor_id window_start window_end observed_at "
          "capture_status event_count valid_count field_counts last_event_at", "invalid_pilot_delivery")
    for field in ("receipt_id", "expectation_id", "source_id", "monitor_id"):
        identifier(row[field])
    validate("asset_key", row["asset"])
    start, end, observed = map(timestamp, (row["window_start"], row["window_end"], row["observed_at"]))
    count, valid = row["event_count"], row["valid_count"]
    require(row["asset"]["tenant_id"] == tenant and row["source_id"] != row["monitor_id"]
            and start < end <= observed <= cutoff and (end - start).total_seconds() <= 604800
            and row["capture_status"] in ("complete", "partial", "unknown")
            and type(count) is int and type(valid) is int and 0 <= valid <= count <= 1000000,
            "invalid_pilot_delivery")
    fields = row["field_counts"]
    require(isinstance(fields, dict) and len(fields) <= 128, "invalid_pilot_delivery_fields")
    for field, n in fields.items():
        identifier(field, "native_id")
        require(type(n) is int and valid <= n <= count, "invalid_pilot_delivery_fields")
    last = row["last_event_at"]
    require(start <= timestamp(last) <= end if count else last is None, "invalid_pilot_last_event")
    return row["receipt_id"]


def _payload(policy, envelope):
    exact(envelope, "key_id payload signature", "invalid_pilot_page_envelope")
    page = envelope["payload"]
    exact(page, "record_type contract_version tenant_id source_id policy_digest position graph_id "
          "collected_at telemetry_profile_digest alerts delivery_receipts releases", "invalid_pilot_page")
    require(envelope["key_id"] == policy["key_id"] and page["record_type"] == "pilot_evidence_page"
            and page["contract_version"] == "1.0" and page["tenant_id"] == policy["tenant_id"]
            and page["source_id"] == policy["source_id"] and page["policy_digest"] == digest(policy)
            and page["telemetry_profile_digest"] == policy["telemetry_profile_digest"],
            "pilot_page_scope_mismatch")
    require(type(page["position"]) is int and 1 <= page["position"] <= MAX_SNAPSHOTS,
            "invalid_pilot_page_position")
    identifier(page["graph_id"])
    return page


def _verify_page(policy, release_policies, envelope, at):
    page = _payload(policy, envelope)
    _signature(policy["public_key"], PILOT_EVIDENCE_DOMAIN, page, envelope["signature"])
    emitted, now = timestamp(page["collected_at"]), timestamp(at)
    require(0 <= (now - emitted).total_seconds() <= policy["max_page_age_seconds"], "pilot_page_stale_or_future")
    for field in ("alerts", "delivery_receipts", "releases"):
        sequence(page[field], MAX_ENTRIES, "pilot_page_entry_limit")
    ids = [_alert(row, emitted) for row in page["alerts"]]
    assert_ids = [_delivery(row, emitted, policy["tenant_id"]) for row in page["delivery_receipts"]]
    require(len(set(ids)) == len(ids) and len(set(assert_ids)) == len(assert_ids)
            and len({(row["expectation_id"], row["source_id"]) for row in page["delivery_receipts"]}) == len(assert_ids),
            "duplicate_pilot_observation")
    release_ids = set()
    for bundle in page["releases"]:
        require(isinstance(bundle, dict), "invalid_pilot_release_bundle")
        pin = bundle.get("policy_digest")
        _hash(pin)
        require(pin in release_policies, "pilot_release_policy_unpinned")
        review = reconcile_release(release_policies[pin], bundle, at)
        key = (pin, review["release_id"])
        require(key not in release_ids, "duplicate_pilot_release")
        release_ids.add(key)
    return page


class PilotEvidenceInbox:
    """Append verified pages and checkpoints atomically within one scoped ledger."""
    def __init__(self, path, policy, release_policies):
        self.policy = deepcopy(policy)
        _policy(self.policy)
        sequence(release_policies, 64, "pilot_release_policy_limit")
        self.release_policies = {}
        for item in release_policies:
            require(isinstance(item, dict) and isinstance(item.get("scope"), dict)
                    and item["scope"].get("tenant_id") == self.policy["tenant_id"], "pilot_release_tenant_mismatch")
            pin = digest(item)
            require(pin not in self.release_policies, "duplicate_pilot_release_policy")
            self.release_policies[pin] = deepcopy(item)
        require(set(self.release_policies) == set(self.policy["release_policy_digests"]),
                "pilot_release_policy_pins_mismatch")
        self.db = sqlite3.connect(path, timeout=5, isolation_level=None)
        try:
            self.db.execute("PRAGMA trusted_schema=OFF")
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute("CREATE TABLE IF NOT EXISTS pilot_meta(id INTEGER PRIMARY KEY CHECK(id=1), policy_digest TEXT NOT NULL)")
            self.db.execute("""CREATE TABLE IF NOT EXISTS pilot_pages(
                position INTEGER PRIMARY KEY, graph_id TEXT NOT NULL UNIQUE, collected_at TEXT NOT NULL,
                envelope_digest TEXT NOT NULL, envelope_json TEXT NOT NULL)""")
            self.db.execute("INSERT OR IGNORE INTO pilot_meta VALUES(1,?)", (digest(self.policy),))
            require(self.db.execute("SELECT policy_digest FROM pilot_meta WHERE id=1").fetchone()
                    == (digest(self.policy),), "pilot_intake_policy_changed")
            self.db.commit()
        except Exception:
            self.db.rollback()
            self.db.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.db.close()

    def next_position(self):
        return self.db.execute("SELECT COALESCE(MAX(position),0)+1 FROM pilot_pages").fetchone()[0]

    def accept(self, envelope, now):
        page = _payload(self.policy, envelope)
        encoded = json.dumps(envelope, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
        fingerprint = digest(envelope)
        require(len(encoded.encode("utf-8")) <= MAX_PAGE_BYTES, "pilot_page_byte_limit")
        position = page["position"]
        self.db.execute("BEGIN IMMEDIATE")
        try:
            existing = self.db.execute("SELECT envelope_digest,envelope_json FROM pilot_pages WHERE position=?",
                                       (position,)).fetchone()
            if existing is not None:
                require(existing == (fingerprint, encoded), "pilot_page_replay_conflict")
                state = "already_processed"
            else:
                require(position == self.next_position(), "pilot_page_out_of_order")
                latest = self.db.execute("SELECT MAX(collected_at) FROM pilot_pages").fetchone()[0]
                require(latest is None or timestamp(latest) <= timestamp(page["collected_at"]),
                        "pilot_page_time_regressed")
                require(self.db.execute("SELECT 1 FROM pilot_pages WHERE graph_id=?", (page["graph_id"],)).fetchone() is None,
                        "pilot_graph_already_received")
                _verify_page(self.policy, self.release_policies, envelope, now)
                self.db.execute("INSERT INTO pilot_pages VALUES(?,?,?,?,?)",
                                (position, page["graph_id"], page["collected_at"], fingerprint, encoded))
                state = "processed"
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        return {"status": state, "position": position, "envelope_digest": fingerprint, "live_authorization": False}

    def export(self, graph_id):
        identifier(graph_id)
        row = self.db.execute("SELECT envelope_digest,envelope_json FROM pilot_pages WHERE graph_id=?",
                              (graph_id,)).fetchone()
        require(row is not None, "pilot_graph_evidence_missing")
        envelope = json.loads(row[1])
        require(digest(envelope) == row[0], "pilot_page_integrity_error")
        page = _payload(self.policy, envelope)
        require(page["graph_id"] == graph_id, "pilot_page_integrity_error")
        _signature(self.policy["public_key"], PILOT_EVIDENCE_DOMAIN, page, envelope["signature"])
        shared = {"contract_version": "1.0", "tenant_id": page["tenant_id"], "graph_id": graph_id}
        return {
            "alerts": {"record_type": "incident_alert_references", **shared, "records": page["alerts"]},
            "delivery": {"record_type": "telemetry_delivery_evidence", **shared,
                         "telemetry_profile_digest": page["telemetry_profile_digest"],
                         "evidence_id": "pilot-" + row[0], "receipts": page["delivery_receipts"]},
            "release_bundles": page["releases"], "source_page_digest": row[0], "live_authorization": False,
        }


def pull_elastic_page(inbox, config, now, *, transport=_get, credentials=_credential):
    """Fetch only the next signed envelope from the configured projection index."""
    _config(config)
    require(config["tenant_id"] == inbox.policy["tenant_id"], "pilot_projection_tenant_mismatch")
    position = inbox.next_position()
    require(position <= MAX_SNAPSHOTS, "pilot_intake_capacity")
    elastic = config["elastic"]
    auth = "ApiKey " + credentials(elastic["token_file"])
    _elastic(elastic, auth, transport)
    doc_id = f'{inbox.policy["source_id"]}-{position}'
    document = _request(transport, elastic["origin"], f'/{elastic["index"]}/_doc/{doc_id}',
                        auth, elastic["ca_file"])
    require(document.get("_index") == elastic["index"] and document.get("_id") == doc_id
            and document.get("found") is True, "pilot_projection_scope_mismatch")
    envelope = document.get("_source")
    require(_payload(inbox.policy, envelope)["position"] == position, "pilot_projection_position_mismatch")
    return inbox.accept(envelope, now)
