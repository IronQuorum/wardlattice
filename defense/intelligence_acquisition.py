"""Verify provenance receipts for independently acquired defensive feed projections."""
from defense.discovery import require
from defense.engine import digest, timestamp
from defense.intelligence import KINDS, obj, reassess, validate_enterprise
from defense.inventory_adapters import exact, identifier
from defense.signed_approval import INTELLIGENCE_FEED_DOMAIN, _bytes, _signature


def reassess_acquired(base, profile, bundle, evaluated_at, policy, receipts, checkpoint, previous=None):
    validate_enterprise("snapshot", base)
    obj(bundle, {"contract_version", "scope", "feeds"})
    exact(policy, "scope max_receipt_seconds sources", "invalid_intelligence_acquisition_policy")
    require(policy["scope"] == base["scope"] == bundle["scope"], "intelligence_acquisition_scope_mismatch")
    age = policy["max_receipt_seconds"]
    require(type(age) is int and 1 <= age <= 86400, "invalid_intelligence_acquisition_window")
    sources = policy["sources"]
    require(isinstance(sources, dict) and {"sbom", "advisories"} <= sources.keys() <= KINDS.keys(),
            "invalid_intelligence_acquisition_sources")
    keys = set()
    for source in sources.values():
        exact(source, "source_id key_id public_key", "invalid_intelligence_acquisition_source")
        identifier(source["source_id"])
        key = _bytes(source["public_key"], 32)
        require(key not in keys, "intelligence_acquisition_key_reused")
        keys.add(key)
        identifier(source["key_id"])
    feeds = bundle["feeds"]
    require(isinstance(feeds, dict) and feeds.keys() <= sources.keys(), "invalid_intelligence_acquisition_feeds")
    require(isinstance(receipts, dict) and receipts.keys() == feeds.keys(), "intelligence_acquisition_receipt_set")
    exact(checkpoint, "policy_digest cursors", "invalid_intelligence_acquisition_checkpoint")
    cursors = checkpoint["cursors"]
    policy_digest = digest(policy)
    require(checkpoint["policy_digest"] == policy_digest and isinstance(cursors, dict)
            and cursors.keys() <= sources.keys()
            and all(type(value) is int and 0 <= value <= 2**63 - 1 for value in cursors.values()),
            "invalid_intelligence_acquisition_checkpoint")
    now = timestamp(evaluated_at)
    provenance, next_cursors = {}, dict(cursors)
    for kind, feed in sorted(feeds.items()):
        exact(feed, "source_id observed_at data", "invalid_intelligence_acquisition_feed")
        envelope, source = receipts[kind], sources[kind]
        exact(envelope, "key_id payload signature", "invalid_intelligence_acquisition_envelope")
        payload = envelope["payload"]
        exact(payload, "record_type contract_version policy_digest kind source_id sequence observed_at "
              "issued_at expires_at feed_digest original_sha256", "invalid_intelligence_acquisition_receipt")
        require(envelope["key_id"] == source["key_id"] and payload["record_type"] == "intelligence_feed_receipt"
                and payload["contract_version"] == "1.0" and payload["policy_digest"] == policy_digest
                and payload["kind"] == kind and payload["source_id"] == source["source_id"] == feed["source_id"]
                and payload["observed_at"] == feed["observed_at"] and payload["feed_digest"] == digest(feed),
                "intelligence_acquisition_receipt_mismatch")
        _signature(source["public_key"], INTELLIGENCE_FEED_DOMAIN, payload, envelope["signature"])
        observed, issued, expires = map(timestamp, (payload["observed_at"], payload["issued_at"], payload["expires_at"]))
        require(observed <= issued <= now < expires and (expires - issued).total_seconds() <= age,
                "intelligence_acquisition_receipt_expired")
        revision = payload["sequence"]
        require(type(revision) is int and cursors.get(kind, 0) < revision <= 2**63 - 1,
                "intelligence_acquisition_receipt_replayed")
        original = payload["original_sha256"]
        require(isinstance(original, str) and len(original) == 64 and all(c in "0123456789abcdef" for c in original),
                "intelligence_acquisition_original_digest_invalid")
        next_cursors[kind] = revision
        provenance[kind] = {"source_id": source["source_id"], "received_feed_digest": payload["feed_digest"],
                            "original_sha256": original, "receipt_digest": digest(envelope), "sequence": revision}
    report = reassess(base, profile, bundle, evaluated_at, previous)
    report["acquisition_provenance"] = {"policy_digest": policy_digest, "feeds": provenance,
                                         "next_checkpoint": {"policy_digest": policy_digest, "cursors": next_cursors}}
    return report
