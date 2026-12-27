"""Normalize AWS WAF telemetry and review scoped policy changes offline."""
from collections import Counter
from datetime import datetime, timedelta, timezone
import re

from defense.discovery import require
from defense.engine import digest, timestamp
from defense.inventory_adapters import exact, identifier, sequence

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
ACL = re.compile(r"arn:(aws|aws-cn|aws-us-gov):wafv2:[a-z0-9-]+:[0-9]{12}:(regional|global)/webacl/[A-Za-z0-9_-]+/[0-9a-f-]{36}")
ASSET = re.compile(r"asset-[0-9a-f]{64}")
ACTIONS = {"ALLOW", "BLOCK", "CAPTCHA", "CHALLENGE"}
NONTERMINATING = {"COUNT", "CAPTCHA", "CHALLENGE"}


def _policy(policy):
    exact(policy, "record_type contract_version tenant_id policy_id web_acl_arn http_source_name http_source_id "
          "max_age_seconds routes", "invalid_waf_policy")
    require(policy["record_type"] == "waf_evidence_policy" and policy["contract_version"] == "1.0"
            and isinstance(policy["web_acl_arn"], str) and ACL.fullmatch(policy["web_acl_arn"]),
            "invalid_waf_policy")
    for k in ("tenant_id", "policy_id", "http_source_name", "http_source_id"):
        identifier(policy[k], "native_id")
    age = policy["max_age_seconds"]
    require(type(age) is int and 1 <= age <= 86400, "invalid_waf_age")
    routes = {}
    sequence(policy["routes"], 2048, "waf_route_limit")
    for route in policy["routes"]:
        exact(route, "method path route_id application_id environment", "invalid_waf_route")
        path, method = route["path"], route["method"]
        require(isinstance(path, str) and 1 <= len(path) <= 256 and path.startswith("/")
                and path.isascii() and path.isprintable() and "?" not in path and "#" not in path
                and isinstance(method, str) and re.fullmatch(r"[A-Z]{1,12}", method)
                and isinstance(route["application_id"], str) and ASSET.fullmatch(route["application_id"])
                and (method, path) not in routes, "invalid_waf_route")
        identifier(route["route_id"])
        identifier(route["environment"])
        routes[(method, path)] = route
    return routes


def _time(raw):
    require(type(raw) is int and 0 <= raw <= 253402300799999, "invalid_waf_timestamp")
    return EPOCH + timedelta(milliseconds=raw)


def _nonterminating(rows):
    sequence(rows, 300, "waf_matched_rule_limit")
    output = set()
    for item in rows:
        require(isinstance(item, dict), "invalid_waf_matched_rule")
        rule = identifier(item.get("ruleId"), "native_id")
        action = identifier(item.get("action"))
        require(action in NONTERMINATING, "invalid_waf_nonterminating_action")
        output.add((rule, action))
    return output


def project_aws_waf(policy, batch, at):
    """Retain provider dispositions and exact application scope with no raw requests."""
    routes = _policy(policy)
    exact(batch, "record_type contract_version tenant_id policy_digest records", "invalid_waf_batch")
    require(batch["record_type"] == "aws_waf_log_export" and batch["contract_version"] == "1.0"
            and batch["tenant_id"] == policy["tenant_id"] and batch["policy_digest"] == digest(policy),
            "waf_batch_scope_mismatch")
    sequence(batch["records"], 4096, "waf_record_limit")
    now = timestamp(at)
    reviews, dropped = {}, Counter()
    for record in batch["records"]:
        require(isinstance(record, dict), "invalid_waf_record")
        require(record.get("webaclId") == policy["web_acl_arn"]
                and record.get("httpSourceName") == policy["http_source_name"]
                and record.get("httpSourceId") == policy["http_source_id"], "waf_record_scope_mismatch")
        when = _time(record.get("timestamp"))
        # AWS logs have millisecond precision; at is the close of this UTC second.
        require(when.replace(microsecond=0) <= now, "future_waf_record")
        request = record.get("httpRequest")
        require(isinstance(request, dict), "invalid_waf_request")
        rid = identifier(request.get("requestId"), "native_id")
        method, path = request.get("httpMethod"), request.get("uri")
        require(isinstance(method, str) and isinstance(path, str) and len(path) <= 8192, "invalid_waf_request")
        route = routes.get((method, path))
        if (now - when).total_seconds() > policy["max_age_seconds"]:
            dropped["stale"] += 1
            continue
        action = record.get("action")
        require(isinstance(action, str) and action in ACTIONS, "invalid_waf_action")
        rules = _nonterminating(record.get("nonTerminatingMatchingRules", []))
        groups = record.get("ruleGroupList", [])
        sequence(groups, 100, "waf_rule_group_limit")
        for group in groups:
            require(isinstance(group, dict), "invalid_waf_rule_group")
            rules |= _nonterminating(group.get("nonTerminatingMatchingRules", []))
        require(len(rules) <= 300, "waf_matched_rule_limit")
        labels = record.get("labels", [])
        sequence(labels, 100, "waf_label_limit")
        label_ids = []
        for label in labels:
            require(isinstance(label, dict), "invalid_waf_label")
            label_ids.append(identifier(label.get("name"), "native_id"))
        terminating = identifier(record.get("terminatingRuleId"), "native_id")
        content = {"request_id": rid, "observed_at": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
                   "observed_at_ms": record["timestamp"], "application_id": route["application_id"] if route else None,
                   "route_id": route["route_id"] if route else None, "environment": route["environment"] if route else None,
                   "scope_status": "mapped" if route else "unmapped", "action": action,
                   "terminating_rule": terminating, "labels": sorted(set(label_ids)),
                   "matched_rules": [{"rule_id": name, "action": result} for name, result in sorted(rules)],
                   "mitigation_effectiveness_established": False}
        require(rid not in reviews or reviews[rid] == content, "conflicting_waf_request")
        reviews[rid] = content
    report = {"record_type": "waf_evidence_review", "contract_version": "1.0", "provider": "aws_waf",
              "tenant_id": policy["tenant_id"], "policy_digest": digest(policy), "web_acl_arn": policy["web_acl_arn"],
              "evaluated_at": at, "events": [dict(v, evidence_digest=digest([policy["web_acl_arn"], v]))
                                             for _, v in sorted(reviews.items())],
              "dropped_counts": dict(sorted(dropped.items())), "live_authorization": False}
    return {**report, "review_digest": digest(report)}


def _snapshot(policy, snapshot):
    exact(snapshot, "record_type contract_version tenant_id web_acl_arn observed_at revision_id rules",
          "invalid_waf_policy_snapshot")
    require(snapshot["record_type"] == "waf_policy_snapshot" and snapshot["contract_version"] == "1.0"
            and snapshot["tenant_id"] == policy["tenant_id"] and snapshot["web_acl_arn"] == policy["web_acl_arn"],
            "waf_snapshot_scope_mismatch")
    identifier(snapshot["revision_id"], "native_id")
    timestamp(snapshot["observed_at"])
    mapped, priorities = {}, set()
    sequence(snapshot["rules"], 1024, "waf_snapshot_rule_limit")
    for rule in snapshot["rules"]:
        exact(rule, "rule_id priority action statement_digest", "invalid_waf_snapshot_rule")
        rid = identifier(rule["rule_id"], "native_id")
        priority = rule["priority"]
        require(rid not in mapped and type(priority) is int and 0 <= priority <= 2**31 - 1 and priority not in priorities
                and identifier(rule["action"]) in ACTIONS | NONTERMINATING | {"MANAGED"}
                and isinstance(rule["statement_digest"], str) and re.fullmatch(r"[0-9a-f]{64}", rule["statement_digest"]),
                "invalid_waf_snapshot_rule")
        mapped[rid] = rule
        priorities.add(priority)
    return mapped


def compare_waf_policy(policy, before, after):
    """Compare independently observed rule summaries for the same WAF ACL."""
    _policy(policy)
    old, new = _snapshot(policy, before), _snapshot(policy, after)
    require(timestamp(before["observed_at"]) < timestamp(after["observed_at"]), "waf_snapshot_order")
    require(before["revision_id"] != after["revision_id"] or old == new, "waf_revision_content_conflict")
    changes = [{"rule_id": key, "before": old.get(key), "after": new.get(key)}
               for key in sorted(old.keys() | new.keys()) if old.get(key) != new.get(key)]
    return {"record_type": "waf_policy_change_review", "contract_version": "1.0", "tenant_id": policy["tenant_id"],
            "before_digest": digest(before), "after_digest": digest(after), "changes": changes,
            "live_authorization": False}


def correlate_gateway(report, gateway, bindings, max_skew_seconds):
    """Join exact independently supplied evidence references, preserving ambiguity."""
    for document, kind in ((report, "waf_evidence_review"), (gateway, "ai_gateway_signal_review")):
        require(isinstance(document, dict) and document.get("record_type") == kind
                and document.get("review_digest") == digest({k: v for k, v in document.items() if k != "review_digest"}),
                "invalid_waf_correlation_report")
    require(report["tenant_id"] == gateway["tenant_id"] and type(max_skew_seconds) is int
            and 0 <= max_skew_seconds <= 300, "waf_correlation_scope_mismatch")
    sequence(bindings, 4096, "waf_correlation_limit")
    left = {row["evidence_digest"]: row for row in report["events"]}
    right = {row["request_id"]: row for row in gateway["observations"]}
    results, seen, mapped = [], set(), set()
    for binding in bindings:
        exact(binding, "waf_evidence_digest gateway_request_id evidence_id", "invalid_waf_correlation_binding")
        name = identifier(binding["evidence_id"])
        edge_request = identifier(binding["gateway_request_id"], "native_id")
        fingerprint = binding["waf_evidence_digest"]
        require(isinstance(fingerprint, str) and re.fullmatch(r"[0-9a-f]{64}", fingerprint)
                and name not in seen and fingerprint not in mapped,
                "duplicate_waf_correlation")
        seen.add(name)
        mapped.add(fingerprint)
        event, observation = left.get(fingerprint), right.get(edge_request)
        scope = ("application_id", "environment")
        linked = (event is not None and observation is not None and all(event[k] is not None
                  and observation[k] == event[k] for k in scope)
                  and abs((timestamp(event["observed_at"]) - timestamp(observation["observed_at"])).total_seconds())
                  <= max_skew_seconds)
        results.append({"evidence_id": name, "waf_evidence_digest": fingerprint, "gateway_request_id": edge_request,
                        "status": "linked_observations" if linked else "unresolved", "causation_established": False})
    return {"record_type": "waf_gateway_correlation_review", "contract_version": "1.0",
            "tenant_id": report["tenant_id"], "waf_review_digest": report["review_digest"],
            "gateway_review_digest": gateway["review_digest"], "links": sorted(results, key=lambda r: r["evidence_id"]),
            "unmapped_waf_evidence": sorted(left.keys() - mapped), "live_authorization": False}
