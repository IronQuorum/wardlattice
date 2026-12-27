"""Project scoped OTLP application logs to minimized structured records."""
from collections import Counter
from datetime import datetime, timedelta, timezone
import re

from defense.discovery import require
from defense.inventory_adapters import exact, identifier, sequence

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
HEX = {32: re.compile(r"[0-9a-f]{32}"), 16: re.compile(r"[0-9a-f]{16}")}
NANOS = re.compile(r"[1-9][0-9]{0,18}")
LEVELS = ("trace", "debug", "info", "warn", "error", "fatal")
MAX_LOG_RECORDS = 1024


def _attributes(rows, allow):
    sequence(rows, 128, "application_log_attribute_limit")
    kept = {}
    for item in rows:
        require(isinstance(item, dict), "invalid_application_log_attribute")
        key = item.get("key")
        if not isinstance(key, str) or key not in allow:
            continue
        value = item.get("value")
        require(key not in kept and isinstance(value, dict) and set(value) == {"stringValue"}
                and isinstance(value["stringValue"], str), "invalid_application_log_attribute")
        kept[key] = value["stringValue"]
    return kept


def _time(data):
    require(isinstance(data, str) and NANOS.fullmatch(data), "invalid_application_log_time")
    seconds, nanos = divmod(int(data), 10**9)
    try:
        instant = EPOCH + timedelta(seconds=seconds)
    except OverflowError:
        raise ValueError("invalid_application_log_time") from None
    return f"{instant:%Y-%m-%dT%H:%M:%S}.{nanos:09d}Z"


def _correlation(record, result):
    trace, span = record.get("traceId"), record.get("spanId")
    if trace is None and span is None:
        return
    for raw, field, width in ((trace, "trace.id", 32), (span, "span.id", 16)):
        require(isinstance(raw, str) and HEX[width].fullmatch(raw) and raw != "0" * width,
                "invalid_application_log_trace")
        result[field] = raw


def project_application_logs(policy, batch):
    """Project operator-configured service logs without message bodies or arbitrary attributes."""
    exact(policy, "record_type contract_version tenant_id service_name service_version environment allowed_actions",
          "invalid_application_log_policy")
    require(policy["record_type"] == "application_log_projection_policy" and policy["contract_version"] == "1.0",
            "invalid_application_log_policy")
    for field in ("tenant_id", "service_name", "service_version", "environment"):
        identifier(policy[field])
    actions = policy["allowed_actions"]
    sequence(actions, 64, "application_log_action_limit")
    for action in actions:
        identifier(action)
    allowed = set(actions)
    require(len(allowed) == len(actions), "duplicate_application_log_action")
    exact(batch, "resourceLogs", "invalid_application_log_batch")
    sequence(batch["resourceLogs"], 32, "application_log_resource_limit")
    output, skipped = [], Counter()
    total = 0
    expected = {"service.name": policy["service_name"], "service.version": policy["service_version"],
                "deployment.environment.name": policy["environment"]}
    for group in batch["resourceLogs"]:
        require(isinstance(group, dict) and isinstance(group.get("resource"), dict), "invalid_application_log_resource")
        observed = _attributes(group["resource"].get("attributes", []), expected)
        groups = group.get("scopeLogs")
        sequence(groups, 64, "application_log_scope_limit")
        for scope in groups:
            require(isinstance(scope, dict), "invalid_application_log_scope")
            logs = scope.get("logRecords")
            sequence(logs, MAX_LOG_RECORDS, "application_log_record_limit")
            total += len(logs)
            require(total <= MAX_LOG_RECORDS, "application_log_record_limit")
            for record in logs:
                if observed != expected:
                    skipped["resource_scope_mismatch"] += 1
                    continue
                try:
                    require(isinstance(record, dict), "invalid_application_log")
                    level = record.get("severityNumber")
                    require(type(level) is int and 1 <= level <= 24, "invalid_application_log_severity")
                    projected = {"@timestamp": _time(record.get("timeUnixNano")), "log.level": LEVELS[(level - 1) // 4],
                                 **expected, "tenant.id": policy["tenant_id"], "event.dataset": "wardlattice.application"}
                    _correlation(record, projected)
                    action = _attributes(record.get("attributes", []), {"event.action"}).get("event.action")
                    if action in allowed:
                        projected["event.action"] = action
                    output.append(projected)
                except ValueError:
                    skipped["invalid_log_record"] += 1
    return {"record_type": "structured_application_logs", "contract_version": "1.0",
            "records": output, "observed_count": total, "rejected_counts": dict(sorted(skipped.items())),
            "live_authorization": False}
