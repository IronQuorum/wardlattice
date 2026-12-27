"""Build a tenant-scoped incident dashboard from verified local case journals."""
from collections import Counter
from html import escape
from statistics import mean, median

from defense.discovery import require
from defense.engine import digest, timestamp
from defense.incident_cases import SEVERITIES, _apply
from defense.inventory_adapters import exact, identifier

MAX_REPORT_CASES = 256
MAX_SLA_SECONDS = 365 * 86400


def _policy(policy, tenant):
    exact(policy, "record_type contract_version tenant_id policy_id targets", "invalid_incident_sla_policy")
    require(policy["record_type"] == "incident_sla_policy" and policy["contract_version"] == "1.0"
            and policy["tenant_id"] == tenant, "incident_sla_scope_mismatch")
    identifier(policy["policy_id"])
    exact(policy["targets"], "low medium high critical", "invalid_incident_sla_targets")
    for limits in policy["targets"].values():
        exact(limits, "first_triage_seconds resolution_seconds", "invalid_incident_sla_targets")
        require(all(type(value) is int and 1 <= value <= MAX_SLA_SECONDS for value in limits.values()),
                "invalid_incident_sla_threshold")
    return policy["targets"]


def _stats(samples):
    return {"completed": len(samples), "mean_seconds": round(mean(samples), 3) if samples else None,
            "median_seconds": median(samples) if samples else None}


def _clock(start, end, now, limit):
    elapsed = int(((end or now) - start).total_seconds())
    status = "breached" if elapsed > limit else "met" if end is not None else "pending"
    return {"elapsed_seconds": elapsed, "target_seconds": limit, "status": status, "complete": end is not None}


def _case_row(history, tenant, start, now, targets):
    opened = timestamp(history[0]["request"]["at"])
    if not start <= opened <= now:
        return None
    state, first_triage, first_resolution, last_resolution = None, None, None, None
    episode_start, reopen_count, anchor = opened, 0, None
    for event in history:
        request = event["request"]
        at = timestamp(request["at"])
        if at > now:
            break
        prior = state["status"] if state else None
        state = _apply(state, event["kind"], request, tenant)
        anchor = event["event_digest"]
        if event["kind"] != "transition":
            continue
        status = state["status"]
        if status == "triaged" and first_triage is None:
            first_triage = at
        if status == "resolved":
            first_resolution = first_resolution or at
            last_resolution = at
        if status == "investigating" and prior in ("resolved", "closed"):
            reopen_count += 1
            episode_start, last_resolution = at, None
    limits = targets[state["severity"]]
    return {"case_id": state["case_id"], "case_revision": state["revision"], "case_anchor": anchor,
            "status": state["status"], "severity": state["severity"], "reopen_count": reopen_count,
            "assigned_human_lead": bool(state.get("assignment", {}).get("lead_id")),
            "recorded_disposition": any(ref["kind"] == "disposition" for ref in state["evidence"]),
            "first_resolution_seconds": int((first_resolution - opened).total_seconds()) if first_resolution else None,
            "first_triage_sla": _clock(opened, first_triage, now, limits["first_triage_seconds"]),
            "current_resolution_sla": _clock(episode_start, last_resolution, now, limits["resolution_seconds"])}


def dashboard(cases, policy, window_start, evaluated_at):
    """Compute historical as-of metrics from a single consistent local database read."""
    return dashboard_windows(cases, policy, [(window_start, evaluated_at)])[0]


def dashboard_windows(cases, policy, windows):
    """Evaluate bounded windows against one consistent, read-only journal snapshot."""
    require(1 <= len(windows) <= 16, "invalid_incident_dashboard_window_count")
    timestamps = [(timestamp(start), timestamp(now)) for start, now in windows]
    require(all(start <= now for start, now in timestamps), "invalid_incident_dashboard_window")
    tenant = cases.tenant_id
    targets = _policy(policy, tenant)
    window_rows = [[] for _ in windows]
    with cases._connect() as conn:
        ids = conn.execute("SELECT case_id FROM case_ids ORDER BY case_id LIMIT ?", (MAX_REPORT_CASES + 1,)).fetchall()
        require(len(ids) <= MAX_REPORT_CASES, "incident_dashboard_case_capacity")
        for (case_id,) in ids:
            history = cases._read(conn, case_id)["history"]
            require(history, "case_journal_missing")
            for rows, (start, now) in zip(window_rows, timestamps):
                row = _case_row(history, tenant, start, now, targets)
                if row is not None:
                    rows.append(row)
    return [_dashboard_report(tenant, policy, start, now, rows)
            for (start, now), rows in zip(windows, window_rows)]


def _dashboard_report(tenant, policy, window_start, evaluated_at, rows):
    metrics = {
        "included_cases": len(rows),
        "case_status_counts": dict(sorted(Counter(r["status"] for r in rows).items())),
        "severity_counts": {grade: sum(r["severity"] == grade for r in rows) for grade in sorted(SEVERITIES)},
        "time_to_first_triage": _stats([r["first_triage_sla"]["elapsed_seconds"] for r in rows
                                       if r["first_triage_sla"]["complete"]]),
        "time_to_first_resolution": _stats([r["first_resolution_seconds"] for r in rows
                                           if r["first_resolution_seconds"] is not None]),
        "first_triage_sla": dict(sorted(Counter(r["first_triage_sla"]["status"] for r in rows).items())),
        "current_resolution_sla": dict(sorted(Counter(r["current_resolution_sla"]["status"] for r in rows).items())),
        "cases_reopened": sum(r["reopen_count"] > 0 for r in rows),
        "cases_with_human_lead": sum(r["assigned_human_lead"] for r in rows),
        "cases_with_disposition_reference": sum(r["recorded_disposition"] for r in rows),
        "mean_time_to_detect": {"status": "unavailable", "reason": "incident_onset_and_detection_times_not_bound"},
    }
    report = {"record_type": "incident_metrics_dashboard", "contract_version": "1.0", "tenant_id": tenant,
              "window_start": window_start, "evaluated_at": evaluated_at, "policy_digest": digest(policy),
              "metrics": metrics, "cases": rows, "live_authorization": False}
    return {**report, "report_digest": digest(report)}


def render_html(report):
    """Render the same scoped data as a self-contained offline dashboard."""
    def escape_text(value):
        return escape(str(value), quote=True)
    metrics = report["metrics"]
    rows = "".join("<tr>" + "".join(f"<td>{escape_text(v)}</td>" for v in (
        case["case_id"], case["severity"], case["status"],
        case["first_triage_sla"]["status"], case["current_resolution_sla"]["status"], case["reopen_count"]
    )) + "</tr>" for case in report["cases"])
    title = "Incident operations dashboard"
    triage = metrics["time_to_first_triage"]["mean_seconds"]
    resolution = metrics["time_to_first_resolution"]["mean_seconds"]
    cards = (("Cases", metrics["included_cases"]), ("Mean to first triage", f"{triage} s" if triage is not None else "Unavailable"),
             ("Mean to first resolution", f"{resolution} s" if resolution is not None else "Unavailable"),
             ("First triage breaches", metrics["first_triage_sla"].get("breached", 0)),
             ("Resolution breaches", metrics["current_resolution_sla"].get("breached", 0)),
             ("Reopened cases", metrics["cases_reopened"]))
    summary = "".join(f"<div><dt>{escape_text(label)}</dt><dd>{escape_text(value)}</dd></div>" for label, value in cards)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title><style>
body{{margin:0 auto;padding:2rem;max-width:70rem;font:1rem system-ui;color:#102433;background:#f4f8fa}}
h1{{margin-bottom:.2rem}}p{{color:#405767}}dl{{display:grid;grid-template-columns:repeat(auto-fit,minmax(13rem,1fr));gap:1rem}}
dl div{{background:white;padding:1rem;border-top:4px solid #16746d}}dd{{margin:.3rem 0 0;font-size:1.5rem}}
table{{border-collapse:collapse;width:100%;background:white}}th,td{{padding:.7rem;text-align:left;border-bottom:1px solid #d6e1e7}}
section{{overflow:auto}}th{{background:#e9f1f5}}caption{{text-align:left;padding:.7rem;font-weight:600}}
</style></head><body><main><h1>{title}</h1><p>{escape_text(report["tenant_id"])} · {escape_text(report["window_start"])}
to {escape_text(report["evaluated_at"])}</p><dl>{summary}</dl>
<section><table><caption>Case status and service targets</caption><thead><tr><th>Case</th><th>Severity</th>
<th>Status</th><th>First triage SLA</th><th>Current resolution SLA</th><th>Reopens</th>
</tr></thead><tbody>{rows}</tbody></table></section><p>Mean time to detect is unavailable without linked onset and detection timestamps.</p>
</main></body></html>
"""
