# Incident operations dashboard

The offline dashboard reads one tenant's verified case journals in a
consistent SQLite read transaction. It includes cases opened on or
after the report start and on or before the report end. It reconstructs
each case as of the report end, including its status, revision, reopen
count and assignment. Metrics omit case summaries, free-text notes and
source payloads.

Use a tenant-scoped `incident_sla_policy` v1 object with a `policy_id`
and `targets` for low, medium, high and critical severity. Each target
contains `first_triage_seconds` and `resolution_seconds`.

```bash
python scripts/run_incident_dashboard.py \
  --database cases.sqlite --policy sla-policy.json --tenant demo-tenant \
  --window-start 2026-12-26T12:00:00Z --at 2026-12-26T17:00:00Z \
  --format html > incident-dashboard.html
```

JSON is the default format. The report shows case status, severity and
SLA outcomes; the mean and median first-triage and first-resolution
times use completed samples only. Reopening starts a new current
resolution SLA clock. Initial resolution time remains in the historical
metric. An incomplete case before its deadline is pending. An elapsed
time greater than the limit is a breach. A completed sample is within
target when its time is at or below the configured limit.

The report retains counts of assignments, reopenings and disposition
references as operational indicators. The case data does not bind actual
incident onset to detection time, so mean time to detect is unavailable.
This reference reports up to 256 local cases per store. Production
aggregation, independent SLA validation and incident detection latency
require additional evidence and operational controls.
