# Alert correlation and local incident creation

The offline correlator links sanitized alert references to current
inventory assets using an independently administered policy. It recomputes
the discovery graph and checks the tenant, profile digest, graph ID and
freshness at review time. Alert records carry a stable source-specific ID,
source binding, detector ID, signal, exact subject, timestamp and evidence
digest. Detector payloads and raw telemetry stay in the source system.

A policy binding maps an exact source, detector and signal to a correlation
family, a source independence group and reviewed subject-to-asset mappings.
Source aliases from the same independence group count together. Distinct
evidence digests are counted once per asset, family, and closed UTC window.
The policy requires at least two distinct alerts and at least two source
independence groups, with stricter thresholds configurable. It also pins
the case opening severity, administrative service ID, maximum input ages
and window width. Unmatched, stale, and open-window alerts remain visible.
The caller must authenticate the source bindings and evidence separately.

```bash
python scripts/run_incident_correlation.py \
  --bundle discovery.json --profile discovery-profile.json \
  --policy correlation-policy.json --alerts alert-references.json \
  --discovery-at 2026-12-25T12:00:30Z --at 2026-12-25T12:06:00Z
```

Submitting `--database cases.sqlite --tenant TENANT` explicitly creates
qualifying cases in that initialized local store. The case ID and creation
request bind the policy identifier, tenant, exact asset, family and window.
The window end is the deterministic case creation event time. Retrying a
batch, including a batch with more qualifying alerts for the same window,
reuses the original case and creation anchor. Keep policy identifiers
stable for equivalent policies. Version a policy identifier for a change
that needs a distinct incident grouping. The case stores a reference to
the correlation group; the report holds the evidence digests used by the
plan. Retain the plan alongside the underlying evidence. Creation is atomic
per case, and a retry after a partial batch resumes with the same IDs.

The correlator performs authorized local case creation only after an
explicit command and the configured gates pass. The report provides
advisory evidence for triage. Live ingestion, independent evidence
authentication, and persistent alert-to-incident investigation history
require separate controls. See the [synthetic tests](../tests/test_incident_correlation.py)
for complete policy and alert bundle examples.
