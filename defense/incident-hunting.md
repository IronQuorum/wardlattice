# Scoped incident hunting

A hunt applies a reviewed template to existing offline telemetry
references. The command recomputes the current incident evidence graph and
requires an open, triaged, or investigating case, an exact case anchor,
and a single mapped asset. The caller selects a time window within the
configured duration, then supplies source-scoped records for exactly that
asset and window.

The `incident_hunt_policy` v1 binds a tenant and a maximum window duration.
Each template has a stable `template_id`, allowlisted `source_binding_ids`,
a `max_results` count, and exact-value predicates. Supported predicate
fields are `event_category`, `action`, `outcome`, and `activity_class`.
A template requires one approved value in every configured field. An
`incident_hunt_telemetry` v1 bundle binds the tenant and discovery graph ID.
Records contain a source binding, asset ID, observation time, stable
record ID, SHA-256 evidence digest and the normalized attributes. Coverage
and the truth of source claims remain adopter responsibilities.

Run `scripts/run_incident_hunt.py` with the common
[incident triage inputs](incident-triage.md) plus `--hunt-policy`,
`--hunt-request`, and `--telemetry`. The request contains the tenant ID,
case ID, case anchor, template ID and UTC window start and end. The CLI
checks the supplied scope before matching, then emits redacted evidence
references and exact match counts, with a flag when results are truncated.
Missing required fields and exact duplicates are counted separately.
Conflicting IDs or records outside the allowed scope fail validation.
Use [the synthetic cases](../tests/test_incident_hunt.py) for record
examples.

The reference processes supplied files locally and does not mutate the
case. It does not establish telemetry coverage or authorize collection
from an endpoint, SIEM, or cloud service.
