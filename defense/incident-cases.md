# Incident case lifecycle

Use a local SQLite database for one tenant. A controller supplies the
case and request identifiers and an authenticated caller's actor ID.
The reference records that attribution. A production deployment needs
an independent identity and authorization boundary around these commands.

```bash
python scripts/run_incident_cases.py --database cases.sqlite --tenant demo-tenant init
python scripts/run_incident_cases.py --database cases.sqlite --tenant demo-tenant create --request create-case.json
python scripts/run_incident_cases.py --database cases.sqlite --tenant demo-tenant inspect --case example-case
python scripts/run_incident_cases.py --database cases.sqlite --tenant demo-tenant list --limit 25
```

A creation request carries the tenant, case ID, unique request ID, actor,
UTC time, severity, summary, and optional evidence references. Use an empty
evidence array when there is no evidence reference yet. Store raw evidence
outside the case record and reference it by its SHA-256 digest and type.

```json
{
  "tenant_id": "demo-tenant",
  "case_id": "example-case",
  "request_id": "example-create",
  "actor_id": "example-analyst",
  "at": "2026-12-26T12:00:00Z",
  "severity": "medium",
  "summary": "Review a synthetic behavioral finding",
  "evidence": []
}
```

Use `transition --request transition.json` to change status. A transition
request carries the same tenant, case, actor, time and evidence fields,
a new request ID, the expected revision from the current case, the target
`status`, and a `rationale` in place of the creation summary and severity.
Cases start open and advance through triaged, investigating, resolved and
closed. A resolved or closed case can reopen into investigating. Resolving
a case requires a new `disposition` evidence reference. Other evidence
types are `alert`, `behavioral_finding`, and `investigation`. Keep credentials,
raw messages and personal data out of free-text fields.

The initial revision is 1. Concurrent changes check the expected revision
in a writer transaction, and a request ID can be retried only with identical
content. Inspection returns the event chain, current state, and audit
anchor. Retain checkpoints externally and use `inspect --anchor HASH` to
verify that an earlier checkpoint is still present. Local hash chaining
checks continuity against retained anchors. Independent audit storage,
case participant authentication, distributed concurrency, automatic
alert-to-case creation and production incident response are separate work.
