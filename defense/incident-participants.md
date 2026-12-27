# Incident participant registry

The local registry identifies human and agent participants within one
tenant. Each participant has an immutable ID, kind, and exact issuer and
subject binding. The issuer and subject must come from an independently
verified identity source. An agent must have a registered active human
owner at the time of registration or reactivation.

```bash
python scripts/run_incident_participants.py --database participants.sqlite --tenant demo-tenant init
python scripts/run_incident_participants.py --database participants.sqlite --tenant demo-tenant register --request human.json
python scripts/run_incident_participants.py --database participants.sqlite --tenant demo-tenant resolve \
  --issuer https://identity.example.invalid/ --subject example-human --kind human
```

A registration contains the tenant and participant IDs, a kind of `human`
or `agent`, the issuer and opaque subject, the participant's `owner_id`
(a human participant ID for an agent and `null` for a human), the
administrator's `managed_by` ID, and a UTC `at` timestamp. For example:

```json
{
  "tenant_id": "demo-tenant",
  "participant_id": "analyst-one",
  "kind": "human",
  "issuer": "https://identity.example.invalid/",
  "subject": "example-human",
  "owner_id": null,
  "managed_by": "security-admin",
  "at": "2026-12-26T12:00:00Z"
}
```

Use `set-status --request status.json` with `tenant_id`, `participant_id`,
`expected_revision`, the requested `status`, `managed_by`, and `at`.
The registry records revisions and serializes updates. Participants cannot
manage themselves. Retired IDs and issuer/subject pairs remain reserved.
Suspending or retiring an owner blocks their agents. When a human owner
returns to active status, each affected agent needs an explicit suspend
and reactivate cycle under administrative review to bind to the new owner
revision.

Use `inspect --participant ID` for status, effective status and the local
revision history. Use `resolve` for a matching active binding and kind.
The returned participant ID can be recorded as an actor ID in an incident
case. This reference protects binding and lifecycle consistency in a local
directory. A deployment must authenticate its administrators and subjects,
authorize case participation independently, and protect the registry and
audit history. Token validation, case capability enforcement and delegated
provider access are later milestones.
