# Versioned incident playbook simulation

A reviewed playbook prepares local case-review artifacts in an isolated
dry run. A tenant policy allowlists the digest of each exact playbook
version. A playbook specifies ordered steps, earlier dependencies, and
required evidence node kinds. Step actions are limited to preparing
evidence review, owner handoff, and change review. Each successful step
adds a synthetic marker. Missing evidence blocks the step and its dependent
steps, with the reasons included in the report.

The engine recomputes the incident evidence graph and checks the exact
case anchor. Supply an `incident_playbook_simulation_state` v1 object
containing the tenant ID, case ID, case anchor, and `markers` array. Start
with an empty marker array for a fresh simulation. The dry-run receipt binds
the playbook, policy, evidence graph and before/after state digests. It
contains the proposed marker state and a reverse-order rollback list.

Use `scripts/run_incident_playbook.py dry-run` with the common
[incident triage inputs](incident-triage.md), plus `--playbook-policy`,
`--playbook`, and `--initial`. Use the `rollback` subcommand with the same
inputs and `--receipt` plus `--current`. Rollback recomputes the exact
simulation from its original inputs and compares it with the supplied
receipt and current synthetic state. It removes only the markers from that
simulation and verifies the result matches the original state. A changed
case anchor, different version, or divergent state fails validation.

The [synthetic tests](../tests/test_incident_playbooks.py) show the policy,
step records and reversible state. The scripts only read case and source
files and return a simulated state. Deployment adapters, live change
approval and operational rollback are separate controls.
