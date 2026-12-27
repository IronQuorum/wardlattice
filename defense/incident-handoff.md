# Incident handoff and human takeover

A handoff is bound to a tenant, case ID, current case revision and audit
anchor, two participant IDs, and a short UTC validity window. The local
case journal records the resulting assignment separately from case
status. It keeps a digest that binds the exact handoff and evaluated
capability receipts while leaving the signed envelopes outside the
journal.

- A shift transfers the case lead between humans. Both the outgoing and
  incoming participants present independently verified capability envelopes.
- A human lead may delegate review to an active agent they own. The agent
  verifies an acceptance capability limited to collaboration, while the
  human keeps the lead.
- A human with a specifically granted takeover capability may claim the
  lead. Takeover clears the prior delegate. Shifts also clear prior
  delegations.

The capability requests bind the exact handoff proposal digest as their
payload digest and use the same case revision. A handoff proposal uses
`incident_handoff` v1, the tenant and case IDs, case anchor and revision,
a handoff ID, `mode` (`shift`, `delegate_review`, or `takeover`),
`sender_id`, `recipient_id`, `issued_at`, and `expires_at`. The sender
and recipient on a takeover are the same human.

Use `scripts/run_incident_handoff.py` with `--cases`, `--participants`,
`--tenant`, `--policy`, `--handoff`, and `--at`, then either
`accept --offer OFFER --acceptance ACCEPTANCE` or
`takeover --authorization AUTHORIZATION`. Each signed input contains the
capability `request`, broker-signed `identity` assertion and independently
signed `grant`. See [the contract tests](../tests/test_incident_handoff.py)
for exact signed inputs.

The writer checks the expected case revision again before appending an
assignment change. Participant checks and case transactions use separate
local stores. Deployment requires independently controlled signer keys,
participant status and audit retention, plus a transactional authorization
boundary appropriate to the deployment. This reference changes only
local case assignment and provides no authority for operational response.
