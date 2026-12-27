# Case autonomy and independent review

The case autonomy verifier first checks the existing signed identity and
case capability. An independently administered tenant policy pins that
capability policy and sets a mode for each participant kind and capability.
An absent rule denies the request.

| Mode | Decision |
|---|---|
| `denied` | Deny the scoped request |
| `within_scope` | Allow the local read or recommendation scope |
| `requires_approval` | Require a separate active human review over the exact request and grant |

A fixed review floor limits `within_scope` to case reads and review
recommendations. Policy cannot select that mode for assignment changes,
case transitions, or evidence changes. A reviewer key must be independent
of broker and capability authority keys. The human reviewer must remain
active, match the approved revision and configured capability, and be
different from the requester and their human owner. The signed approval
pins the policy, request and grant digests, reviewer and revision,
decision, and bounded UTC validity window.

```bash
python scripts/check_incident_autonomy.py \
  --participants participants.sqlite --cases cases.sqlite --tenant demo-tenant \
  --capability-policy capability-policy.json --autonomy-policy autonomy-policy.json \
  --request request.json --identity-assertion identity.json --grant grant.json \
  --approval independent-approval.json --at 2026-12-26T12:00:10Z
```

Omit `--approval` to see whether one is required. Policy and envelope
examples are exercised in [the autonomy tests](../tests/test_incident_autonomy.py)
and the incident capability integration tests. The verifier emits a decision
receipt. It does not modify an incident, consume an approval, or confer
authority to perform a live response. Production enforcement requires a
separate execution boundary and one-time authorization controls.
