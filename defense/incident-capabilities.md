# Incident identity and capability contracts

The local verifier checks two separately signed Ed25519 envelopes for each
case request. An identity broker signs the current issuer, subject and
participant kind, the exact request digest, and the exact grant envelope
digest. An independently administered capability authority signs a grant
for a specific case and a current tenant participant revision. Agent grants
also bind the human owner's current revision.

The request contains the tenant, case ID, current case revision, request
ID, requested capability, and a digest of the action payload. Callers must
recompute the payload digest from the intended action. Both envelopes
require the `wardlattice-incident-case` audience, UTC issue and expiry
times, and a signature under the corresponding domain in
[signed_approval.py](signed_approval.py). The pinned policy supplies
distinct broker and authority public keys, the broker's expected issuer
and participant kind, and allowed capabilities per authority key. It
limits assertion lifetime to five minutes or less. Agent grants last at
most five minutes and human grants at most fifteen.

Agents may receive `case.read`, `case.review.recommend`, and acceptance of an eligible review delegation. Human grants may additionally cover evidence attachment, case transitions, shift offers, and takeovers. The policy may
further limit those capabilities. The verifier checks the live local
participant status and case revision when validating each request. A
suspension, owner change, or case update makes an earlier bound request
ineligible. The [handoff commands](incident-handoff.md) check additional case collaboration capabilities. Approval of a case state change and runtime enforcement have separate requirements.

```bash
python scripts/check_incident_capability.py \
  --participants participants.sqlite --cases cases.sqlite --tenant demo-tenant \
  --policy trusted-policy.json --request request.json \
  --identity-assertion signed-identity.json --grant signed-grant.json \
  --at 2026-12-26T12:00:10Z
```

See the [synthetic contract tests](../tests/test_incident_capabilities.py)
for complete policy, request, grant and assertion records. They generate
ephemeral signing keys. Production signers and policy must be administered
independently of participants. The verifier reads local state and emits a
review receipt. It does not consume credentials, mutate a case, guarantee
transactional protection across stores, or grant live authorization.
