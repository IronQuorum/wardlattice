# Tenant-separated incident review

The offline router selects case and participant databases by an explicit
tenant route. Store paths must name distinct regular files in a trusted,
operator-controlled directory. The router rejects path traversal, symbolic
links and aliases to the same underlying file. The databases still
validate their own tenant bindings, so swapping two route filenames
cannot change tenant ownership. Participant and case IDs may repeat
across tenants.

A route pins a tenant ID, a case store, participant store, capability
policy, autonomy policy and delegation keys. Store and policy names are
single filenames under the supplied root. Delegation keys are unique
across tenant routes and independent of the identity, capability and
approval keys for the selected tenant. An active human issuer must be
independent of the delegate and the delegate's owner.

A signed `incident_read_delegation` v1 binds the tenant, route digest,
participant and revision, case and revision, requested capability, exact
request and grant digests, autonomy policy digest and UTC validity window.
Only case reads and review recommendations are
eligible. The verifier independently checks the original capability and
autonomy decision before returning a local scope receipt. A changed policy,
case revision, participant status or expired delegation fails validation.

```bash
python scripts/check_delegated_incident_review.py \
  --store-root local-stores --routes tenant-routes.json --request request.json \
  --identity-assertion identity.json --grant grant.json --delegation delegation.json \
  --at 2026-12-26T12:00:30Z
```

Add `--approval` when the tenant's policy requires a separate human review.
See the [signed two-tenant tests](../tests/test_tenant_incident_access.py)
for the complete route and token contracts. Keep the root directory and
route manifest outside participant write access. This reference verifies
routing and read scope using local fixtures. Production resource
isolation, transport enforcement, one-time token consumption where
required, and provider execution isolation require separate controls.
