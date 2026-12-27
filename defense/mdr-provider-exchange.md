# Offline external MDR provider contract

The fixture adapter prepares a minimal provider review package from a
recomputed incident evidence graph. An independently administered policy
pins the tenant, provider identifier, fixture public key and package
lifetime. A request binds the local case and current journal anchor,
selected provider, a random opaque handoff ID of the form
`handoff-<32 lowercase hex digits>`, and UTC issuance and expiry times.

The internal record keeps the tenant and case identifiers, case anchor,
evidence graph digest and policy digest. The provider package has the
provider and opaque handoff IDs, a commitment to the exact internal case binding, timestamps, and aggregate counts of
source alerts and hypotheses. It omits internal case IDs, source payloads,
actor identities and evidence digests. Retain the internal record in the
case environment. Use the `provider-package` CLI mode for the redacted
package alone.

Use `scripts/run_mdr_fixture_exchange.py prepare` with the common
[incident triage inputs](incident-triage.md), plus `--exchange-at`,
`--provider-policy`, and `--handoff-request`. Use
`acknowledge --prepared PREPARED --signed-receipt RECEIPT` to verify a
fixture acknowledgement. Keep the original triage timestamps and inputs
unchanged, and supply the current exchange time separately. The receipt
must use the configured provider key, match the exact package digest and
handoff ID, use an approved outcome/reason pair, and be within the
original validity window. The acknowledged case must still have the same
anchor. See [the contract tests](../tests/test_mdr_provider_exchange.py)
for the package, policy and signed fixture fields.

The policy mode is `offline_fixture`. The CLI creates or verifies files
locally and does not transmit them or mutate the case. Provider
authentication in a live service, cross-tenant access enforcement,
transport execution isolation, durable receipt consumption and data
retention belong to later deployment controls.
