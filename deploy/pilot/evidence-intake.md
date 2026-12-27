# Signed evidence intake

Feed the pilot a bounded graph-bound projection instead of raw event documents. A tenant-approved evidence publisher signs one `pilot_evidence_page` for each graph snapshot. Use a distinct signing identity for this projection. Existing W50 source, build, deployment and runtime authorities sign release receipts independently.

The deployment owner supplies a `pilot_intake_policy` that pins the tenant, publisher source and key, telemetry profile digest, accepted release policy digests and page freshness. Provide the pinned release policies as a JSON array. The page carries an increasing position, collection time, graph ID, native incident alert references, telemetry delivery receipts and release lineage bundles. Sign its canonical payload with `PILOT_EVIDENCE_DOMAIN`. The existing telemetry and incident consumers perform their full scoped policy and inventory checks on exported records.

The Elastic publisher stores the signed envelope as the document body in a dedicated projection index using `SOURCE_ID-POSITION` as the document ID. Use a concrete index name. Keep the publisher's write credentials and private keys outside Wardlattice. The pilot checks the configured API key and fetches only the next exact document with GET. It also accepts an equivalent signed JSON export from a file. Authenticated remote collection and publisher setup remain adopter responsibilities.

```bash
python scripts/run_pilot_intake.py --database intake.db --policy intake-policy.json \
  --release-policies release-policies.json pull --config pilot-config.json

python scripts/run_pilot_intake.py --database intake.db --policy intake-policy.json \
  --release-policies release-policies.json export --graph-id GRAPH_ID
```

A page's verified evidence and sequence commit in one SQLite transaction. Identical retries return the original checkpoint. A gap, mutated replay, expired snapshot or invalid signature leaves the cursor unchanged. A missing projection document fails the read without advancing the cursor. The local ledger retains at most 4,096 graph snapshots and requires operator-managed archive and rotation. Export keeps existing incident, telemetry and release contract shapes and supplies the verified source page digest.
