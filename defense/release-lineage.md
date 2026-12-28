# Application release lineage

The offline reviewer binds a GitHub source revision, a build artifact, an Argo CD deployment revision and a Kubernetes runtime observation to one tenant, application, workload, environment and rollout. Each role supplies an independently signed receipt. A confirmed lineage requires the same immutable source and artifact identities along the chain and the same rollout identity in desired and runtime evidence.

## Policy and evidence

- The tenant-owned `release_lineage_policy` names the exact application and workload inventory keys, repository ID, environment, cluster UID, namespace, Argo application UID and container. It pins a distinct Ed25519 public key and freshness limit for each of the four evidence stages.
- A `release_lineage_bundle` contains one release ID, the policy digest and bounded signed `release_lineage_receipt` envelopes. Each receipt binds the same policy digest and release ID, plus its stage, evidence ID, event time and observation time. Sign canonical payloads with `RELEASE_LINEAGE_DOMAIN` and the existing signing contract.
- Source receipts record the exact Git revision. Build receipts connect that revision to one immutable image digest. Deployment receipts name the deployment revision, desired digest and rollout UID. Runtime receipts record the observed digest and rollout UID for the pinned container. Supply a comparable digest on both sides, for example the platform manifest digest. Multi-platform index-to-manifest resolution requires separate evidence.
- Build or source evidence may predate deployment, including a rollback. Its receipt observation time establishes freshness. Runtime freshness uses the observation event itself, so presenting an old runtime observation again cannot make it fresh.
- Missing or stale evidence stays incomplete. Fresh incompatible statements stay visible as conflicts. The review checks signed claims and exact joins. Upstream collectors remain responsible for their provider evidence and independent key custody.

Run the reviewer from the repository root.

```bash
python scripts/review_release_lineage.py --policy policy.json --evidence release.json --at 2026-12-25T12:00:30Z
```

## Compare application security evidence

Run the local GitHub-to-Argo CD-to-Kubernetes example from the repository root.

```bash
python scripts/run_synthetic_release_review.py
```

The example reads existing synthetic application, change and telemetry contracts. It shows an attributable artifact change alongside a workload audit telemetry gap, a conflicting runtime digest, and a separate rollback rollout. Its signing keys are public fixture inputs.

To compare retained W06 reports, process two cycles with the [existing orchestration command](security-orchestration.md). Supply their IDs, the same trusted orchestration configuration, the exact release policy and one signed evidence bundle per window.

```bash
python scripts/review_release_impact.py --config config.json --database orchestration.db \
  --policy policy.json --before-cycle before --after-cycle after \
  --before-evidence before.json --after-evidence after.json
```

The comparator opens the ledger read-only. It checks reported workload membership and environment in both windows and binds the two report digests, study times and verified lineage to the dossier. Its telemetry, detection, threat and exposure deltas refer to the exact workload and scenarios that touch it. Change feed entries for the application provide context. Exposure observations retain their prior evidence level. A disappearing observation requires review, and a comparison establishes neither causation nor closure.

Add `--with-ontology` to either release review command above to trace lost telemetry evidence to the detections that require it. The optional output carries the standard dossier and a typed graph with evidence digests on its relationships. [Release review ontology](release-ontology.md)

## Walk through a reviewed case attachment

```bash
python scripts/run_synthetic_release_case.py
```

The example prepares a release impact dossier for a fictional payments workload, creates a case through the existing two-source correlation policy, and records the independently approved dossier digest under the current human lead. The evidence graph displays the release report reference, application, environment, workload and accountable lead. The case retains its existing status. The earlier release example also shows conflicting runtime evidence and rollback.

For retained local data, use `scripts/review_case_release.py`. The shared options are the tenant, case ID and journal, orchestration config and database, release policy, before and after cycle IDs and evidence bundles, and the original triage inputs in `--case-inputs`. Run `prepare --recorded-at` to get the exact plan and its payload digest. Bind that digest and the plan's case revision to a `case.evidence.add` request. Use the existing [capability](incident-capabilities.md) and [autonomy](incident-autonomy.md) contracts to obtain the current lead's grant and identity assertion plus approval from a distinct human reviewer.

Pass the prepared JSON to `record --plan` with the participant registry, capability and autonomy policies, and a `--signed-request` JSON object containing `request`, `auth`, `grant` and `approval`. The recorder recomputes the dossier and triage, checks the exact journal anchor inside the append transaction, and stores one evidence reference. An identical recorded request returns the original receipt. A different authorization, dossier or plan under the same request ID is rejected. Keep the dossier and original evidence in protected tenant custody.
