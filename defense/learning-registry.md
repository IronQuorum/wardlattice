# Governed learning feedback and baseline registry (experimental)

This offline registry records promotion and rollback of **local baseline
pointers**, not deployed detectors, language-model weights or security policy.
It recomputes the [learning evaluation](adaptive-learning.md) from original
inputs and requires separate independently attributed review. Model-generated
[defense drafts](review-candidates.md) cannot promote a baseline.

## Fictional promotion and rollback example

```bash
LAB_DIR=$(mktemp -d)
DB="$LAB_DIR/learning.db"
COMMON=(--db "$DB" --champion defense/learning_examples/champion_training.json
  --candidate defense/learning_examples/candidate_training.json
  --evaluation defense/learning_examples/evaluation.json
  --policy defense/learning_examples/policy.json
  --evaluated-at 2026-12-25T12:00:00Z)
python scripts/run_learning_registry.py init "${COMMON[@]}" \
  --governance defense/registry_examples/governance.json --at 2026-12-25T12:00:00Z
python scripts/run_learning_registry.py promote "${COMMON[@]}" \
  --approval defense/registry_examples/promotion-approval.json --at 2026-12-25T12:00:10Z
python scripts/run_learning_registry.py rollback --db "$DB" \
  --approval defense/registry_examples/rollback-approval.json --at 2026-12-25T12:00:20Z
python scripts/run_learning_registry.py inspect --db "$DB"
```

Fixture review records are synthetic and only match this exact run. The active
pointer changes to the candidate at generation one, then returns to the prior
baseline at generation two. No existing DB is overwritten.

## Promotion and rollback contract

Governance v1 binds exact learning scope, builder identity, distinct reviewer
allowlist and bounded review age. Reviewers must be independent from builder,
telemetry sources and dataset reviewers. An approval v1 contains kind
(promote/rollback), approval ID, reviewer ID, decision, scope, generation,
current journal anchor, from/to baseline digests, report digest (promotion
only), issue/expiry times and reason. See exact example JSON. Separate
adopter-controlled roles must authenticate and protect these records;
identifiers/digests are not attestations. An initialized registry cannot
accept new governance from a promotion request.

Promotion recomputes training and held-out evaluation; rejects failed gates,
changed champion, candidate or evaluation, stale approval, changed generation
or anchor, duplicate approvals and unauthorized reviewer. SQLite writer
transactions serialize concurrent attempts; immutable historical journal
events record pointer and approval commitments. Rollback needs a separate
approved exact transition to the immediately prior active baseline and
does not re-run or deploy a detector. After rollback, no automatic redo is
available. Both are registry-only operations.

For a later cycle, reuse the **unmodified promoted candidate training
artifact** as champion; the learning input accepts that artifact without
changing its original purpose or digest. A newly trained candidate must start
after the last consumed held-out evaluation window. This prevents later
training on previously consumed time windows even if sample IDs are renamed;
it cannot prove externally supplied times and labels are authentic.
Held-out error metrics are not universal accuracy or proof of poisoning
resistance. New holdout data and independent review remain required.

## Feedback from verified outcomes

The `feedback` command takes `--db`, `--lab-db`, `--receipt`, `--review`,
and `--at`. The independent review v1 record contains contract_version,
review_id, reviewer_id, exact learning scope, receipt_digest, lab_anchor
(the response lab's current {sequence,hash} object), issued_at, expires_at,
effect_review (effective/ineffective/uncertain), finding_disposition
(confirmed_threat/benign/unknown). Registry checks a verified changed-state
receipt, its exact digest and current verified [lab audit](lab-response.md)
commitment, matching tenant/target, independent authorized reviewer, review
window, and no duplicate receipt/review ID. The response verifier, executor,
requester and original approver cannot adjudicate their own outcome.

A verified action shows that synthetic state matched the requested change;
it does **not** prove the threat was real, the mitigation was effective, or
that telemetry is safe to learn from. The adjudicated feedback event remains
`training_eligible: false`; it never creates a benign window, changes a
threshold or alters the pointer. A separate independently reviewed data
curation process may build a later training dataset; use fresh holdout
evidence and a new promotion approval. Feedback changes the journal anchor,
invalidating pending promotion approvals.

## Limitations

Local SQLite with a bounded 1024-event hash-chained journal provides durable
reference state, serialization, monotonic synthetic time and consistency
checks. `inspect --anchor HASH` checks a prior externally retained checkpoint
against the chain. This is not tamper-proof independent audit storage; a
database writer can rewrite history, and an unanchored suffix is not protected.
The caller must isolate the registry, authenticated reviewers, dataset
provenance and external checkpoints. The lab receipt is synthetic, not a
production outcome or security authorization. No automatic promotion,
continuous scheduling, real telemetry ingestion, model-weight training,
actuator, model deployment or actual human authentication exists. Any
malformed/unauthorized transition fails closed, without changing the pointer.

## Stored behavioral snapshot review

The behavioral snapshot evaluator replays the current and proposed snapshots
over the same labeled holdout cases. Store both snapshots first using the
[behavioral baseline commands](../behavioral/README.md#persistent-candidate-baselines-experimental-offline-reference).
The snapshots must have the same tenant, source and exact detector
configuration. Candidate training must begin after the current snapshot's
training ends. Holdout event IDs and time windows must be separate from both
training sets. Each holdout case contributes one result per snapshot based
on whether any finding was emitted. Reviewers should use representative
positive and negative cases with complete detector windows. The evaluator
requires enough labels in both classes and checks the candidate's false
positive and false negative counts against both the active snapshot and the
configured limits.

The evaluation policy is a `behavioral_learning_policy` v1 record. It
binds the baseline scope and contains a `policy_id`, a `curator_id`,
allowed labeling `reviewer_ids`, `minimum_per_class`,
`max_false_positives`, and `max_false_negatives`. The
`behavioral_holdout` v1 record contains the same scope, a distinct
`dataset_id`, the curator ID and ordered `cases`. Each case holds an ID,
an authorized reviewer ID, a `benign` or `threat` label, UTC start and end
times, and its normalized events. See the
[synthetic evaluation and approval tests](../tests/behavioral/test_governed_snapshot_learning.py)
for complete records.

```bash
python scripts/evaluate_behavioral_candidates.py \
  --database "$BASELINE_DB" --detector "$DETECTOR" \
  --tenant "$TENANT" --source-binding "$SOURCE_BINDING" \
  --champion "$ACTIVE_SNAPSHOT" --candidate "$CANDIDATE_SNAPSHOT" \
  --holdout "$HOLDOUT" --policy "$POLICY" --at "$EVALUATED_AT"
```

Use `scripts/run_behavioral_learning_registry.py --registry "$REGISTRY"`
with `init`, `inspect`, `promote`, or `rollback`. Initialize with
`--database`, `--detector`, `--tenant`, `--source-binding`, `--active`,
`--policy`, `--governance`, and `--at`. Promotion takes the same scoped
baseline store and detector, the pinned policy, `--candidate`, `--holdout`,
`--evaluated-at`, `--approval`, and the current `--at`. Rollback takes
the scoped store, its own `--approval`, and `--at`. Use UTC timestamps
at second precision for journal operations.

The registry reuses the existing journal and approval format. An approval
pins the current journal anchor and generation, SHA-256 digests of the
current and proposed pointer objects, and the digest of the entire
recomputed evaluation report for promotion. A pointer object contains
`snapshot_id` and `detector_digest`. Label reviewers and the curator are
separate from promotion reviewers. The registry checks the exact policy,
forbids reuse of an approval, and requires future candidate training to
start after every previously consumed holdout window. A rollback can
restore the immediately previous pointer once. Both operations leave the
stored snapshots immutable and record their changes to a local pointer.

Independently authenticate reviewers and protect approval files and
externally recorded journal anchors. The same trust assumptions as the
earlier learning registry apply. Labeled holdout results depend on case
selection and provide limited offline evidence. Live deployment, telemetry
authenticity and approval identity verification require separate controls.
