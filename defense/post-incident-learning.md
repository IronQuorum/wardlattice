# Independent post-incident review

The offline reviewer binds an exact closed case to the disposition
reference from its latest resolution and an archived incident evidence
graph. A graph may have been created during the investigation. Its
revision and anchor must still match the verified case journal, and its
digest must match the reviewed archive. The signed review pins the
current closed case anchor separately.

A tenant review policy allowlists public keys and review topics for
specific human reviewers. The signer must still be active at the
approved participant revision and independent of the participants
recorded in the case's actions and assignments. The signed payload
contains the exact tenant, case, policy and evidence digests, disposition
digest, reviewer identity and revision, short validity window, and
requested topics. A scenario review may refer only to an existing
hypothesis in the reviewed graph.

```bash
python scripts/run_post_incident_review.py \
  --cases cases.sqlite --participants participants.sqlite --tenant demo-tenant \
  --case CASE_ID --policy post-incident-policy.json \
  --evidence-graph archived-graph.json --signed-review review.json \
  --at 2026-12-26T12:05:00Z
```

The candidates can request review of a threat hypothesis, detection
mapping, holdout dataset, or case process. The output records that each
candidate requires separate review and is ineligible for training or
automatic updates. Use the existing governed learning process to build
and evaluate any later baseline candidate. The evidence graph archive
and review signer must be independently administered.
