# Partitioned application review jobs

Use one queue per tenant and environment. A trusted routing policy binds the current graph and maps exact discovered asset IDs to the affected application IDs. Shared assets can nominate multiple applications. Report unmapped assets for review. The change input supplies only graph-scoped asset IDs and an evidence digest, and never supplies executable commands.

The queue records a change and all its application jobs in one transaction. Workers claim bounded batches, run the existing advisory application review and submit result digests. A lease is bound to the worker, job and attempt. An expired worker cannot complete a recovered job. Results are idempotent for the same lease and digest. After five expired attempts the job enters review. Enqueue also detects an altered replay under the same change ID.

```bash
python scripts/run_application_review_jobs.py --database jobs.db --policy routing.json enqueue --change change.json
python scripts/run_application_review_jobs.py --database jobs.db --policy routing.json claim --worker worker-1
python scripts/run_application_review_jobs.py --database jobs.db --policy routing.json status
```

The synthetic regression processes 300 distinct applications and recovers 70 abandoned leases after a restart. It verifies unique completions, shared-asset routing and cross-environment denial. Run it with `python -m unittest discover -s tests -p 'test_application_review_jobs.py'`. This is a local SQLite worker-ledger reference. Broker-backed processing, coordinated clocks, retention, target latency and production recovery require separate qualification.
