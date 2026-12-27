# Behavioral runtime validation

Run the synthetic benchmark from the repository root:

```bash
python scripts/benchmark_behavioral_runtime.py --events 1024 --repetitions 3
python scripts/benchmark_behavioral_runtime.py --events 4096 --repetitions 3
```

The workload uses the cataloged database query-class rarity detector and a
single synthetic principal. Each run uses the requested event count in both
the training and the evaluation sets. Events are distributed across up to
16 evaluation windows, with two observations per novel category. The
harness checks the expected finding count and equivalent findings from
batch replay, a snapshot reloaded from a fresh SQLite database, and an
event-time session that ingests the evaluation events in reverse order.
Each phase reports median and maximum wall-clock seconds across repetitions.
The small CI smoke test checks correctness and capacity arguments without
timing assertions.

For the 1,024-event workload, one before-and-after run in a Linux x86-64
workspace with Python 3.12 measured these seconds per phase:

| Replay path | Before | After |
|---|---:|---:|
| Batch | 8.18 | 0.23 |
| Stored snapshot | 6.77 | 0.17 |
| Event time | 5.19 | 0.25 |

The change reuses compiled finding validators within a replay, verifies the
frozen snapshot once per watermark advance, and indexes the authenticated
training event tags for membership checks. Every finding is still validated
before the watermark is committed. The 4,096-event workload produced
2,048 matching findings in each path over three repetitions. After the
change the median replay times were 0.70 seconds for batch, 0.51 seconds
for stored snapshots, and 0.67 seconds for event time.

These are observations from a local synthetic workload. For a deployment
review, benchmark representative event sizes, category and entity
cardinality, late delivery, duplicate rates, and supported runtime
versions. Measure time and memory under the target resource limits, report
the sample and settings with the results, and test SIEM ingestion and
search separately. The repository's existing event and byte caps remain
in force. The benchmark does not qualify broker-backed or distributed
processing, durable streaming, or production capacity.
