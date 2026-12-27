#!/usr/bin/env python3
"""Measure deterministic synthetic batch, snapshot, and event-time replay."""
import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import platform
from statistics import median
import sys
import tempfile
from time import perf_counter

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.behavioral_baseline_store import BaselineStore, fit, replay
from scripts.behavioral_engine import MAX_EVENTS, load_detector, run
from scripts.behavioral_stream import EventTimeSession

CONFIG = "behavioral/detectors/database/database_query_class_rarity/detector.yaml"
SCOPE = {"tenant_id": "benchmark-tenant", "source_binding_id": "benchmark-source"}
KEY = bytes(range(32))
EVAL_START = datetime(2026, 12, 25, 12, tzinfo=timezone.utc)
WINDOWS = 16


def _event(event_id, when, category):
    return {"@timestamp": when.isoformat(), "event": {"id": event_id},
            "behavior": {"domain": "database",
                         "entity": {"id": "synthetic-principal", "type": "database_principal"},
                         "feature": {"name": category, "type": "query_class"}}}


def _workload(count):
    training = [_event(f"train-{i}", EVAL_START - timedelta(days=1), "read")
                for i in range(count)]
    evaluation = [_event(f"eval-{i}", EVAL_START + timedelta(minutes=15 * ((i // 2) % WINDOWS)),
                         f"category-{i // 2}") for i in range(count)]
    return training, evaluation


def _measure(phases, name, fn):
    start = perf_counter()
    value = fn()
    phases[name].append(perf_counter() - start)
    return value


def _stream(detector, snapshot, events):
    session = EventTimeSession(detector, SCOPE, EVAL_START.isoformat(), artifact=snapshot, key=KEY)
    for event in reversed(events):
        if session.ingest(SCOPE, event) != "accepted":
            raise RuntimeError("synthetic event unexpectedly deduplicated")
    findings = session.advance(SCOPE, (EVAL_START + timedelta(minutes=15 * WINDOWS)).isoformat())
    if session.pending_count:
        raise RuntimeError("benchmark did not finalize every event")
    return findings


def benchmark(count, repetitions):
    if type(count) is not int or not 32 <= count <= MAX_EVENTS:
        raise ValueError("event count must be between 32 and the repository capacity")
    if type(repetitions) is not int or not 1 <= repetitions <= 10:
        raise ValueError("repetitions must be between one and ten")
    detector = load_detector(Path(CONFIG))
    training, evaluation = _workload(count)
    phases = {phase: [] for phase in ("batch", "fit", "snapshot_store", "snapshot_replay", "event_time")}
    with tempfile.TemporaryDirectory() as directory:
        for i in range(repetitions):
            batch = _measure(phases, "batch", lambda: run(detector, training, evaluation))
            snapshot = _measure(phases, "fit", lambda: fit(detector, training, SCOPE, "benchmark-training", KEY))
            path = Path(directory) / f"snapshot-{i}.sqlite"

            def store_and_reload():
                with BaselineStore(path, SCOPE, KEY) as store:
                    store.put(snapshot)
                with BaselineStore(path, SCOPE, KEY, read_only=True) as store:
                    return store.get(snapshot["snapshot_id"])

            stored = _measure(phases, "snapshot_store", store_and_reload)
            replayed = _measure(phases, "snapshot_replay", lambda: replay(detector, stored, evaluation, SCOPE, KEY))
            streamed = _measure(phases, "event_time", lambda: _stream(detector, stored, evaluation))
            if batch != replayed or sorted(map(_serialized, batch)) != sorted(map(_serialized, streamed)):
                raise RuntimeError("behavioral replay parity failed")
            if len(batch) != count // 2:
                raise RuntimeError("benchmark finding count differed from its fixture contract")
    return {"record_type": "behavioral_runtime_benchmark", "contract_version": "1.0",
            "environment": {"python": platform.python_version(), "system": platform.system(),
                            "architecture": platform.machine()},
            "workload": {"training_events": count, "evaluation_events": count,
                         "event_windows": min(count // 2, WINDOWS), "findings": count // 2,
                         "detector_id": detector["id"], "repetitions": repetitions},
            "phases": {name: {"median_seconds": round(median(values), 6),
                              "max_seconds": round(max(values), 6)}
                       for name, values in phases.items()},
            "parity": "passed", "validation_scope": "synthetic_local"}


def _serialized(record):
    return json.dumps(record, sort_keys=True, allow_nan=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=int, default=1024)
    parser.add_argument("--repetitions", type=int, default=3)
    args = parser.parse_args(argv)
    try:
        result = benchmark(args.events, args.repetitions)
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"Benchmark failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
