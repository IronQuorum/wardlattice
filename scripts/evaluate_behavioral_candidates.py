#!/usr/bin/env python3
"""Evaluate immutable behavioral snapshots against independent labeled holdout cases."""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import timedelta
import json
import os
from pathlib import Path
import sqlite3
import sys

import jsonschema
import yaml

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.engine import digest
from defense.inventory_adapters import exact, identifier, sequence
from scripts.behavioral_baseline_store import BaselineStore, _json, replay, verify
from scripts.behavioral_engine import (
    MAX_DATA_BYTES, MAX_EVENTS, _bounded, _event_bounds, _finite, _reject_constant,
    _unique, load_detector, require, timestamp, validate_detector,
)
from scripts.run_behavioral_detection import window_start

MAX_CASES = 128


def _time(value):
    return timestamp({"@timestamp": value})


def _limits(policy, scope):
    exact(policy, "record_type contract_version scope policy_id curator_id reviewer_ids "
          "minimum_per_class max_false_positives max_false_negatives", "invalid_behavioral_learning_policy")
    require(policy["record_type"] == "behavioral_learning_policy" and policy["contract_version"] == "1.0"
            and policy["scope"] == scope, "behavioral_learning_policy_scope_mismatch")
    identifier(policy["policy_id"])
    curator = identifier(policy["curator_id"])
    sequence(policy["reviewer_ids"], 16, "behavioral_learning_reviewer_limit")
    reviewers = {identifier(item) for item in policy["reviewer_ids"]}
    require(reviewers and len(reviewers) == len(policy["reviewer_ids"])
            and not reviewers.intersection({curator, scope["source_binding_id"]}),
            "behavioral_learning_roles_not_independent")
    for key in ("minimum_per_class", "max_false_positives", "max_false_negatives"):
        value = policy[key]
        require(type(value) is int and (1 if key == "minimum_per_class" else 0) <= value <= MAX_CASES,
                "invalid_behavioral_learning_limit")
    return reviewers


def _count(counts, label, observed):
    if label == "threat":
        counts["tp" if observed else "fn"] += 1
    else:
        counts["fp" if observed else "tn"] += 1


def evaluate(detector, champion, candidate, holdout, policy, scope, key, evaluated_at):
    """Run both snapshots over the same reviewed cases and compare error counts."""
    at = _time(evaluated_at)
    reviewers = _limits(policy, scope)
    kind = validate_detector(detector)
    required = detector["input"]["required_fields"]
    config = detector["algorithm"]
    width = config["evaluation"]["window_minutes"] if kind == "command_frequency" else config.get("window_minutes")
    for artifact in (champion, candidate):
        verify(artifact, scope, key)
        require(artifact["detector_digest"] == digest(detector)
                and artifact["algorithm_kind"] == kind and artifact["detector_id"] == detector["id"],
                "behavioral_learning_detector_mismatch")
    require(champion["snapshot_id"] != candidate["snapshot_id"]
            and champion["dataset_id"] != candidate["dataset_id"]
            and _time(champion["training_end"]) < _time(candidate["training_start"])
            and not set(champion["training_event_tags"]) & set(candidate["training_event_tags"]),
            "behavioral_learning_training_overlap")
    exact(holdout, "record_type contract_version scope dataset_id curator_id cases",
          "invalid_behavioral_holdout")
    require(holdout["record_type"] == "behavioral_holdout" and holdout["contract_version"] == "1.0"
            and holdout["scope"] == scope and holdout["curator_id"] == policy["curator_id"],
            "behavioral_holdout_scope_mismatch")
    dataset = identifier(holdout["dataset_id"])
    require(dataset not in {champion["dataset_id"], candidate["dataset_id"]},
            "behavioral_learning_dataset_reuse")
    sequence(holdout["cases"], MAX_CASES, "behavioral_holdout_case_limit")
    require(holdout["cases"] and len(_json(holdout)) <= MAX_DATA_BYTES, "behavioral_holdout_size")

    prior_end = _time(candidate["training_end"])
    case_ids, event_ids = set(), set()
    metrics = {role: Counter({k: 0 for k in ("tp", "tn", "fp", "fn")})
               for role in ("champion", "candidate")}
    predictions = []
    for case in holdout["cases"]:
        exact(case, "case_id reviewer_id label start end events", "invalid_behavioral_holdout_case")
        case_id = identifier(case["case_id"])
        require(case_id not in case_ids and identifier(case["reviewer_id"]) in reviewers
                and case["label"] in ("benign", "threat"), "behavioral_holdout_unreviewed_case")
        start, end = _time(case["start"]), _time(case["end"])
        require(prior_end <= start < end <= at and start > _time(candidate["training_end"]),
                "behavioral_holdout_window_overlap")
        if width is not None:
            require(window_start(start, width) == start and window_start(end, width) == end,
                    "behavioral_holdout_partial_window")
        times, ids = _event_bounds(case["events"], kind, required, detector)
        require(times and len(ids) == len(times) and not ids & event_ids
                and len(event_ids) + len(ids) <= MAX_EVENTS
                and all(start <= t < end for t in times), "behavioral_holdout_event_boundary")
        if width is None:
            require(all(t + timedelta(seconds=1) <= end for t in times), "behavioral_holdout_partial_window")
        case_ids.add(case_id)
        event_ids.update(ids)

        observed = {}
        for role, artifact in (("champion", champion), ("candidate", candidate)):
            findings = replay(detector, artifact, case["events"], scope, key)
            for finding in findings:
                fstart, fend = (_time(finding["window"][k]) for k in ("start", "end"))
                require(start <= fstart <= fend <= end, "behavioral_holdout_split_finding_window")
            observed[role] = bool(findings)
            _count(metrics[role], case["label"], observed[role])
        predictions.append({"case_id": case_id, "label": case["label"], **observed})
        prior_end = end

    old, new = metrics["champion"], metrics["candidate"]
    reasons = []
    minimum = policy["minimum_per_class"]
    if min(new["tp"] + new["fn"], new["tn"] + new["fp"]) < minimum:
        reasons.append("insufficient_heldout_labels")
    if new["fn"] > min(old["fn"], policy["max_false_negatives"]):
        reasons.append("false_negative_regression")
    if new["fp"] > min(old["fp"], policy["max_false_positives"]):
        reasons.append("false_positive_regression")
    report = {"record_type": "behavioral_candidate_evaluation", "contract_version": "1.0",
              "scope": dict(scope), "evaluated_at": evaluated_at,
              "detector_digest": digest(detector), "policy_digest": digest(policy),
              "holdout_digest": digest(holdout), "holdout_end": holdout["cases"][-1]["end"],
              "champion_snapshot_id": champion["snapshot_id"],
              "candidate_snapshot_id": candidate["snapshot_id"],
              "metrics": {role: dict(counts) for role, counts in metrics.items()},
              "predictions": predictions, "review_reasons": reasons,
              "status": "review_required" if reasons else "candidate_ready_for_review",
              "promotion": "not_performed", "live_authorization": False}
    return {**report, "evaluation_id": digest(report)}


def load_holdout(path):
    return json.loads(_bounded(path, MAX_DATA_BYTES), object_pairs_hook=_unique,
                      parse_float=_finite, parse_constant=_reject_constant)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("database", "detector", "holdout", "policy"):
        parser.add_argument("--" + option, required=True, type=Path)
    for option in ("tenant", "source-binding", "champion", "candidate", "at"):
        parser.add_argument("--" + option, required=True)
    args = parser.parse_args(argv)
    scope = {"tenant_id": args.tenant, "source_binding_id": args.source_binding}
    try:
        key = bytes.fromhex(os.environ.get("WARDLATTICE_BASELINE_KEY", ""))
        detector = load_detector(args.detector)
        holdout, policy = load_holdout(args.holdout), load_holdout(args.policy)
        with BaselineStore(args.database, scope, key, read_only=True) as store:
            report = evaluate(detector, store.get(args.champion), store.get(args.candidate),
                              holdout, policy, scope, key, args.at)
    except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError,
            sqlite3.Error, jsonschema.ValidationError, yaml.YAMLError):
        print("DENIED: unable to evaluate behavioral candidates", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
