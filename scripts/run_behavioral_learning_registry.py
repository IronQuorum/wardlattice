#!/usr/bin/env python3
"""Manage a local approval-gated pointer to stored behavioral snapshots."""
import argparse
import json
import os
from pathlib import Path
import sqlite3
import sys

import jsonschema
import yaml

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.behavioral_learning_registry import BehavioralLearningRegistry
from defense.engine import ContractError
from scripts.behavioral_baseline_store import BaselineStore
from scripts.behavioral_engine import load_detector
from scripts.evaluate_behavioral_candidates import load_holdout


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", required=True, type=Path)
    modes = parser.add_subparsers(dest="mode", required=True)
    inspect = modes.add_parser("inspect")
    inspect.add_argument("--anchor")
    init = modes.add_parser("init")
    promote = modes.add_parser("promote")
    rollback = modes.add_parser("rollback")
    for mode in (init, promote, rollback):
        mode.add_argument("--database", required=True, type=Path)
        for option in ("tenant", "source-binding", "at"):
            mode.add_argument("--" + option, required=True)
    for mode in (init, promote):
        for option in ("detector", "policy"):
            mode.add_argument("--" + option, required=True, type=Path)
    init.add_argument("--active", required=True)
    init.add_argument("--governance", required=True, type=Path)
    promote.add_argument("--candidate", required=True)
    promote.add_argument("--holdout", required=True, type=Path)
    promote.add_argument("--evaluated-at", required=True)
    for mode in (promote, rollback):
        mode.add_argument("--approval", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        registry = BehavioralLearningRegistry(args.registry)
        if args.mode == "inspect":
            result = registry.inspect(args.anchor)
        else:
            scope = {"tenant_id": args.tenant, "source_binding_id": args.source_binding}
            key = bytes.fromhex(os.environ.get("WARDLATTICE_BASELINE_KEY", ""))
            with BaselineStore(args.database, scope, key, read_only=True) as store:
                if args.mode == "init":
                    registry = BehavioralLearningRegistry.initialize(
                        args.registry, store, load_detector(args.detector), args.active,
                        load_holdout(args.policy), load_holdout(args.governance), args.at)
                    result = registry.inspect()
                elif args.mode == "promote":
                    result = registry.promote(
                        store, load_detector(args.detector), args.candidate, load_holdout(args.holdout),
                        load_holdout(args.policy), args.evaluated_at, load_holdout(args.approval), args.at)
                else:
                    result = registry.rollback(store, load_holdout(args.approval), args.at)
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError,
            sqlite3.Error, jsonschema.ValidationError, yaml.YAMLError) as exc:
        reason = str(exc) if isinstance(exc, ContractError) else "invalid_behavioral_registry_input"
        print(f"DENIED: {reason}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
