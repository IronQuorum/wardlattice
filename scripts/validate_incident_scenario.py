#!/usr/bin/env python3
"""Validate local incident handling using a fresh disposable synthetic store."""
import argparse
import json
from pathlib import Path
import sqlite3
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.engine import ContractError, load_json
from defense.incident_validation import validate_scenario
from scripts.run_asset_discovery import load_bundle


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("bundle", "profile", "correlation-policy", "alerts", "identity-policy",
                 "identity-claims", "context-policy", "context-claims", "scenario",
                 "playbook-policy", "playbook"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--discovery-at", required=True)
    p.add_argument("--at", required=True)
    args = p.parse_args(argv)
    try:
        inputs = (load_bundle(args.bundle), load_json(args.profile), args.discovery_at,
                  load_bundle(args.correlation_policy), load_bundle(args.alerts),
                  load_json(args.identity_policy), load_bundle(args.identity_claims),
                  load_json(args.context_policy), load_bundle(args.context_claims), args.at)
        result = validate_scenario(inputs, load_json(args.scenario),
                                   load_json(args.playbook_policy), load_json(args.playbook))
    except (OSError, ValueError, TypeError, KeyError, IndexError, RecursionError, sqlite3.Error) as exc:
        reason = str(exc) if isinstance(exc, ContractError) else "invalid_incident_validation_input"
        print(f"DENIED: {reason}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
