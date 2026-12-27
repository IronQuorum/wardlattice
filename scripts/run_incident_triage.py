#!/usr/bin/env python3
"""Build a read-only incident investigation brief from local evidence."""
import argparse
import json
from pathlib import Path
import sqlite3
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.engine import ContractError, load_json
from defense.incident_cases import IncidentCases
from defense.incident_triage import triage
from scripts.run_asset_discovery import load_bundle


def run_review(argv, review, description, extra_files=()):
    parser = argparse.ArgumentParser(description=description)
    for option in ("database", "bundle", "profile", "correlation-policy", "alerts", "identity-policy",
                   "identity-claims", "context-policy", "context-claims"):
        parser.add_argument("--" + option, type=Path, required=True)
    for option in extra_files:
        parser.add_argument("--" + option, type=Path, required=True)
    for option in ("tenant", "case", "discovery-at", "at"):
        parser.add_argument("--" + option, required=True)
    args = parser.parse_args(argv)
    try:
        extras = {option.replace("-", "_"): load_bundle(getattr(args, option.replace("-", "_")))
                  for option in extra_files}
        result = review(IncidentCases(args.database, args.tenant), args.case, load_bundle(args.bundle),
                        load_json(args.profile), args.discovery_at, load_bundle(args.correlation_policy),
                        load_bundle(args.alerts), load_json(args.identity_policy), load_bundle(args.identity_claims),
                        load_json(args.context_policy), load_bundle(args.context_claims), args.at, **extras)
    except (OSError, ValueError, TypeError, KeyError, IndexError, RecursionError, sqlite3.Error) as exc:
        reason = str(exc) if isinstance(exc, ContractError) else "invalid_incident_triage_inputs"
        print(f"DENIED: {reason}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def main(argv=None):
    return run_review(argv, triage, __doc__)


if __name__ == "__main__":
    raise SystemExit(main())
