#!/usr/bin/env python3
"""Plan scoped alert correlation or materialize qualifying local cases."""
import argparse
import json
from pathlib import Path
import sqlite3
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.engine import ContractError, load_json
from defense.incident_cases import IncidentCases
from defense.incident_correlation import correlate, materialize
from scripts.run_asset_discovery import load_bundle


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("bundle", "profile", "policy", "alerts"):
        p.add_argument("--" + name, required=True, type=Path)
    p.add_argument("--discovery-at", required=True)
    p.add_argument("--at", required=True)
    p.add_argument("--database", type=Path, help="Explicitly create qualifying cases in this initialized store")
    p.add_argument("--tenant", help="Tenant of the case store")
    args = p.parse_args(argv)
    if bool(args.database) != bool(args.tenant):
        p.error("--database and --tenant must be supplied together")
    try:
        inputs = (load_bundle(args.bundle), load_json(args.profile), args.discovery_at,
                  load_bundle(args.policy), load_bundle(args.alerts), args.at)
        if args.database:
            result = materialize(IncidentCases(args.database, args.tenant), *inputs)
        else:
            result = correlate(*inputs)
    except (OSError, ValueError, TypeError, KeyError, IndexError, RecursionError, sqlite3.Error) as exc:
        reason = str(exc) if isinstance(exc, ContractError) else "invalid_incident_correlation_input"
        print(f"DENIED: {reason}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
