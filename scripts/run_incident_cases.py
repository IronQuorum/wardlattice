#!/usr/bin/env python3
"""Create, transition, and inspect local tenant-scoped incident cases."""
import argparse
import json
from pathlib import Path
import sqlite3
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.engine import ContractError, load_json
from defense.incident_cases import IncidentCases


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--database", required=True, type=Path)
    p.add_argument("--tenant", required=True)
    modes = p.add_subparsers(dest="mode", required=True)
    modes.add_parser("init")
    for name in ("create", "transition"):
        modes.add_parser(name).add_argument("--request", required=True, type=Path)
    detail = modes.add_parser("inspect")
    detail.add_argument("--case", required=True)
    detail.add_argument("--anchor")
    listing = modes.add_parser("list")
    listing.add_argument("--after")
    listing.add_argument("--limit", default=50, type=int)
    args = p.parse_args(argv)
    try:
        if args.mode == "init":
            IncidentCases.initialize(args.database, args.tenant)
            result = {"tenant_id": args.tenant, "status": "initialized"}
        else:
            store = IncidentCases(args.database, args.tenant)
            if args.mode == "create":
                result = store.create(load_json(args.request))
            elif args.mode == "transition":
                result = store.transition(load_json(args.request))
            elif args.mode == "inspect":
                result = store.inspect(args.case, args.anchor)
            else:
                result = store.list(after=args.after, limit=args.limit)
    except (OSError, ValueError, TypeError, KeyError, IndexError, RecursionError, sqlite3.Error) as exc:
        reason = str(exc) if isinstance(exc, ContractError) else "invalid_incident_case_operation"
        print(f"DENIED: {reason}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
