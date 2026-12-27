#!/usr/bin/env python3
"""Manage the local directory of human and agent incident participants."""
import argparse
import json
from pathlib import Path
import sqlite3
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.engine import ContractError, load_json
from defense.incident_participants import ParticipantRegistry


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--tenant", required=True)
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("init")
    for name in ("register", "set-status"):
        modes.add_parser(name).add_argument("--request", type=Path, required=True)
    modes.add_parser("inspect").add_argument("--participant", required=True)
    resolve = modes.add_parser("resolve")
    resolve.add_argument("--issuer", required=True)
    resolve.add_argument("--subject", required=True)
    resolve.add_argument("--kind", required=True, choices=("human", "agent"))
    args = parser.parse_args(argv)
    try:
        registry = ParticipantRegistry(args.database, args.tenant)
        if args.mode == "init":
            registry.initialize(args.database, args.tenant)
            result = {"tenant_id": args.tenant, "status": "initialized"}
        elif args.mode == "register":
            result = registry.register(load_json(args.request))
        elif args.mode == "set-status":
            result = registry.set_status(load_json(args.request))
        elif args.mode == "inspect":
            result = registry.inspect(args.participant)
        else:
            result = registry.resolve(args.issuer, args.subject, args.kind)
    except (OSError, ValueError, TypeError, KeyError, IndexError, RecursionError, sqlite3.Error) as exc:
        reason = str(exc) if isinstance(exc, ContractError) else "invalid_participant_operation"
        print(f"DENIED: {reason}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
