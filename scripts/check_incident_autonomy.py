#!/usr/bin/env python3
"""Check configurable case autonomy and independent review requirements."""
import argparse
import json
from pathlib import Path
import sqlite3
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.engine import ContractError, load_json
from defense.incident_autonomy import decide
from defense.incident_cases import IncidentCases
from defense.incident_participants import ParticipantRegistry


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("participants", "cases", "capability-policy", "autonomy-policy",
                   "request", "identity-assertion", "grant"):
        parser.add_argument("--" + option, required=True, type=Path)
    parser.add_argument("--approval", type=Path)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--at", required=True)
    args = parser.parse_args(argv)
    try:
        result = decide(ParticipantRegistry(args.participants, args.tenant), IncidentCases(args.cases, args.tenant),
                        load_json(args.capability_policy), load_json(args.autonomy_policy), load_json(args.request),
                        load_json(args.identity_assertion), load_json(args.grant), args.at,
                        load_json(args.approval) if args.approval else None)
    except (OSError, ValueError, TypeError, KeyError, IndexError, RecursionError, sqlite3.Error) as exc:
        reason = str(exc) if isinstance(exc, ContractError) else "invalid_incident_autonomy_input"
        print(f"DENIED: {reason}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
