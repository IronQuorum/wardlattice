#!/usr/bin/env python3
"""Check a signed incident capability for an exact local case request."""
import argparse
import json
from pathlib import Path
import sqlite3
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.engine import ContractError, load_json
from defense.incident_capabilities import verify_use
from defense.incident_cases import IncidentCases
from defense.incident_participants import ParticipantRegistry


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("participants", "cases", "policy", "request", "identity-assertion", "grant"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--at", required=True)
    args = parser.parse_args(argv)
    try:
        participants = ParticipantRegistry(args.participants, args.tenant)
        cases = IncidentCases(args.cases, args.tenant)
        receipt = verify_use(participants, cases, load_json(args.policy), load_json(args.request),
                             load_json(args.identity_assertion), load_json(args.grant), args.at)
    except (OSError, ValueError, TypeError, KeyError, IndexError, RecursionError, sqlite3.Error) as exc:
        reason = str(exc) if isinstance(exc, ContractError) else "invalid_incident_capability_input"
        print(f"DENIED: {reason}", file=sys.stderr)
        return 1
    print(json.dumps(receipt, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
