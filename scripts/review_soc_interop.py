#!/usr/bin/env python3
"""Validate a local case-review envelope using a selected protocol shape."""
import argparse
import json
from pathlib import Path
import sqlite3
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.engine import ContractError, load_json
from defense.incident_cases import IncidentCases
from defense.incident_participants import ParticipantRegistry
from defense.soc_interop import review_envelope


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("envelope", "cases", "participants", "capability-policy", "autonomy-policy"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--protocol", choices=("api", "mcp", "a2a"), required=True)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--at", required=True)
    args = parser.parse_args(argv)
    try:
        result = review_envelope(args.protocol, load_json(args.envelope),
                                 ParticipantRegistry(args.participants, args.tenant),
                                 IncidentCases(args.cases, args.tenant), load_json(args.capability_policy),
                                 load_json(args.autonomy_policy), args.at)
    except (ValueError, TypeError, KeyError, OSError, sqlite3.Error) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, ContractError) else "invalid_soc_interop_input"), file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
