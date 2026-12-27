#!/usr/bin/env python3
"""Record a verified local incident handoff or human takeover."""
import argparse
import json
from pathlib import Path
import sqlite3
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.engine import ContractError, load_json
from defense.incident_cases import IncidentCases
from defense.incident_handoff import accept, takeover
from defense.incident_participants import ParticipantRegistry


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("cases", "participants", "policy", "handoff"):
        parser.add_argument("--" + option, required=True, type=Path)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--at", required=True)
    modes = parser.add_subparsers(dest="mode", required=True)
    handoff = modes.add_parser("accept")
    handoff.add_argument("--offer", type=Path, required=True)
    handoff.add_argument("--acceptance", type=Path, required=True)
    take = modes.add_parser("takeover")
    take.add_argument("--authorization", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        cases = IncidentCases(args.cases, args.tenant)
        participants = ParticipantRegistry(args.participants, args.tenant)
        inputs = (cases, participants, load_json(args.policy), load_json(args.handoff))
        if args.mode == "accept":
            result = accept(*inputs, load_json(args.offer), load_json(args.acceptance), args.at)
        else:
            result = takeover(*inputs, load_json(args.authorization), args.at)
    except (OSError, ValueError, TypeError, KeyError, IndexError, RecursionError, sqlite3.Error) as exc:
        reason = str(exc) if isinstance(exc, ContractError) else "invalid_incident_handoff_input"
        print(f"DENIED: {reason}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
