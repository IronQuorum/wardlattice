#!/usr/bin/env python3
"""Run synthetic isolation authority, control and resource regressions."""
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
from defense.soc_assurance import assure


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("participants", "cases", "policy", "suite"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--tenant", required=True)
    args = parser.parse_args(argv)
    try:
        result = assure(ParticipantRegistry(args.participants, args.tenant), IncidentCases(args.cases, args.tenant),
                        load_json(args.policy), load_json(args.suite))
    except (ValueError, OSError, TypeError, KeyError, sqlite3.Error) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, ContractError) else "invalid_soc_assurance_input"),
              file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
