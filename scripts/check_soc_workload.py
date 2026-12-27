#!/usr/bin/env python3
"""Check independent isolation evidence for a local scoped agent workload."""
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
from defense.soc_workload_isolation import assess_isolation


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("participants", "cases", "policy", "request", "evidence"):
        parser.add_argument("--" + option, type=Path, required=True)
    for option in ("tenant", "at"):
        parser.add_argument("--" + option, required=True)
    args = parser.parse_args(argv)
    try:
        report = assess_isolation(ParticipantRegistry(args.participants, args.tenant),
                                  IncidentCases(args.cases, args.tenant), load_json(args.policy),
                                  load_json(args.request), load_json(args.evidence), args.at)
    except (ValueError, KeyError, TypeError, OSError, sqlite3.Error) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, ContractError) else "invalid_workload_isolation_input"),
              file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
