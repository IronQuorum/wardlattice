#!/usr/bin/env python3
"""Review a local SOC case ownership and escalation model."""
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
from defense.soc_operating_model import review_operating_model


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("cases", "participants", "model"):
        parser.add_argument("--" + option, type=Path, required=True)
    for option in ("tenant", "case"):
        parser.add_argument("--" + option, required=True)
    args = parser.parse_args(argv)
    try:
        result = review_operating_model(ParticipantRegistry(args.participants, args.tenant),
                                        IncidentCases(args.cases, args.tenant), load_json(args.model), args.case)
    except (ValueError, OSError, TypeError, KeyError, sqlite3.Error) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, ContractError) else "invalid_soc_ownership_input"), file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
