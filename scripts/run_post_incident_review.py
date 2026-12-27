#!/usr/bin/env python3
"""Check independent post-incident review and emit advisory improvement candidates."""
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
from defense.post_incident_learning import review
from scripts.run_asset_discovery import load_bundle


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("cases", "participants", "policy", "evidence-graph", "signed-review"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("tenant", "case", "at"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args(argv)
    try:
        result = review(IncidentCases(args.cases, args.tenant), ParticipantRegistry(args.participants, args.tenant),
                        args.case, load_json(args.policy), load_bundle(args.evidence_graph),
                        load_json(args.signed_review), args.at)
    except (OSError, ValueError, TypeError, KeyError, IndexError, RecursionError, sqlite3.Error) as exc:
        reason = str(exc) if isinstance(exc, ContractError) else "invalid_post_incident_review_input"
        print(f"DENIED: {reason}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
