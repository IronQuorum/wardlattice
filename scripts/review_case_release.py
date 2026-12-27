#!/usr/bin/env python3
"""Prepare or record a signed release impact reference in a local case."""
import argparse
import json
from pathlib import Path
import sqlite3
import sys

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.collection_runtime import read_cycle, utc_now
from defense.engine import ContractError, load_json
from defense.incident_cases import IncidentCases
from defense.incident_participants import ParticipantRegistry
from defense.orchestration import OrchestrationStore
from defense.release_case_review import attach_release_impact, prepare_attachment


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("config", "database", "release-policy", "before-evidence", "after-evidence", "cases", "case-inputs"):
        parser.add_argument("--" + field, type=Path, required=True)
    for field in ("before-cycle", "after-cycle", "case-id", "tenant"):
        parser.add_argument("--" + field, required=True)
    sub = parser.add_subparsers(dest="command", required=True)
    prepare = sub.add_parser("prepare")
    prepare.add_argument("--recorded-at", required=True)
    record = sub.add_parser("record")
    for field in ("plan", "participants", "capability-policy", "autonomy-policy", "signed-request"):
        record.add_argument("--" + field, type=Path, required=True)
    record.add_argument("--clock", help="Explicit clock for offline fixtures.")
    args = parser.parse_args(argv)
    try:
        catalog = yaml.safe_load((Path(__file__).resolve().parents[1] / "catalog/detections.yaml").read_text())
        cases = IncidentCases(args.cases, args.tenant)
        case_inputs = read_cycle(args.case_inputs)
        with OrchestrationStore(args.database, load_json(args.config), catalog, read_only=True) as store:
            source = (store, load_json(args.release_policy), args.before_cycle, args.after_cycle,
                      load_json(args.before_evidence), load_json(args.after_evidence))
            if args.command == "prepare":
                result = prepare_attachment(cases, args.case_id, source, case_inputs, args.recorded_at)
            else:
                plan = load_json(args.plan)["plan"]
                if plan["case_id"] != args.case_id:
                    raise ContractError("release_case_plan_scope_mismatch")
                result = attach_release_impact(cases, ParticipantRegistry(args.participants, args.tenant),
                                               source, case_inputs, plan, load_json(args.capability_policy),
                                               load_json(args.autonomy_policy), load_json(args.signed_request),
                                               args.clock or utc_now())
    except (ContractError, OSError, ValueError, TypeError, KeyError, RecursionError, sqlite3.Error, yaml.YAMLError) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, ContractError) else "invalid_release_case_input"), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
