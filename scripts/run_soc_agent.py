#!/usr/bin/env python3
"""Run one independently authorized SOC agent task or the synthetic walkthrough."""
import argparse
import json
from pathlib import Path
import sqlite3
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.collection_runtime import read_cycle
from defense.engine import ContractError
from defense.incident_cases import IncidentCases
from defense.incident_participants import ParticipantRegistry
from defense.inventory_adapters import identifier
from defense.soc_agents import run_agent


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("demo")
    run = commands.add_parser("run")
    for option in ("cases", "participants", "policy", "capability-policy", "autonomy-policy", "task", "authorization"):
        run.add_argument("--" + option, type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "demo":
            from scripts.run_synthetic_soc_agents import run_demo

            result = run_demo()
        else:
            policy = read_cycle(args.policy)
            tenant = identifier(policy["tenant_id"])
            result = run_agent(
                IncidentCases(args.cases, tenant), ParticipantRegistry(args.participants, tenant),
                policy, read_cycle(args.capability_policy), read_cycle(args.autonomy_policy),
                read_cycle(args.task), read_cycle(args.authorization),
            )
    except (OSError, ValueError, TypeError, KeyError, RecursionError, sqlite3.Error) as exc:
        reason = str(exc) if isinstance(exc, ContractError) else "invalid_soc_agent_input"
        print(f"DENIED: {reason}", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
