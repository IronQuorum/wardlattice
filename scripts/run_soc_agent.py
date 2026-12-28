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
from defense.soc_agent_model import local_ollama
from defense.soc_agents import run_agent


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("demo")
    ai_demo = commands.add_parser("ai-demo", help="Run both AI roles on a fictional case")
    ai_demo.add_argument("--model", required=True)
    ai_demo.add_argument("--ollama-port", type=int, default=11434)
    run = commands.add_parser("run")
    run.add_argument("--model-policy", type=Path)
    run.add_argument("--ollama-port", type=int, default=11434)
    for option in ("cases", "participants", "policy", "capability-policy", "autonomy-policy", "task", "authorization"):
        run.add_argument("--" + option, type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "demo":
            from scripts.run_synthetic_soc_agents import run_demo

            result = run_demo()
        elif args.command == "ai-demo":
            from scripts.run_synthetic_soc_agents import run_ai_demo

            result = run_ai_demo(args.model, local_ollama(args.ollama_port))
        else:
            policy = read_cycle(args.policy)
            tenant = identifier(policy["tenant_id"])
            result = run_agent(
                IncidentCases(args.cases, tenant), ParticipantRegistry(args.participants, tenant),
                policy, read_cycle(args.capability_policy), read_cycle(args.autonomy_policy),
                read_cycle(args.task), read_cycle(args.authorization),
                model_policy=read_cycle(args.model_policy) if args.model_policy else None,
                model_chat=local_ollama(args.ollama_port) if args.model_policy else None,
            )
    except (OSError, ValueError, TypeError, KeyError, RecursionError, sqlite3.Error) as exc:
        reason = str(exc) if isinstance(exc, ContractError) else "invalid_soc_agent_input"
        print(f"DENIED: {reason}", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
