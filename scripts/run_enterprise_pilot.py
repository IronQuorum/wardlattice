#!/usr/bin/env python3
"""Check read-only enterprise pilot connections or run an offline walkthrough."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.engine import ContractError, load_json
from defense.pilot_connections import check_connections
from scripts.run_synthetic_release_case import run_synthetic_release_case


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check")
    check.add_argument("--config", required=True, type=Path)
    commands.add_parser("demo")
    args = parser.parse_args(argv)
    try:
        result = (check_connections(load_json(args.config)) if args.command == "check"
                  else run_synthetic_release_case())
    except (ContractError, OSError, ValueError, RecursionError) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, ContractError) else "invalid_pilot_input"), file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return 1 if args.command == "check" and result["status"] != "ready" else 0


if __name__ == "__main__":
    sys.exit(main())
