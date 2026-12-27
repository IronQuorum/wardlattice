#!/usr/bin/env python3
"""Accept, pull or export one scoped pilot evidence snapshot."""
import argparse
import json
from pathlib import Path
import sqlite3
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.collection_runtime import read_cycle, utc_now
from defense.engine import ContractError, load_json
from defense.pilot_intake import PilotEvidenceInbox, pull_elastic_page


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", required=True, type=Path)
    parser.add_argument("--policy", required=True, type=Path)
    parser.add_argument("--release-policies", required=True, type=Path)
    parser.add_argument("--clock", help="Fixture clock for offline replay.")
    commands = parser.add_subparsers(dest="command", required=True)
    local = commands.add_parser("accept")
    local.add_argument("--page", required=True, type=Path)
    pull = commands.add_parser("pull")
    pull.add_argument("--config", required=True, type=Path)
    export = commands.add_parser("export")
    export.add_argument("--graph-id", required=True)
    args = parser.parse_args(argv)
    try:
        with PilotEvidenceInbox(args.database, load_json(args.policy), load_json(args.release_policies)) as inbox:
            if args.command == "pull":
                result = pull_elastic_page(inbox, load_json(args.config), args.clock or utc_now())
            elif args.command == "accept":
                result = inbox.accept(read_cycle(args.page), args.clock or utc_now())
            else:
                result = inbox.export(args.graph_id)
    except (ContractError, OSError, ValueError, sqlite3.Error, RecursionError) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, ContractError) else "invalid_pilot_intake_input"), file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
