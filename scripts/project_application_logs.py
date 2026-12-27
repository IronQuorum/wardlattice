#!/usr/bin/env python3
"""Project one bounded OTLP application log batch."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.collection_runtime import read_cycle
from defense.engine import ContractError, load_json
from defense.structured_application_logs import project_application_logs


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", required=True, type=Path)
    parser.add_argument("--batch", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        result = project_application_logs(load_json(args.policy), read_cycle(args.batch))
    except (ContractError, OSError, ValueError, RecursionError) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, ContractError) else "invalid_application_log_input"), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
