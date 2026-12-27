#!/usr/bin/env python3
"""Review minimized Envoy or Spring gateway observations from trusted collectors."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.ai_gateway_evidence import review_gateway_signals
from defense.collection_runtime import read_cycle
from defense.engine import ContractError, load_json


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", required=True, type=Path)
    parser.add_argument("--batch", required=True, type=Path)
    parser.add_argument("--at", required=True)
    args = parser.parse_args(argv)
    try:
        report = review_gateway_signals(load_json(args.policy), read_cycle(args.batch), args.at)
    except (ContractError, OSError, ValueError, RecursionError) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, ContractError) else "invalid_ai_gateway_input"), file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
