#!/usr/bin/env python3
"""Project AWS WAF records or compare authorized policy snapshots."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.collection_runtime import read_cycle
from defense.engine import ContractError, load_json
from defense.waf_evidence import compare_waf_policy, correlate_gateway, project_aws_waf


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    project = sub.add_parser("project")
    project.add_argument("--policy", type=Path, required=True)
    project.add_argument("--batch", type=Path, required=True)
    project.add_argument("--at", required=True)
    compare = sub.add_parser("compare")
    for field in ("policy", "before", "after"):
        compare.add_argument("--" + field, type=Path, required=True)
    correlate = sub.add_parser("correlate")
    for field in ("waf", "gateway", "bindings"):
        correlate.add_argument("--" + field, type=Path, required=True)
    correlate.add_argument("--max-skew-seconds", type=int, required=True)
    args = parser.parse_args(argv)
    try:
        if args.action == "project":
            output = project_aws_waf(load_json(args.policy), read_cycle(args.batch), args.at)
        elif args.action == "compare":
            output = compare_waf_policy(load_json(args.policy), load_json(args.before), load_json(args.after))
        else:
            output = correlate_gateway(read_cycle(args.waf), read_cycle(args.gateway), load_json(args.bindings),
                                       args.max_skew_seconds)
    except (ContractError, OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, ContractError) else "invalid_waf_input"), file=sys.stderr)
        return 2
    print(json.dumps(output, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
