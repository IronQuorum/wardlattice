#!/usr/bin/env python3
"""Check a local shared-responsibility agreement against its ownership review."""
import argparse
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.engine import ContractError, load_json
from defense.soc_responsibility import review_responsibility


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ownership", type=Path, required=True)
    parser.add_argument("--agreement", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result = review_responsibility(load_json(args.ownership), load_json(args.agreement))
    except (ValueError, TypeError, KeyError, OSError) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, ContractError) else "invalid_soc_responsibility_input"),
              file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
