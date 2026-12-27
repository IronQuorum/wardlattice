#!/usr/bin/env python3
"""Verify an offline delegated review against a tenant-separated case store."""
import argparse
import json
from pathlib import Path
import sqlite3
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.engine import ContractError, load_json
from defense.tenant_incident_access import delegated_review


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("store-root", "routes", "request", "identity-assertion", "grant", "delegation"):
        p.add_argument("--" + name, required=True, type=Path)
    p.add_argument("--approval", type=Path)
    p.add_argument("--at", required=True)
    args = p.parse_args(argv)
    try:
        result = delegated_review(args.store_root, load_json(args.routes), load_json(args.request),
                                  load_json(args.identity_assertion), load_json(args.grant), load_json(args.delegation),
                                  args.at, load_json(args.approval) if args.approval else None)
    except (OSError, ValueError, TypeError, KeyError, IndexError, RecursionError, sqlite3.Error) as exc:
        reason = str(exc) if isinstance(exc, ContractError) else "invalid_delegated_incident_review"
        print(f"DENIED: {reason}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
