#!/usr/bin/env python3
"""Render verified local incident SLA metrics as JSON or an offline HTML dashboard."""
import argparse
import json
from pathlib import Path
import sqlite3
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.engine import ContractError, load_json
from defense.incident_cases import IncidentCases
from defense.incident_metrics import dashboard, render_html


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--window-start", required=True)
    parser.add_argument("--at", required=True)
    parser.add_argument("--format", choices=("json", "html"), default="json")
    args = parser.parse_args(argv)
    try:
        report = dashboard(IncidentCases(args.database, args.tenant), load_json(args.policy),
                           args.window_start, args.at)
    except (OSError, ValueError, TypeError, KeyError, IndexError, RecursionError, sqlite3.Error) as exc:
        reason = str(exc) if isinstance(exc, ContractError) else "invalid_incident_dashboard_input"
        print(f"DENIED: {reason}", file=sys.stderr)
        return 1
    print(render_html(report) if args.format == "html" else json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
