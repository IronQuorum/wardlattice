#!/usr/bin/env python3
"""Simulate versioned playbooks and check exact rollback readback."""
import argparse
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.incident_playbooks import dry_run, rollback
from scripts.run_incident_triage import run_review


def _simulate(cases, case_id, *inputs, playbook_policy, playbook, initial):
    return dry_run(cases, case_id, inputs, playbook_policy, playbook, initial)


def _revert(cases, case_id, *inputs, playbook_policy, playbook, initial, receipt, current):
    return rollback(cases, case_id, inputs, playbook_policy, playbook, initial, receipt, current)


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if not args or args[0] not in ("dry-run", "rollback"):
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("mode", choices=("dry-run", "rollback"))
        parser.parse_args(args)
    mode, *remaining = args
    files = ("playbook-policy", "playbook", "initial")
    if mode == "dry-run":
        return run_review(remaining, _simulate, __doc__, files)
    return run_review(remaining, _revert, __doc__, files + ("receipt", "current"))


if __name__ == "__main__":
    raise SystemExit(main())
