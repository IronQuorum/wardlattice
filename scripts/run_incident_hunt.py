#!/usr/bin/env python3
"""Run a scoped hunt template on provided offline telemetry references."""
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.incident_hunt import hunt
from scripts.run_incident_triage import run_review


def _scoped_hunt(cases, case_id, *triage_inputs, hunt_policy, hunt_request, telemetry):
    return hunt(cases, case_id, triage_inputs, hunt_policy, hunt_request, telemetry)


def main(argv=None):
    return run_review(argv, _scoped_hunt, __doc__, ("hunt-policy", "hunt-request", "telemetry"))


if __name__ == "__main__":
    raise SystemExit(main())
