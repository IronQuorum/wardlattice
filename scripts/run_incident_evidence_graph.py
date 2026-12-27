#!/usr/bin/env python3
"""Build an evidence graph and ordered timeline from local incident history."""
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.incident_evidence_graph import evidence_graph
from scripts.run_incident_triage import run_review


def main(argv=None):
    return run_review(argv, evidence_graph, __doc__)


if __name__ == "__main__":
    raise SystemExit(main())
