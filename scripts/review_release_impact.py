#!/usr/bin/env python3
"""Compare two persisted application security cycles with signed release evidence."""
import argparse
import json
from pathlib import Path
import sqlite3
import sys

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.engine import ContractError, load_json
from defense.orchestration import OrchestrationStore
from defense.release_impact import review_release_impact


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("config", "database", "policy", "before-evidence", "after-evidence"):
        parser.add_argument("--" + field, type=Path, required=True)
    for window in ("before", "after"):
        parser.add_argument("--" + window + "-cycle", required=True)
    parser.add_argument("--with-ontology", action="store_true", help="Include the typed evidence graph and gap paths.")
    args = parser.parse_args(argv)
    try:
        if not args.database.is_file():
            raise ContractError("orchestration_database_missing")
        catalog = yaml.safe_load((Path(__file__).resolve().parents[1] / "catalog/detections.yaml").read_text())
        with OrchestrationStore(args.database, load_json(args.config), catalog, read_only=True) as store:
            result = review_release_impact(store, load_json(args.policy), args.before_cycle, args.after_cycle,
                                           load_json(args.before_evidence), load_json(args.after_evidence),
                                           include_ontology=args.with_ontology)
    except (ContractError, OSError, ValueError, sqlite3.Error, yaml.YAMLError, RecursionError) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, ContractError) else "invalid_release_impact_input"),
              file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
