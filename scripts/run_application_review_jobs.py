#!/usr/bin/env python3
"""Submit and lease bounded advisory application work from a local partition."""
import argparse
import json
from pathlib import Path
import sqlite3
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from defense.application_review_jobs import ApplicationReviewJobs
from defense.collection_runtime import utc_now
from defense.engine import ContractError, load_json


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", required=True, type=Path)
    parser.add_argument("--policy", required=True, type=Path)
    parser.add_argument("--clock", help="Explicit clock for offline replay.")
    modes = parser.add_subparsers(dest="command", required=True)
    enqueue = modes.add_parser("enqueue")
    enqueue.add_argument("--change", type=Path, required=True)
    claim = modes.add_parser("claim")
    claim.add_argument("--worker", required=True)
    claim.add_argument("--limit", type=int, default=10)
    complete = modes.add_parser("complete")
    for field in ("worker", "job-id", "lease", "result-digest"):
        complete.add_argument("--" + field, required=True)
    modes.add_parser("status")
    args = parser.parse_args(argv)
    now = args.clock or utc_now()
    try:
        with ApplicationReviewJobs(args.database, load_json(args.policy)) as store:
            if args.command == "enqueue":
                result = store.enqueue(load_json(args.change), now)
            elif args.command == "claim":
                result = store.claim(args.worker, now, args.limit)
            elif args.command == "complete":
                result = store.complete(args.job_id, args.worker, args.lease, args.result_digest, now)
            else:
                result = store.status()
    except (ContractError, OSError, ValueError, sqlite3.Error, RecursionError) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, ContractError) else "invalid_application_job_input"), file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
