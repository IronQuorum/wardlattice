#!/usr/bin/env python3
"""Prepare a redacted local MDR fixture or verify its signed acknowledgement."""
import argparse
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.mdr_provider_exchange import acknowledge, prepare
from scripts.run_incident_triage import run_review


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    parser = argparse.ArgumentParser(description=__doc__, add_help=False)
    parser.add_argument("mode", choices=("prepare", "provider-package", "acknowledge"))
    parser.add_argument("--exchange-at", required=True)
    if not args or args[0] in ("-h", "--help"):
        parser.print_help()
        return 0
    selection, common = parser.parse_known_args(args)

    def run(cases, case_id, *review_inputs, provider_policy, handoff_request,
            prepared=None, signed_receipt=None):
        if selection.mode == "acknowledge":
            return acknowledge(cases, case_id, review_inputs, provider_policy, handoff_request,
                               prepared, signed_receipt, selection.exchange_at)
        result = prepare(cases, case_id, review_inputs, provider_policy, handoff_request, selection.exchange_at)
        return result["provider_package"] if selection.mode == "provider-package" else result

    files = ("provider-policy", "handoff-request")
    if selection.mode == "acknowledge":
        files += ("prepared", "signed-receipt")
    return run_review(common, run, __doc__, files)


if __name__ == "__main__":
    raise SystemExit(main())
