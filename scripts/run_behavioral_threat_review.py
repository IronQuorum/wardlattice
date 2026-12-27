#!/usr/bin/env python3
"""Attach validated offline behavioral findings to scoped threat hypotheses."""
import argparse
import json
from pathlib import Path
import sys

import jsonschema
import yaml

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.behavioral_threat_review import review
from defense.engine import ContractError, load_json
from scripts.behavioral_engine import ROOT, load_detector
from scripts.export_behavioral_findings import load_findings
from scripts.run_asset_discovery import load_bundle


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("bundle", "profile", "identity-policy", "identity-claims", "context-policy",
                 "context-claims", "behavior-policy", "detector", "findings"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--source-binding", required=True)
    parser.add_argument("--at", required=True)
    args = parser.parse_args(argv)
    try:
        catalog = yaml.safe_load((ROOT / "catalog/detections.yaml").read_text(encoding="utf-8"))
        result = review(load_bundle(args.bundle), load_json(args.profile),
                        load_json(args.identity_policy), load_bundle(args.identity_claims),
                        load_json(args.context_policy), load_bundle(args.context_claims),
                        detector=load_detector(args.detector), catalog=catalog,
                        policy=load_bundle(args.behavior_policy), source_binding=args.source_binding,
                        findings=load_findings(args.findings), evaluated_at=args.at)
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError,
            jsonschema.ValidationError, yaml.YAMLError) as exc:
        reason = str(exc) if isinstance(exc, ContractError) else "invalid_behavioral_threat_review_input"
        print(f"DENIED: {reason}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
