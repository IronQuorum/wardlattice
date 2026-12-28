#!/usr/bin/env python3
"""Run the fictional release, conflicting observation and rollback review."""
import argparse
from base64 import b64encode
from copy import deepcopy
from datetime import timedelta
import json
from pathlib import Path
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.discovery import reconcile
from defense.engine import digest, timestamp
from defense.orchestration import OrchestrationStore
from defense.release_impact import review_release_impact
from defense.release_lineage import STAGES
from defense.signed_approval import RELEASE_LINEAGE_DOMAIN, signing_message
from defense.threat_model import model
from scripts.build_synthetic_orchestration import synthetic_inputs

TIMES = ("2026-12-25T12:00:30Z", "2026-12-25T12:00:45Z", "2026-12-25T12:01:00Z")


def _earlier(at, seconds):
    return (timestamp(at) - timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _cycle(base, workload, number):
    cycle = deepcopy(base)
    at = TIMES[number]
    cycle["cycle_id"] = f"fixture-release-cycle-{number}"
    case = cycle["case"]
    cycle["evaluated_at"] = case["evaluated_at"] = at
    graph_id = reconcile(case["bundle"], case["discovery_profile"], at)["graph_id"]
    for record in (case["context_claims"], case["delivery_evidence"], cycle["identity_claims"], cycle["change_triggers"]):
        record["graph_id"] = graph_id
    case["control_claims"]["threat_model_digest"] = digest(model(
        case["bundle"], case["discovery_profile"], case["context_policy"], case["context_claims"], at))
    if number != 1:
        cycle["change_triggers"]["records"] = []
    if number == 1:
        case["delivery_evidence"]["receipts"] = [receipt for receipt in case["delivery_evidence"]["receipts"]
                                                 if receipt["asset"] != workload]
    return cycle


def synthetic_release_inputs():
    config, cycle, catalog = synthetic_inputs()
    claim = next(row for row in cycle["identity_claims"]["claims"] if row["member"]["kind"] == "workload")
    scope = {"tenant_id": config["tenant_id"], "application": claim["application"], "workload": claim["member"],
             "repository_id": "100", "environment": "production", "cluster_uid": "fixture-cluster-a",
             "namespace": "payments", "argo_application_uid": "fixture-argocd-app", "container": "payments"}
    # Public fixture-only keys make this offline example deterministic.
    keys = {name: Ed25519PrivateKey.from_private_bytes(bytes([number]) * 32)
            for number, name in enumerate(STAGES, 1)}
    policy = {"record_type": "release_lineage_policy", "contract_version": "1.0", "policy_id": "fixture-release-lineage",
              "scope": scope, "authorities": {
                  name: {"key_id": name, "public_key": b64encode(key.public_key().public_bytes_raw()).decode("ascii"),
                         "max_age_seconds": 300} for name, key in keys.items()
              }}

    def receipts(number, observed_digest=None):
        at = TIMES[number]
        rollout = f"fixture-rollout-{number}"
        artifact = "sha256:" + ("a" if number != 1 else "b") * 64
        commit = ("1" if number != 1 else "2") * 40
        statements = (
            {"source_revision": commit},
            {"source_revision": commit, "artifact_digest": artifact},
            {"deployment_revision": str(number + 3) * 40, "artifact_digest": artifact, "rollout_uid": rollout},
            {"artifact_digest": observed_digest or artifact, "rollout_uid": rollout},
        )
        events = ("2026-12-25T10:00:00Z", "2026-12-25T10:15:00Z", _earlier(at, 10), _earlier(at, 3))
        envelopes = []
        for name, statement, occurred in zip(STAGES, statements, events):
            payload = {"record_type": "release_lineage_receipt", "contract_version": "1.0",
                       "policy_digest": digest(policy), "release_id": rollout, "evidence_id": f"{rollout}-{name}",
                       "stage": name, "occurred_at": occurred, "observed_at": at, "statement": statement}
            signature = keys[name].sign(signing_message(RELEASE_LINEAGE_DOMAIN, payload))
            envelopes.append({"key_id": name, "payload": payload, "signature": b64encode(signature).decode("ascii")})
        return {"record_type": "release_lineage_bundle", "contract_version": "1.0", "policy_digest": digest(policy),
                "release_id": rollout, "receipts": envelopes}

    cycles = [_cycle(cycle, scope["workload"], number) for number in range(len(TIMES))]
    evidence = [receipts(i) for i in range(len(TIMES))]
    conflict = receipts(1, "sha256:" + "c" * 64)
    return config, catalog, policy, cycles, evidence, conflict


def run_synthetic_release_review(*, include_ontology=False):
    config, catalog, policy, cycles, evidence, conflict = synthetic_release_inputs()
    cycle_ids = [cycle["cycle_id"] for cycle in cycles]
    with OrchestrationStore(":memory:", config, catalog) as store:
        for cycle in cycles:
            store.process(cycle, cycle["evaluated_at"])
        return {
            "release": review_release_impact(store, policy, *cycle_ids[:2], *evidence[:2],
                                             include_ontology=include_ontology),
            "conflicting_observation": review_release_impact(store, policy, *cycle_ids[:2], evidence[0], conflict,
                                                             include_ontology=include_ontology),
            "rollback": review_release_impact(store, policy, *cycle_ids[1:], *evidence[1:],
                                              include_ontology=include_ontology),
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--with-ontology", action="store_true")
    args = parser.parse_args()
    print(json.dumps(run_synthetic_release_review(include_ontology=args.with_ontology), indent=2, sort_keys=True))
