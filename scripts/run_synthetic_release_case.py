#!/usr/bin/env python3
"""Run the fictional release-to-case workflow with local signed approvals."""
from base64 import b64encode
from contextlib import contextmanager
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.engine import digest
from defense.incident_capabilities import AUDIENCE
from defense.incident_cases import IncidentCases
from defense.incident_correlation import materialize
from defense.incident_evidence_graph import evidence_graph
from defense.incident_participants import ParticipantRegistry
from defense.orchestration import OrchestrationStore
from defense.release_case_review import CAPABILITY, attach_release_impact, prepare_attachment
from defense.release_impact import review_release_impact
from defense.signed_approval import (CASE_ACTION_APPROVAL_DOMAIN, CASE_CAPABILITY_DOMAIN, CASE_IDENTITY_DOMAIN,
                                      signing_message)
from scripts.run_synthetic_release_review import synthetic_release_inputs

ATTACH_AT = "2026-12-25T12:01:07Z"
NOW = "2026-12-25T12:01:08Z"
LEAD = "fixture-case-lead"
REVIEWER = "fixture-independent-reviewer"
ISSUER = "https://fixture-issuer.example.invalid/"


def _case_inputs(config, cycle, workload):
    tenant = config["tenant_id"]
    case = cycle["case"]
    policy = {"record_type": "incident_correlation_policy", "contract_version": "1.0", "tenant_id": tenant,
              "policy_id": "fixture-release-correlation", "discovery_profile_digest": digest(case["discovery_profile"]),
              "actor_id": "fixture-correlator", "max_graph_age_seconds": 300, "max_alert_age_seconds": 300,
              "window_seconds": 60, "minimum_alerts": 2, "minimum_independence_groups": 2,
              "opening_severity": "medium", "bindings": [
                  {"source_binding_id": f"fixture-source-{i}", "independence_group": f"group-{i}",
                   "detector_id": "fixture-rule", "signal": "workload-review", "family": "workload-review",
                   "mappings": [{"subject": "fixture-workload", "asset": workload}]} for i in (1, 2)
              ]}
    alerts = {"record_type": "incident_alert_references", "contract_version": "1.0", "tenant_id": tenant,
              "graph_id": cycle["identity_claims"]["graph_id"], "records": [
                  {"alert_id": f"fixture-alert-{i}", "source_binding_id": f"fixture-source-{i}",
                   "detector_id": "fixture-rule", "signal": "workload-review", "subject": "fixture-workload",
                   "observed_at": cycle["evaluated_at"], "evidence_digest": digest(["fixture-alert", i])} for i in (1, 2)
              ]}
    return {"bundle": case["bundle"], "discovery_profile": case["discovery_profile"],
            "discovery_at": cycle["evaluated_at"], "correlation_policy": policy, "alerts": alerts,
            "identity_policy": cycle["identity_policy"], "identity_claims": cycle["identity_claims"],
            "context_policy": case["context_policy"], "context_claims": case["context_claims"],
            "evaluated_at": "2026-12-25T12:01:05Z"}


def _authority(plan, actor=LEAD, reviewer=REVIEWER):
    # Public fixture-only keys.
    keys = {name: Ed25519PrivateKey.from_private_bytes(bytes([index]) * 32)
            for index, name in enumerate(("issuer", "authority", "reviewer"), 11)}

    def public(name):
        return b64encode(keys[name].public_key().public_bytes_raw()).decode("ascii")

    def signed(name, domain, payload):
        signature = keys[name].sign(signing_message(domain, payload))
        return {"key_id": name, "payload": payload, "signature": b64encode(signature).decode("ascii")}

    tenant, case_id = plan["tenant_id"], plan["case_id"]
    caps = {"record_type": "incident_capability_policy", "contract_version": "1.0", "tenant_id": tenant,
            "policy_id": "fixture-release-caps", "max_assertion_age_seconds": 60,
            "identity_keys": [{"key_id": "issuer", "issuer": ISSUER, "kind": "human", "public_key": public("issuer")}],
            "capability_keys": [{"key_id": "authority", "authority_id": "case-policy-owner", "kind": "human",
                                 "public_key": public("authority"), "capabilities": [CAPABILITY]}]}
    autonomy = {"record_type": "incident_autonomy_policy", "contract_version": "1.0", "tenant_id": tenant,
                "policy_id": "fixture-release-autonomy", "capability_policy_digest": digest(caps),
                "max_approval_seconds": 120, "rules": [{"kind": "human", "capability": CAPABILITY, "mode": "requires_approval"}],
                "reviewer_keys": [{"key_id": "reviewer", "participant_id": reviewer, "public_key": public("reviewer"),
                                   "capabilities": [CAPABILITY]}]}
    request = {"tenant_id": tenant, "case_id": case_id, "case_revision": plan["case_revision"],
               "request_id": "fixture-release-attach", "capability": CAPABILITY, "payload_digest": digest(plan)}
    start, end = "2026-12-25T12:01:06Z", "2026-12-25T12:01:30Z"
    grant = signed("authority", CASE_CAPABILITY_DOMAIN, {
        "record_type": "incident_capability_grant", "contract_version": "1.0", "tenant_id": tenant, "audience": AUDIENCE,
        "grant_id": "fixture-release-grant", "policy_digest": digest(caps), "participant_id": actor,
        "participant_revision": 1, "owner_revision": None, "kind": "human", "case_id": case_id,
        "capabilities": [CAPABILITY], "issued_at": start, "expires_at": end})
    auth = signed("issuer", CASE_IDENTITY_DOMAIN, {
        "record_type": "incident_identity_assertion", "contract_version": "1.0", "tenant_id": tenant, "issuer": ISSUER,
        "subject": actor, "kind": "human", "audience": AUDIENCE, "request_digest": digest(request),
        "grant_digest": digest(grant), "issued_at": start, "expires_at": end})
    approval = signed("reviewer", CASE_ACTION_APPROVAL_DOMAIN, {
        "record_type": "incident_action_approval", "contract_version": "1.0", "tenant_id": tenant,
        "approval_id": "fixture-release-approval", "policy_digest": digest(autonomy), "request_digest": digest(request),
        "grant_digest": digest(grant), "reviewer_id": reviewer, "reviewer_revision": 1, "decision": "approve",
        "issued_at": start, "expires_at": end})
    return caps, autonomy, {"request": request, "auth": auth, "grant": grant, "approval": approval}


@contextmanager
def synthetic_case_review():
    config, catalog, policy, cycles, evidence, _ = synthetic_release_inputs()
    tenant = config["tenant_id"]
    triage_inputs = _case_inputs(config, cycles[1], policy["scope"]["workload"])
    with TemporaryDirectory(prefix="release-case-fixture-") as tmp, OrchestrationStore(":memory:", config, catalog) as store:
        for cycle in cycles[:2]:
            store.process(cycle, cycle["evaluated_at"])
        source = (store, policy, cycles[0]["cycle_id"], cycles[1]["cycle_id"], evidence[0], evidence[1])
        cases = IncidentCases.initialize(Path(tmp) / "cases.db", tenant)
        participants = ParticipantRegistry.initialize(Path(tmp) / "participants.db", tenant)
        for person in (LEAD, REVIEWER):
            participants.register({"tenant_id": tenant, "participant_id": person, "kind": "human",
                                   "issuer": ISSUER, "subject": person, "owner_id": None,
                                   "managed_by": "fixture-directory-admin", "at": "2026-12-25T12:00:30Z"})
        created = materialize(cases, *(triage_inputs[key] for key in ("bundle", "discovery_profile", "discovery_at",
                               "correlation_policy", "alerts", "evaluated_at")))["case_creations"][0]
        case_id = created["case_id"]
        # Seed a fictional existing case assignment. The attachment below uses real signed review checks.
        cases._write("handoff", {"tenant_id": tenant, "case_id": case_id, "request_id": "fixture-assignment",
                                "actor_id": LEAD, "at": "2026-12-25T12:01:00Z", "evidence": [], "expected_revision": 1,
                                "mode": "takeover", "sender_id": LEAD, "recipient_id": LEAD,
                                "verification_digest": digest(["fictional-case-takeover", case_id])})
        prepared = prepare_attachment(cases, case_id, source, triage_inputs, ATTACH_AT)
        plan = prepared["plan"]
        caps, autonomy, authorization = _authority(plan)
        yield cases, participants, source, triage_inputs, plan, caps, autonomy, authorization


def run_synthetic_release_case():
    with synthetic_case_review() as inputs:
        cases, _, source, triage_inputs, plan, *_ = inputs
        attachment = attach_release_impact(*inputs, NOW)
        graph = evidence_graph(cases, plan["case_id"], **(triage_inputs | {"evaluated_at": NOW}))
        return {"release_impact": review_release_impact(*source), "attachment": attachment, "evidence_graph": graph}


if __name__ == "__main__":
    print(json.dumps(run_synthetic_release_case(), indent=2, sort_keys=True))
