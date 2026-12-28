#!/usr/bin/env python3
"""Exercise the five SOC roles against a disposable case and public fixture signers."""
from base64 import b64encode
from contextlib import contextmanager

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from defense.engine import digest
from defense.incident_capabilities import AUDIENCE
from defense.signed_approval import (
    CASE_ACTION_APPROVAL_DOMAIN,
    CASE_CAPABILITY_DOMAIN,
    CASE_IDENTITY_DOMAIN,
    signing_message,
)
from defense.soc_agent_model import MODEL_TASKS
from defense.soc_agents import ROLE_FIELDS, run_agent
from scripts.run_synthetic_release_case import ATTACH_AT, ISSUER, LEAD, NOW, REVIEWER, synthetic_case_review


EXPIRES = "2026-12-25T12:01:30Z"


@contextmanager
def synthetic_agent_case():
    with synthetic_case_review() as record:
        cases, participants, _, evidence, plan, *_ = record
        tenant = plan["tenant_id"]
        bindings = []
        for role in ROLE_FIELDS:
            agent = "fixture-" + role + "-agent"
            participants.register({
                "tenant_id": tenant, "participant_id": agent, "kind": "agent", "issuer": ISSUER,
                "subject": agent, "owner_id": LEAD, "managed_by": "fixture-directory-admin",
                "at": "2026-12-25T12:00:45Z",
            })
            bindings.append({"participant_id": agent, "role": role})

        # These keys are public fixtures and are never loaded by the live CLI path.
        keys = {
            name: Ed25519PrivateKey.from_private_bytes(bytes([index]) * 32)
            for index, name in enumerate(("fixture-issuer", "fixture-authority", "fixture-reviewer"), 40)
        }

        def public(name):
            return b64encode(keys[name].public_key().public_bytes_raw()).decode("ascii")

        capability = {
            "record_type": "incident_capability_policy", "contract_version": "1.0",
            "tenant_id": tenant, "policy_id": "fixture-agent-capability", "max_assertion_age_seconds": 60,
            "identity_keys": [{
                "key_id": "fixture-issuer", "issuer": ISSUER, "kind": "agent", "public_key": public("fixture-issuer"),
            }],
            "capability_keys": [{
                "key_id": "fixture-authority", "authority_id": "fixture-policy-owner", "kind": "agent",
                "public_key": public("fixture-authority"), "capabilities": ["case.read", "case.review.recommend"],
            }],
        }
        autonomy = {
            "record_type": "incident_autonomy_policy", "contract_version": "1.0",
            "tenant_id": tenant, "policy_id": "fixture-agent-autonomy",
            "capability_policy_digest": digest(capability), "max_approval_seconds": 120,
            "rules": [
                {"kind": "agent", "capability": "case.read", "mode": "within_scope"},
                {"kind": "agent", "capability": "case.review.recommend", "mode": "requires_approval"},
            ],
            "reviewer_keys": [{
                "key_id": "fixture-reviewer", "participant_id": REVIEWER, "public_key": public("fixture-reviewer"),
                "capabilities": ["case.review.recommend"],
            }],
        }
        policy = {
            "record_type": "soc_agent_policy", "contract_version": "1.0", "tenant_id": tenant,
            "autonomy_policy_digest": digest(autonomy), "bindings": bindings,
        }
        yield {
            "case_id": plan["case_id"], "cases": cases, "participants": participants, "evidence": evidence,
            "policy": policy, "capability": capability, "autonomy": autonomy, "keys": keys,
        }


def fixture_task(fixture, role, inputs, *, actor_role=None, approve=True, model_review=None):
    case_id = fixture["case_id"]
    case = fixture["cases"].inspect(case_id)
    tenant = case["state"]["tenant_id"]
    participant_id = "fixture-" + (actor_role or role) + "-agent"
    directory = fixture["participants"]
    actor = directory.inspect(participant_id)["participant"]
    capability = "case.review.recommend" if role == "response" else "case.read"
    task = {
        "record_type": "soc_agent_task", "contract_version": "1.0", "tenant_id": tenant, "case_id": case_id,
        "case_anchor": case["anchor"], "role": role, "agent_policy_digest": digest(fixture["policy"]),
        "evidence": fixture["evidence"], "inputs": inputs,
    }
    if model_review is not None:
        task.update(contract_version="1.1", model_review=model_review)
    request = {
        "tenant_id": tenant, "case_id": case_id, "case_revision": case["state"]["revision"],
        "request_id": "fixture-" + role + "-request", "capability": capability, "payload_digest": digest(task),
    }

    def sign(key, domain, payload):
        signature = fixture["keys"][key].sign(signing_message(domain, payload))
        return {"key_id": key, "payload": payload, "signature": b64encode(signature).decode("ascii")}

    grant = sign("fixture-authority", CASE_CAPABILITY_DOMAIN, {
        "record_type": "incident_capability_grant", "contract_version": "1.0", "tenant_id": tenant,
        "audience": AUDIENCE, "grant_id": "fixture-" + role + "-grant", "policy_digest": digest(fixture["capability"]),
        "participant_id": participant_id, "participant_revision": actor["revision"],
        "owner_revision": actor["owner_revision"], "kind": "agent", "case_id": case_id,
        "capabilities": [capability], "issued_at": ATTACH_AT, "expires_at": EXPIRES,
    })
    auth = sign("fixture-issuer", CASE_IDENTITY_DOMAIN, {
        "record_type": "incident_identity_assertion", "contract_version": "1.0", "tenant_id": tenant,
        "issuer": ISSUER, "subject": actor["subject"], "kind": "agent", "audience": AUDIENCE,
        "request_digest": digest(request), "grant_digest": digest(grant),
        "issued_at": ATTACH_AT, "expires_at": EXPIRES,
    })
    approval = None
    if role == "response" and approve:
        reviewer = directory.inspect(REVIEWER)["participant"]
        approval = sign("fixture-reviewer", CASE_ACTION_APPROVAL_DOMAIN, {
            "record_type": "incident_action_approval", "contract_version": "1.0", "tenant_id": tenant,
            "approval_id": "fixture-response-approval", "policy_digest": digest(fixture["autonomy"]),
            "request_digest": digest(request), "grant_digest": digest(grant), "reviewer_id": REVIEWER,
            "reviewer_revision": reviewer["revision"], "decision": "approve",
            "issued_at": ATTACH_AT, "expires_at": EXPIRES,
        })
    return task, {"request": request, "auth": auth, "grant": grant, "approval": approval}


def execute_fixture(fixture, task, authorization, at=NOW, **options):
    return run_agent(fixture["cases"], fixture["participants"], fixture["policy"], fixture["capability"],
                     fixture["autonomy"], task, authorization, clock=lambda: at, **options)


def fixture_hunt(graph):
    alert = next(node for node in graph["nodes"] if node["kind"] == "source_alert")
    asset = next(node for node in graph["nodes"] if node["kind"] == "asset")
    tenant = graph["tenant_id"]
    return {
        "hunt_policy": {
            "record_type": "incident_hunt_policy", "contract_version": "1.0",
            "tenant_id": tenant, "policy_id": "fixture-agent-hunt", "max_window_seconds": 120,
            "templates": [{
                "template_id": "fixture-access-review", "source_binding_ids": [alert["source_binding_id"]],
                "predicates": {"outcome": ["denied"]}, "max_results": 10,
            }],
        },
        "hunt_request": {
            "tenant_id": tenant, "case_id": graph["case_id"], "case_anchor": graph["case_anchor"],
            "template_id": "fixture-access-review", "window_start": "2026-12-25T12:00:00Z",
            "window_end": graph["evaluated_at"],
        },
        "telemetry": {
            "record_type": "incident_hunt_telemetry", "contract_version": "1.0",
            "tenant_id": tenant, "graph_id": graph["discovery_graph_id"],
            "records": [{
                "record_id": "fixture-audit-record", "source_binding_id": alert["source_binding_id"],
                "asset_id": asset["asset_id"], "observed_at": alert["observed_at"],
                "evidence_digest": alert["evidence_digest"], "attributes": {"outcome": "denied"},
            }],
        },
    }


def fixture_playbook(fixture):
    case = fixture["cases"].inspect(fixture["case_id"])
    tenant = case["state"]["tenant_id"]
    playbook = {
        "record_type": "incident_review_playbook", "contract_version": "1.0",
        "tenant_id": tenant, "playbook_id": "fixture-review-response", "version": "1.0.0",
        "steps": [{
            "step_id": "review-change", "action": "prepare_change_review",
            "depends_on": [], "requires_node_kinds": ["source_alert"],
        }],
    }
    return {
        "playbook_policy": {
            "record_type": "incident_playbook_policy", "contract_version": "1.0",
            "tenant_id": tenant, "policy_id": "fixture-agent-playbook", "approved_playbooks": [digest(playbook)],
        },
        "playbook": playbook,
        "initial": {
            "record_type": "incident_playbook_simulation_state", "contract_version": "1.0",
            "tenant_id": tenant, "case_id": fixture["case_id"], "case_anchor": case["anchor"], "markers": [],
        },
    }


def run_demo():
    with synthetic_agent_case() as fixture:
        before = fixture["cases"].inspect(fixture["case_id"])

        def run(role, inputs):
            return execute_fixture(fixture, *fixture_task(fixture, role, inputs))

        first_pass = {role: run(role, {}) for role in ("triage", "investigation")}
        hunting = run("hunting", fixture_hunt(first_pass["investigation"]["result"]))
        inputs = fixture_playbook(fixture)
        response = run("response", inputs)
        simulation = response["result"]
        recovery = run("recovery", inputs | {
            "simulation": simulation, "applied_state": simulation["after"], "observed_state": inputs["initial"],
        })
        return {
            "record_type": "soc_agent_fixture_demo", "contract_version": "1.0", "case_id": fixture["case_id"],
            "agents": first_pass | {"hunting": hunting, "response": response, "recovery": recovery},
            "case_unchanged": before == fixture["cases"].inspect(fixture["case_id"]),
            "live_authorization": False,
        }


def run_ai_demo(model, chat):
    with synthetic_agent_case() as fixture:
        cases, case_id = fixture["cases"], fixture["case_id"]
        before = cases.inspect(case_id)["anchor"]
        model_policy = {
            "record_type": "soc_model_policy", "contract_version": "1.0",
            "tenant_id": cases.tenant_id, "policy_id": "fixture-local-ai", "routes": [{
                "route_id": "fixture-ollama", "provider": "ollama", "model": model, "region": "local",
                "tasks": list(MODEL_TASKS.values()), "classifications": ["internal"], "priority": 0,
                "exposure": "local", "retention": "none",
            }],
        }
        binding = {"policy_digest": digest(model_policy), "classification": "internal", "region": "local"}
        results = {}
        for role in MODEL_TASKS:
            task, authorization = fixture_task(fixture, role, {}, model_review=binding)
            results[role] = execute_fixture(fixture, task, authorization, model_policy=model_policy, model_chat=chat)
        return {
            "record_type": "synthetic_soc_ai_walkthrough", "agents": results,
            "case_unchanged": cases.inspect(case_id)["anchor"] == before,
        }
