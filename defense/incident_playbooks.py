"""Versioned, reversible dry-run playbooks for local case review artifacts."""
from copy import deepcopy
import re

from defense.discovery import require
from defense.engine import digest
from defense.incident_evidence_graph import evidence_graph
from defense.inventory_adapters import exact, identifier, sequence

ACTIONS = {"prepare_evidence_review", "prepare_owner_handoff", "prepare_change_review"}
REQUIREMENTS = {"case", "asset", "application", "source_alert", "case_event", "hypothesis"}
MAX_STEPS = 64
MAX_MARKERS = 256
VERSION = re.compile(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", re.ASCII)


def _version(value):
    require(isinstance(value, str) and len(value) <= 24 and VERSION.fullmatch(value),
            "invalid_incident_playbook_version")


def _template(playbook, policy, tenant):
    exact(policy, "record_type contract_version tenant_id policy_id approved_playbooks",
          "invalid_incident_playbook_policy")
    require(policy["record_type"] == "incident_playbook_policy" and policy["contract_version"] == "1.0"
            and policy["tenant_id"] == tenant, "incident_playbook_policy_scope_mismatch")
    identifier(policy["policy_id"])
    sequence(policy["approved_playbooks"], 128, "incident_playbook_policy_limit")
    require(policy["approved_playbooks"] and all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value)
                for value in policy["approved_playbooks"])
            and len(set(policy["approved_playbooks"])) == len(policy["approved_playbooks"]),
            "invalid_incident_playbook_digest_allowlist")
    exact(playbook, "record_type contract_version tenant_id playbook_id version steps", "invalid_incident_playbook")
    require(playbook["record_type"] == "incident_review_playbook" and playbook["contract_version"] == "1.0"
            and playbook["tenant_id"] == tenant and digest(playbook) in policy["approved_playbooks"],
            "incident_playbook_not_approved")
    identifier(playbook["playbook_id"])
    _version(playbook["version"])
    sequence(playbook["steps"], MAX_STEPS, "incident_playbook_step_limit")
    accepted = set()
    for step in playbook["steps"]:
        exact(step, "step_id action depends_on requires_node_kinds", "invalid_incident_playbook_step")
        sid = identifier(step["step_id"])
        require(sid not in accepted and isinstance(step["action"], str) and step["action"] in ACTIONS,
                "invalid_incident_playbook_step")
        sequence(step["depends_on"], MAX_STEPS, "incident_playbook_dependency_limit")
        deps = {identifier(dep) for dep in step["depends_on"]}
        require(deps <= accepted and len(deps) == len(step["depends_on"]), "incident_playbook_invalid_dependency")
        sequence(step["requires_node_kinds"], len(REQUIREMENTS), "incident_playbook_requirement_limit")
        required = {identifier(kind) for kind in step["requires_node_kinds"]}
        require(required <= REQUIREMENTS and len(required) == len(step["requires_node_kinds"]),
                "incident_playbook_invalid_requirement")
        accepted.add(sid)
    require(accepted, "empty_incident_playbook")


def _checked_state(state, graph):
    exact(state, "record_type contract_version tenant_id case_id case_anchor markers", "invalid_playbook_simulation_state")
    require(state["record_type"] == "incident_playbook_simulation_state" and state["contract_version"] == "1.0"
            and all(state[k] == graph[k] for k in ("tenant_id", "case_id", "case_anchor")),
            "incident_playbook_state_scope_mismatch")
    sequence(state["markers"], MAX_MARKERS, "incident_playbook_marker_limit")
    ids = set()
    for marker in state["markers"]:
        exact(marker, "marker_id playbook_id version step_id action evidence_graph_digest", "invalid_playbook_marker")
        mid = identifier(marker["marker_id"])
        identifier(marker["playbook_id"])
        identifier(marker["step_id"])
        _version(marker["version"])
        require(isinstance(marker["action"], str) and marker["action"] in ACTIONS
                and isinstance(marker["evidence_graph_digest"], str)
                and re.fullmatch(r"[0-9a-f]{64}", marker["evidence_graph_digest"]), "invalid_playbook_marker")
        require(mid not in ids, "duplicate_incident_playbook_marker")
        ids.add(mid)
    return ids


def _simulate(graph, policy, playbook, initial):
    tenant = graph["tenant_id"]
    _template(playbook, policy, tenant)
    case = next(node for node in graph["nodes"] if node["kind"] == "case")
    require(case["status"] in ("open", "triaged", "investigating"), "incident_playbook_case_not_active")
    seen = _checked_state(initial, graph)
    state = deepcopy(initial)
    available = {node["kind"] for node in graph["nodes"]}
    succeeded, dispositions = set(), []
    schedule = []
    for step in playbook["steps"]:
        sid = step["step_id"]
        missing = sorted(set(step["requires_node_kinds"]) - available)
        blocked = sorted(set(step["depends_on"]) - succeeded)
        if missing or blocked:
            dispositions.append({"step_id": sid, "action": step["action"], "status": "blocked",
                                 "missing_evidence_kinds": missing, "blocked_dependencies": blocked})
            continue
        marker_id = "review-" + digest(["incident-playbook-marker-v1", digest(playbook),
                                       graph["evidence_graph_digest"], sid])
        require(marker_id not in seen and len(seen) < MAX_MARKERS, "incident_playbook_marker_conflict_or_limit")
        seen.add(marker_id)
        marker = {"marker_id": marker_id, "playbook_id": playbook["playbook_id"], "version": playbook["version"],
                  "step_id": sid, "action": step["action"], "evidence_graph_digest": graph["evidence_graph_digest"]}
        state["markers"].append(marker)
        schedule.append(marker_id)
        succeeded.add(sid)
        dispositions.append({"step_id": sid, "action": step["action"], "status": "simulated", "marker_id": marker_id})
    result = {"record_type": "incident_playbook_dry_run", "contract_version": "1.0", "mode": "simulation",
              "tenant_id": tenant, "case_id": graph["case_id"], "case_anchor": graph["case_anchor"],
              "evidence_graph_digest": graph["evidence_graph_digest"], "policy_digest": digest(policy),
              "playbook_digest": digest(playbook), "before_digest": digest(initial), "after_digest": digest(state),
              "steps": dispositions, "rollback_marker_ids": list(reversed(schedule)), "after": state,
              "live_authorization": False}
    return {**result, "simulation_digest": digest(result)}


def dry_run(cases, case_id, review_inputs, policy, playbook, initial):
    graph = evidence_graph(cases, case_id, *review_inputs)
    return _simulate(graph, policy, playbook, initial)


def rollback(cases, case_id, review_inputs, policy, playbook, initial, receipt, current):
    """Recompute the dry run and verify an exact readback before reversing its markers."""
    graph = evidence_graph(cases, case_id, *review_inputs)
    expected = _simulate(graph, policy, playbook, initial)
    _checked_state(current, graph)
    require(digest(receipt) == digest(expected) and digest(current) == expected["after_digest"],
            "incident_playbook_rollback_binding_mismatch")
    removed = expected["rollback_marker_ids"]
    state = {**current, "markers": [marker for marker in current["markers"] if marker["marker_id"] not in set(removed)]}
    require(state == initial, "incident_playbook_rollback_readback_mismatch")
    result = {"record_type": "incident_playbook_rollback", "contract_version": "1.0", "mode": "simulation",
              "case_id": case_id, "case_anchor": graph["case_anchor"], "simulation_digest": expected["simulation_digest"],
              "removed_marker_ids": removed, "after": state, "live_authorization": False}
    return {**result, "rollback_digest": digest(result)}
