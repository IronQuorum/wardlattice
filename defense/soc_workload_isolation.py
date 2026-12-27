"""Check a scoped workload and independently signed isolation evidence."""
import re

from defense.discovery import require
from defense.engine import digest, timestamp
from defense.inventory_adapters import exact, identifier
from defense.signed_approval import WORKLOAD_ISOLATION_DOMAIN, _signature

LIMITS = {"cpu_millicores": 1000, "memory_mib": 512, "timeout_seconds": 60}
CONTROLS = {"network_egress": "deny", "filesystem": "read_only", "privileged": False,
            "host_namespace": False, "credential_mounts": False, "runtime_identity_issuance": False}


def assess_isolation(participants, cases, policy, request, signed, at):
    tenant = participants.tenant_id
    require(tenant == cases.tenant_id, "workload_tenant_scope_mismatch")
    exact(policy, "record_type contract_version tenant_id policy_id attestor_id key_id public_key limits",
          "invalid_workload_policy")
    require(policy["record_type"] == "soc_workload_policy" and policy["contract_version"] == "1.0"
            and policy["tenant_id"] == tenant, "workload_policy_scope_mismatch")
    for field in ("policy_id", "attestor_id", "key_id"):
        identifier(policy[field])
    exact(policy["limits"], "cpu_millicores memory_mib timeout_seconds", "invalid_workload_limits")
    require(all(type(limit) is int and 1 <= limit <= LIMITS[metric]
                for metric, limit in policy["limits"].items()), "workload_policy_limit_exceeded")
    exact(request, "tenant_id case_id case_anchor agent_id workload_id image_digest", "invalid_workload_request")
    require(request["tenant_id"] == tenant, "workload_tenant_scope_mismatch")
    for field in ("case_id", "agent_id", "workload_id"):
        identifier(request[field])
    image = request["image_digest"]
    require(isinstance(image, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", image), "workload_image_not_pinned")
    case = cases.inspect(request["case_id"])
    require(case["anchor"] == request["case_anchor"], "workload_case_anchor_mismatch")
    view = participants.inspect(request["agent_id"])
    agent = view["participant"]
    require(view["effective_status"] == "active" and agent["kind"] == "agent"
            and policy["attestor_id"] not in (request["agent_id"], agent["owner_id"]), "workload_agent_or_attestor_invalid")
    exact(signed, "key_id payload signature", "invalid_workload_isolation_envelope")
    require(signed["key_id"] == policy["key_id"], "workload_isolation_attestor_unknown")
    evidence = signed["payload"]
    exact(evidence, "record_type contract_version tenant_id attestor_id policy_digest request_digest agent_revision "
          "owner_revision controls limits issued_at expires_at", "invalid_workload_isolation_evidence")
    _signature(policy["public_key"], WORKLOAD_ISOLATION_DOMAIN, evidence, signed["signature"])
    require(evidence["record_type"] == "soc_workload_isolation_evidence" and evidence["contract_version"] == "1.0"
            and evidence["tenant_id"] == tenant and evidence["attestor_id"] == policy["attestor_id"]
            and evidence["policy_digest"] == digest(policy) and evidence["request_digest"] == digest(request)
            and type(evidence["agent_revision"]) is int and evidence["agent_revision"] == agent["revision"]
            and type(evidence["owner_revision"]) is int and evidence["owner_revision"] == agent["owner_revision"],
            "workload_isolation_evidence_binding_mismatch")
    issued, expires, now = map(timestamp, (evidence["issued_at"], evidence["expires_at"], at))
    require(max(timestamp(agent["at"]), timestamp(case["state"]["updated_at"])) <= issued <= now < expires
            and (expires - issued).total_seconds() <= 300, "workload_isolation_evidence_expired")
    require(digest(evidence["controls"]) == digest(CONTROLS), "workload_isolation_controls_not_met")
    exact(evidence["limits"], "cpu_millicores memory_mib timeout_seconds", "invalid_workload_limits")
    require(all(type(limit) is int and 1 <= limit <= policy["limits"][metric]
                for metric, limit in evidence["limits"].items()), "workload_resource_limit_exceeded")
    result = {"record_type": "soc_workload_isolation_review", "contract_version": "1.0", "tenant_id": tenant,
              "case_id": request["case_id"], "case_anchor": case["anchor"], "workload_id": request["workload_id"],
              "image_digest": image, "agent_id": request["agent_id"], "evidence_digest": digest(signed),
              "decision": "isolation_evidence_verified", "live_authorization": False}
    return {**result, "review_digest": digest(result)}
