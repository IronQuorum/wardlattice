"""Route and verify tenant-separated, delegated offline incident reads."""
from pathlib import Path
import re

from defense.discovery import require
from defense.engine import digest, load_json, timestamp
from defense.incident_autonomy import decide
from defense.incident_cases import IncidentCases
from defense.incident_participants import ParticipantRegistry
from defense.inventory_adapters import exact, identifier, sequence
from defense.signed_approval import TENANT_DELEGATION_DOMAIN, _bytes, _signature

READ_CAPABILITIES = {"case.read", "case.review.recommend"}
FILES = ("case_store", "participant_store", "capability_policy", "autonomy_policy")


def _route_files(root, manifest, tenant):
    exact(manifest, "record_type contract_version mode policy_id routes", "invalid_tenant_route_manifest")
    require(manifest["record_type"] == "incident_tenant_routes" and manifest["contract_version"] == "1.0"
            and manifest["mode"] == "offline", "invalid_tenant_route_manifest")
    identifier(manifest["policy_id"])
    root = Path(root).resolve(strict=True)
    require(root.is_dir(), "invalid_tenant_store_root")
    sequence(manifest["routes"], 128, "tenant_route_limit")
    routes, seen_paths, seen_locations, all_keys = {}, set(), set(), set()
    selected_paths, selected_keys = {}, {}
    for route in manifest["routes"]:
        exact(route, "tenant_id case_store participant_store capability_policy autonomy_policy delegation_keys",
              "invalid_tenant_route")
        tid = identifier(route["tenant_id"])
        require(tid not in routes, "duplicate_tenant_route")
        routes[tid] = route
        paths = {}
        for role in FILES:
            name = route[role]
            require(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name)
                    and name not in seen_paths, "tenant_route_file_conflict")
            seen_paths.add(name)
            path = root / name
            require(not path.is_symlink() and path.is_file(), "tenant_route_file_unavailable")
            info = path.stat()
            location = (info.st_dev, info.st_ino)
            require(location not in seen_locations, "tenant_route_file_alias")
            seen_locations.add(location)
            paths[role] = path
        keys = {}
        sequence(route["delegation_keys"], 16, "tenant_delegation_key_limit")
        for entry in route["delegation_keys"]:
            exact(entry, "key_id issuer_participant_id public_key", "invalid_tenant_delegation_key")
            kid = identifier(entry["key_id"])
            identifier(entry["issuer_participant_id"])
            raw = _bytes(entry["public_key"], 32)
            require(kid not in keys and raw not in all_keys, "tenant_delegation_key_reused")
            keys[kid] = entry
            all_keys.add(raw)
        if tid == tenant:
            selected_paths, selected_keys = paths, keys
    require(tenant in routes, "tenant_route_not_configured")
    return selected_paths, selected_keys, digest(routes[tenant])


def delegated_review(root, manifest, request, auth, grant, delegation, at, approval=None):
    """Check a short-lived read delegation for one exact tenant and local case."""
    require(isinstance(request, dict), "invalid_tenant_delegation_request")
    tenant = identifier(request.get("tenant_id"))
    case_id = identifier(request.get("case_id"))
    action = request.get("capability")
    require(isinstance(action, str) and action in READ_CAPABILITIES, "tenant_delegation_read_only")
    files, keys, route_digest = _route_files(root, manifest, tenant)
    exact(delegation, "key_id payload signature", "invalid_tenant_delegation_envelope")
    key = keys.get(identifier(delegation["key_id"]))
    require(key is not None, "tenant_delegation_key_unknown")
    claim = delegation["payload"]
    exact(claim, "record_type contract_version tenant_id delegation_id route_digest participant_id "
          "participant_revision case_id case_revision capability request_digest grant_digest "
          "autonomy_policy_digest issued_at expires_at", "invalid_tenant_delegation")
    _signature(key["public_key"], TENANT_DELEGATION_DOMAIN, claim, delegation["signature"])
    require(claim["record_type"] == "incident_read_delegation" and claim["contract_version"] == "1.0"
            and claim["tenant_id"] == tenant and claim["case_id"] == case_id and claim["capability"] == action
            and claim["route_digest"] == route_digest and claim["request_digest"] == digest(request)
            and claim["grant_digest"] == digest(grant) and type(claim["case_revision"]) is int
            and claim["case_revision"] == request.get("case_revision"), "tenant_delegation_binding_mismatch")
    identifier(claim["delegation_id"])
    issued, expires, now = map(timestamp, (claim["issued_at"], claim["expires_at"], at))
    require(issued <= now < expires and (expires - issued).total_seconds() <= 300, "tenant_delegation_expired")
    participants = ParticipantRegistry(files["participant_store"], tenant)
    cases = IncidentCases(files["case_store"], tenant)
    capability_policy = load_json(files["capability_policy"])
    autonomy_policy = load_json(files["autonomy_policy"])
    require(claim["autonomy_policy_digest"] == digest(autonomy_policy), "tenant_delegation_policy_changed")
    raw = _bytes(key["public_key"], 32)
    for config, field in ((capability_policy, "identity_keys"), (capability_policy, "capability_keys"),
                          (autonomy_policy, "reviewer_keys")):
        require(all(entry["key_id"] != key["key_id"] and _bytes(entry["public_key"], 32) != raw
                    for entry in config[field]), "tenant_delegation_key_not_independent")
    result = decide(participants, cases, capability_policy, autonomy_policy, request, auth, grant, at, approval)
    require(result["decision"] in ("scope_review_allowed", "approved_local_review")
            and result["participant_id"] == claim["participant_id"], "tenant_delegation_actor_or_review_denied")
    subject = participants.inspect(result["participant_id"])
    issuer = participants.inspect(key["issuer_participant_id"])
    require(issuer["effective_status"] == "active" and issuer["participant"]["kind"] == "human"
            and key["issuer_participant_id"] not in (result["participant_id"], subject["participant"]["owner_id"])
            and timestamp(issuer["participant"]["at"]) <= issued, "tenant_delegation_issuer_not_independent")
    require(subject["effective_status"] == "active" and type(claim["participant_revision"]) is int
            and subject["participant"]["revision"] == claim["participant_revision"], "tenant_delegation_participant_changed")
    case = cases.inspect(case_id)["state"]
    require(case["revision"] == claim["case_revision"], "tenant_delegation_case_changed")
    receipt = {"record_type": "incident_delegated_review", "contract_version": "1.0", "mode": "offline",
               "tenant_id": tenant, "case_id": case_id, "case_revision": case["revision"],
               "case_status": case["status"], "participant_id": result["participant_id"], "capability": action,
               "route_digest": route_digest, "delegation_digest": digest(delegation),
               "autonomy_decision_digest": result["decision_digest"], "live_authorization": False}
    return {**receipt, "review_digest": digest(receipt)}
