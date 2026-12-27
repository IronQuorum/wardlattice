"""Build reviewed post-incident candidates without editing deployed models."""
import re

from defense.discovery import require
from defense.engine import digest, timestamp
from defense.inventory_adapters import exact, identifier, sequence
from defense.signed_approval import POST_INCIDENT_REVIEW_DOMAIN, _bytes, _signature

TOPICS = {"review_threat_hypothesis", "review_detection_mapping", "review_baseline_holdout",
          "review_case_process"}


def _reviewer(policy, tenant, key_id):
    exact(policy, "record_type contract_version tenant_id policy_id max_review_seconds reviewers",
          "invalid_post_incident_policy")
    require(policy["record_type"] == "post_incident_policy" and policy["contract_version"] == "1.0"
            and policy["tenant_id"] == tenant, "post_incident_policy_scope_mismatch")
    identifier(policy["policy_id"])
    require(type(policy["max_review_seconds"]) is int and 1 <= policy["max_review_seconds"] <= 3600,
            "invalid_post_incident_approval_window")
    sequence(policy["reviewers"], 16, "post_incident_reviewer_limit")
    authorities, public_keys = {}, set()
    for entry in policy["reviewers"]:
        exact(entry, "key_id reviewer_id public_key topics", "invalid_post_incident_reviewer")
        kid = identifier(entry["key_id"])
        identifier(entry["reviewer_id"])
        raw = _bytes(entry["public_key"], 32)
        require(kid not in authorities and raw not in public_keys, "duplicate_post_incident_reviewer_key")
        sequence(entry["topics"], len(TOPICS), "post_incident_topic_limit")
        require(all(isinstance(topic, str) and topic in TOPICS for topic in entry["topics"])
                and len(set(entry["topics"])) == len(entry["topics"]), "invalid_post_incident_topics")
        authorities[kid] = entry
        public_keys.add(raw)
    require(identifier(key_id) in authorities, "post_incident_reviewer_key_unknown")
    return authorities[key_id]


def _archive(graph, case, now):
    require(isinstance(graph, dict) and graph.get("record_type") == "incident_evidence_graph"
            and graph.get("contract_version") == "1.0" and graph.get("tenant_id") == case["state"]["tenant_id"]
            and graph.get("case_id") == case["state"]["case_id"], "post_incident_evidence_scope_mismatch")
    sequence(graph.get("nodes"), 8192, "post_incident_evidence_node_limit")
    sequence(graph.get("edges"), 16384, "post_incident_evidence_edge_limit")
    sequence(graph.get("timeline"), 4352, "post_incident_evidence_timeline_limit")
    payload = {k: v for k, v in graph.items() if k != "evidence_graph_digest"}
    require(graph.get("evidence_graph_digest") == digest(payload), "post_incident_evidence_digest_mismatch")
    revision = graph.get("case_revision")
    require(type(revision) is int and 1 <= revision <= len(case["history"]),
            "post_incident_evidence_revision_mismatch")
    event = case["history"][revision - 1]
    require(graph.get("case_anchor") == event["event_digest"]
            and timestamp(event["request"]["at"]) <= timestamp(graph["evaluated_at"]) <= now,
            "post_incident_evidence_anchor_mismatch")
    return {node["scenario_id"] for node in graph["nodes"]
            if node.get("kind") == "hypothesis" and isinstance(node.get("scenario_id"), str)
            and re.fullmatch(r"threat-[0-9a-f]{64}", node["scenario_id"])}


def review(cases, participants, case_id, policy, evidence_graph, signed, at):
    """Verify independent review and return only advisory improvement candidates."""
    require(cases.tenant_id == participants.tenant_id, "post_incident_scope_mismatch")
    tenant = cases.tenant_id
    case = cases.inspect(case_id)
    now = timestamp(at)
    require(case["state"]["status"] == "closed" and timestamp(case["state"]["updated_at"]) <= now,
            "post_incident_case_not_closed")
    hypotheses = _archive(evidence_graph, case, now)
    exact(signed, "key_id payload signature", "invalid_post_incident_review_envelope")
    key = _reviewer(policy, tenant, signed["key_id"])
    claim = signed["payload"]
    exact(claim, "record_type contract_version tenant_id review_id policy_digest case_id case_anchor "
          "evidence_graph_digest disposition_digest reviewer_id reviewer_revision topics issued_at expires_at",
          "invalid_post_incident_review")
    _signature(key["public_key"], POST_INCIDENT_REVIEW_DOMAIN, claim, signed["signature"])
    require(claim["record_type"] == "post_incident_review" and claim["contract_version"] == "1.0"
            and claim["tenant_id"] == tenant and claim["case_id"] == case_id
            and claim["case_anchor"] == case["anchor"] and claim["policy_digest"] == digest(policy)
            and claim["evidence_graph_digest"] == evidence_graph["evidence_graph_digest"],
            "post_incident_review_binding_mismatch")
    review_id = identifier(claim["review_id"])
    resolution = next(event for event in reversed(case["history"]) if event["kind"] == "transition"
                      and event["request"]["status"] == "resolved")
    require(any(ref["kind"] == "disposition" and ref["digest"] == claim["disposition_digest"]
                for ref in resolution["request"]["evidence"]), "post_incident_disposition_mismatch")
    reviewer_id = identifier(claim["reviewer_id"])
    actors = {event["request"]["actor_id"] for event in case["history"]}
    actors.update(event["request"][field] for event in case["history"] if event["kind"] == "handoff"
                  for field in ("sender_id", "recipient_id"))
    assignees = set(case["state"].get("assignment", {}).values())
    require(reviewer_id == key["reviewer_id"] and reviewer_id not in (actors | assignees),
            "post_incident_reviewer_not_independent")
    person = participants.inspect(reviewer_id)
    actor = person["participant"]
    require(person["effective_status"] == "active" and actor["kind"] == "human"
            and type(claim["reviewer_revision"]) is int and actor["revision"] == claim["reviewer_revision"],
            "post_incident_reviewer_inactive")
    issued, expires = map(timestamp, (claim["issued_at"], claim["expires_at"]))
    require(max(timestamp(case["state"]["updated_at"]), timestamp(actor["at"])) <= issued <= now < expires
            and (expires - issued).total_seconds() <= policy["max_review_seconds"], "post_incident_review_expired")

    sequence(claim["topics"], 32, "post_incident_topic_limit")
    candidates, seen = [], set()
    for item in claim["topics"]:
        exact(item, "topic scenario_id", "invalid_post_incident_topic")
        topic = identifier(item["topic"])
        require(topic in key["topics"], "post_incident_topic_not_authorized")
        scenario = item["scenario_id"]
        if topic == "review_threat_hypothesis":
            require(isinstance(scenario, str) and scenario in hypotheses, "post_incident_hypothesis_outside_scope")
        else:
            require(scenario is None, "post_incident_topic_scope_mismatch")
        require((topic, scenario) not in seen, "duplicate_post_incident_topic")
        seen.add((topic, scenario))
        candidates.append({"candidate_id": digest([digest(signed), topic, scenario]), "topic": topic,
                           "scenario_id": scenario, "requires_separate_review": True,
                           "training_eligible": False, "automatic_update": False})

    result = {"record_type": "post_incident_learning_candidates", "contract_version": "1.0",
              "tenant_id": tenant, "case_id": case_id, "case_anchor": case["anchor"],
              "review_id": review_id, "review_digest": digest(signed),
              "evidence_graph_digest": claim["evidence_graph_digest"],
              "candidates": candidates, "live_authorization": False}
    return {**result, "report_digest": digest(result)}
