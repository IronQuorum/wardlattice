"""Translate bounded offline API, MCP and A2A case review envelopes."""
from defense.discovery import require
from defense.engine import digest
from defense.incident_autonomy import decide
from defense.inventory_adapters import exact, identifier

METHODS = {"mcp": "tools/call", "a2a": "message/send"}
OPERATION = "review_case_scope"


def _input(protocol, envelope):
    if protocol == "api":
        exact(envelope, "operation input", "invalid_soc_api_envelope")
        require(envelope["operation"] == OPERATION, "soc_interop_operation_denied")
        return None, envelope["input"]
    require(protocol in METHODS, "unsupported_soc_interop_protocol")
    exact(envelope, "jsonrpc id method params", "invalid_soc_rpc_envelope")
    correlation = identifier(envelope["id"])
    require(envelope["jsonrpc"] == "2.0" and envelope["method"] == METHODS[protocol],
            "soc_interop_method_denied")
    params = envelope["params"]
    if protocol == "mcp":
        exact(params, "name arguments", "invalid_soc_mcp_call")
        require(params["name"] == OPERATION, "soc_interop_operation_denied")
        return correlation, params["arguments"]
    exact(params, "message", "invalid_soc_a2a_call")
    msg = params["message"]
    exact(msg, "kind role messageId parts", "invalid_soc_a2a_message")
    identifier(msg["messageId"])
    require(msg["kind"] == "message" and msg["role"] == "user" and isinstance(msg["parts"], list)
            and len(msg["parts"]) == 1, "invalid_soc_a2a_message")
    part = msg["parts"][0]
    exact(part, "kind data", "invalid_soc_a2a_part")
    require(part["kind"] == "data", "invalid_soc_a2a_part")
    exact(part["data"], "operation input", "invalid_soc_a2a_input")
    require(part["data"]["operation"] == OPERATION, "soc_interop_operation_denied")
    return correlation, part["data"]["input"]


def review_envelope(protocol, envelope, participants, cases, capability_policy, autonomy_policy, at):
    rid, inputs = _input(protocol, envelope)
    exact(inputs, "request auth grant approval", "invalid_soc_interop_input")
    request = inputs["request"]
    require(isinstance(request, dict) and request.get("capability") in ("case.read", "case.review.recommend"),
            "soc_interop_requires_read_scope")
    result = decide(participants, cases, capability_policy, autonomy_policy, request, inputs["auth"],
                    inputs["grant"], at, inputs["approval"])
    safe = {key: result[key] for key in ("decision", "capability", "decision_digest", "live_authorization")}
    if protocol == "api":
        return {"operation": OPERATION, "result": safe}
    if protocol == "mcp":
        return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": safe["decision"]}],
                                                     "structuredContent": safe}}
    return {"jsonrpc": "2.0", "id": rid, "result": {
        "kind": "message", "role": "agent", "messageId": "message-" + digest([rid, safe]),
        "parts": [{"kind": "data", "data": safe}]}}
