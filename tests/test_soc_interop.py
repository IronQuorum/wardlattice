import unittest
from unittest.mock import patch

from defense.engine import ContractError
from defense.soc_interop import review_envelope


class SocInteropTests(unittest.TestCase):
    def envelopes(self, capability="case.read"):
        payload = {"request": {"capability": capability}, "auth": {}, "grant": {}, "approval": None}
        api = {"operation": "review_case_scope", "input": payload}
        rpc = {"jsonrpc": "2.0", "id": "request-1"}
        mcp = {**rpc, "method": "tools/call", "params": {"name": "review_case_scope", "arguments": payload}}
        a2a = {**rpc, "method": "message/send", "params": {"message": {
            "kind": "message", "role": "user", "messageId": "message-1",
            "parts": [{"kind": "data", "data": api}]}}}
        return api, mcp, a2a

    def test_formats_preserve_the_same_redacted_review(self):
        result = {"decision": "scope_review_allowed", "capability": "case.read",
                  "decision_digest": "a" * 64, "live_authorization": False, "tenant_id": "private"}
        with patch("defense.soc_interop.decide", return_value=result) as verify:
            api, mcp, a2a = [review_envelope(proto, message, None, None, {}, {}, "now")
                             for proto, message in zip(("api", "mcp", "a2a"), self.envelopes())]
            self.assertEqual(verify.call_count, 3)
        self.assertEqual(api["result"], mcp["result"]["structuredContent"])
        self.assertEqual(api["result"], a2a["result"]["parts"][0]["data"])
        self.assertNotIn("tenant_id", api["result"])

    def test_rejects_mutating_scope_unknown_tool_and_wrong_message_role(self):
        with patch("defense.soc_interop.decide") as verify:
            for proto, envelope in zip(("api", "mcp", "a2a"), self.envelopes("case.transition")):
                with self.assertRaisesRegex(ContractError, "read_scope"):
                    review_envelope(proto, envelope, None, None, {}, {}, "now")
            _, mcp, a2a = self.envelopes()
            mcp["params"]["name"] = "unlisted-tool"
            a2a["params"]["message"]["role"] = "agent"
            for proto, envelope in (("mcp", mcp), ("a2a", a2a)):
                with self.assertRaises(ContractError):
                    review_envelope(proto, envelope, None, None, {}, {}, "now")
            verify.assert_not_called()
