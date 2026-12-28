from contextlib import redirect_stdout
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, HTTPServer
from io import StringIO
import json
from threading import Thread
import unittest
from unittest.mock import Mock

from defense.engine import ContractError, digest
from defense.soc_agent_model import _sections
from defense.soc_agents import run_agent
from scripts.run_soc_agent import main
from scripts.run_synthetic_soc_agents import EXPIRES, NOW, execute_fixture, fixture_task, synthetic_agent_case


def _inspect(section, name="inspect_case_evidence"):
    return {"role": "assistant", "content": "", "tool_calls": [
        {"function": {"name": name, "arguments": {"section": section}}},
    ]}


def _draft(section):
    return {"role": "assistant", "content": json.dumps({"findings": [{
        "kind": "observation", "text": "Review the scoped evidence.", "evidence_sections": [section],
    }]})}


def _policy(tenant):
    return {
        "record_type": "soc_model_policy", "contract_version": "1.0", "tenant_id": tenant,
        "policy_id": "test-ai", "routes": [{
            "route_id": "test-ollama", "provider": "ollama", "model": "test-model", "region": "local",
            "tasks": ["summarize_triage"], "classifications": ["internal"], "priority": 0,
            "exposure": "local", "retention": "none",
        }],
    }


def _signed_task(fixture, policy):
    return fixture_task(fixture, "triage", {}, model_review={
        "policy_digest": digest(policy), "region": "local", "classification": "internal",
    })


class SocAgentModelTests(unittest.TestCase):
    def test_cli_runs_both_roles_across_the_local_model_protocol(self):
        requests = []

        class ModelHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                requests.append((self.path, payload))
                latest = payload["messages"][-1]
                if latest["role"] == "tool":
                    message = _draft(json.loads(latest["content"])["section"])
                else:
                    choices = payload["tools"][0]["function"]["parameters"]["properties"]["section"]["enum"]
                    message = _inspect("alerts" if "alerts" in choices else "timeline")
                response = json.dumps({"done": True, "done_reason": "stop", "message": message}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(response)))
                self.end_headers()
                self.wfile.write(response)

            def log_message(self, *_args):
                pass

        stdout = StringIO()
        with HTTPServer(("127.0.0.1", 0), ModelHandler) as server:
            worker = Thread(target=server.serve_forever)
            worker.start()
            try:
                with redirect_stdout(stdout):
                    code = main(["ai-demo", "--model", "test-model", "--ollama-port", str(server.server_port)])
            finally:
                server.shutdown()
                worker.join()

        self.assertEqual(code, 0)
        result = json.loads(stdout.getvalue())
        self.assertTrue(result["case_unchanged"])
        self.assertEqual([path for path, _ in requests], ["/api/chat"] * 4)
        for role, section, call in (("triage", "alerts", 1), ("investigation", "timeline", 3)):
            agent = result["agents"][role]
            self.assertFalse(agent["live_authorization"])
            self.assertEqual(agent["contract_version"], "1.1")
            model = agent["model_review"]
            projection = json.loads(requests[call][1]["messages"][-1]["content"])["evidence"]
            self.assertEqual(model["inspected_sections"], {section: digest(projection)})
            self.assertEqual(model["findings"][0]["evidence_sections"], [section])
            self.assertEqual(agent["result_digest"], digest({
                key: value for key, value in agent.items() if key != "result_digest"
            }))

    def test_legacy_task_tampered_binding_and_remote_route_never_call_model(self):
        with synthetic_agent_case() as fixture:
            policy = _policy(fixture["cases"].tenant_id)
            task, auth = _signed_task(fixture, policy)
            changed = deepcopy(task)
            changed["model_review"]["classification"] = "restricted"
            remote = deepcopy(policy)
            remote["routes"][0]["exposure"] = "remote"
            attempts = [
                (*fixture_task(fixture, "triage", {}), policy, "soc_agent_model_configuration_mismatch"),
                (changed, auth, policy, "soc_agent_request_binding_mismatch"),
                (task, auth, remote, "soc_agent_model_policy_digest_mismatch"),
                (*_signed_task(fixture, remote), remote, "soc_agent_model_route_unavailable"),
            ]
            chat = Mock()
            for attempt, authorization, model_policy, reason in attempts:
                with self.subTest(reason=reason), self.assertRaisesRegex(ContractError, reason):
                    execute_fixture(fixture, attempt, authorization, model_policy=model_policy, model_chat=chat)
            chat.assert_not_called()

    def test_evidence_projection_omits_unreviewed_report_fields(self):
        sections = _sections("investigation", {
            "timeline": [{"kind": "case_journal", "node_id": "case-1", "extra": "not approved"}],
            "edges": [{"from_node_id": "case-1", "to_node_id": "case-2", "extra": "not approved"}],
            "nodes": [{"node_id": "case-1", "kind": "case_event", "event_kind": "create",
                       "actor_id": "analyst", "extra": "not approved"}],
        })
        self.assertEqual(sections["timeline"]["items"], [{"kind": "case_journal", "node_id": "case-1"}])
        self.assertEqual(sections["relationships"]["items"], [{"from_node_id": "case-1", "to_node_id": "case-2"}])
        self.assertEqual(sections["evidence_nodes"]["items"], [
            {"node_id": "case-1", "kind": "case_event", "event_kind": "create"},
        ])

    def test_rejects_unknown_tools_sections_and_unread_citations(self):
        with synthetic_agent_case() as fixture:
            policy = _policy(fixture["cases"].tenant_id)
            task, auth = _signed_task(fixture, policy)
            for replies, code in (
                ([_inspect("alerts", "run_command")], "invalid_soc_agent_model_tool"),
                ([_inspect("other_case")], "invalid_soc_agent_model_section"),
                ([_draft("alerts")], "soc_agent_model_evidence_required"),
                ([_inspect("alerts"), _draft("coverage")], "invalid_soc_agent_model_findings"),
            ):
                with self.subTest(code=code), self.assertRaisesRegex(ContractError, code):
                    execute_fixture(fixture, task, auth, model_policy=policy, model_chat=Mock(side_effect=replies))

    def test_rechecks_expiry_between_model_calls_and_before_releasing_report(self):
        with synthetic_agent_case() as fixture:
            policy = _policy(fixture["cases"].tenant_id)
            task, auth = _signed_task(fixture, policy)
            for times, expected_calls in (([NOW, NOW, EXPIRES], 1), ([NOW, NOW, NOW, EXPIRES], 2)):
                with self.subTest(expected_calls=expected_calls):
                    chat = Mock(side_effect=[_inspect("alerts"), _draft("alerts")])
                    clock = Mock(side_effect=times)
                    with self.assertRaisesRegex(ContractError, "expired"):
                        run_agent(fixture["cases"], fixture["participants"], fixture["policy"],
                                  fixture["capability"], fixture["autonomy"], task, auth,
                                  clock=clock, model_policy=policy, model_chat=chat)
                    self.assertEqual(chat.call_count, expected_calls)
