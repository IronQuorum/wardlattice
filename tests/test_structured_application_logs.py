import unittest
from copy import deepcopy

from defense.structured_application_logs import project_application_logs


class ApplicationLogsTests(unittest.TestCase):
    def setUp(self):
        self.policy = {"record_type": "application_log_projection_policy", "contract_version": "1.0",
                       "tenant_id": "tenant-a", "service_name": "payments", "service_version": "1.0.0",
                       "environment": "staging", "allowed_actions": ["authorization.denied"]}
        self.record = {"timeUnixNano": "1798190400123456789", "severityNumber": 17,
                       "traceId": "f" * 32, "spanId": "e" * 16,
                       "body": {"stringValue": "fixture-secret"},
                       "attributes": [{"key": "event.action", "value": {"stringValue": "authorization.denied"}},
                                      {"key": "authorization", "value": {"stringValue": "fixture-secret"}}]}
        self.batch = {"resourceLogs": [{"resource": {"attributes": [
            {"key": k, "value": {"stringValue": v}} for k, v in (("service.name", "payments"),
                ("service.version", "1.0.0"), ("deployment.environment.name", "staging"))]},
            "scopeLogs": [{"logRecords": [self.record]}]}]}

    def test_projection_retains_release_and_trace_context_without_message(self):
        result = project_application_logs(self.policy, self.batch)
        self.assertEqual(result["records"][0]["trace.id"], "f" * 32)
        self.assertEqual(result["records"][0]["service.version"], "1.0.0")
        self.assertTrue(result["records"][0]["@timestamp"].endswith(".123456789Z"))
        self.assertEqual(result["records"][0]["event.action"], "authorization.denied")
        self.assertNotIn("fixture-secret", str(result))

    def test_scope_and_malformed_trace_remain_observable(self):
        other = deepcopy(self.batch["resourceLogs"][0])
        other["resource"]["attributes"][0]["value"]["stringValue"] = "wrong"
        self.batch["resourceLogs"].append(other)
        self.record["spanId"] = "0" * 16
        result = project_application_logs(self.policy, self.batch)
        self.assertEqual(result["records"], [])
        self.assertEqual(result["rejected_counts"], {"invalid_log_record": 1, "resource_scope_mismatch": 1})
