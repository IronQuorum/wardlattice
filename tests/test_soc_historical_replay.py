from pathlib import Path
import tempfile
import unittest

from defense.engine import ContractError, digest
from defense.incident_cases import IncidentCases
from defense.soc_historical_replay import replay_metrics


class HistoricalReplayTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.cases = IncidentCases.initialize(Path(temp.name) / "cases.sqlite", "tenant-a")
        start = "2026-12-27T12:00:00Z"
        self.cases.create({"tenant_id": "tenant-a", "case_id": "case-a", "request_id": "create-a",
                           "actor_id": "analyst", "at": start, "severity": "medium",
                           "summary": "Historical fixture", "evidence": []})
        later = "2026-12-27T12:01:00Z"
        self.cases.transition({"tenant_id": "tenant-a", "case_id": "case-a", "request_id": "triage-a",
                               "actor_id": "analyst", "expected_revision": 1, "status": "triaged", "at": later,
                               "rationale": "Triaged", "evidence": []})
        self.policy = {"record_type": "incident_sla_policy", "contract_version": "1.0", "tenant_id": "tenant-a",
                       "policy_id": "sla", "targets": {s: {"first_triage_seconds": 90, "resolution_seconds": 300}
                                                      for s in ("low", "medium", "high", "critical")}}
        self.plan = {"record_type": "soc_historical_replay_plan", "contract_version": "1.0",
                     "tenant_id": "tenant-a", "plan_id": "replay", "policy_digest": digest(self.policy),
                     "checkpoints": [
                         {"checkpoint_id": "open", "window_start": start, "as_of": start,
                          "expected_counts": {"included_cases": 1, "completed_triages": 0}},
                         {"checkpoint_id": "triage", "window_start": start, "as_of": later,
                          "expected_counts": {"completed_triages": 1}},
                     ]}

    def test_replay_is_deterministic_and_observes_cutoff(self):
        report = replay_metrics(self.cases, self.policy, self.plan)
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report, replay_metrics(self.cases, self.policy, self.plan))
        self.assertEqual(report["checkpoints"][0]["counts"]["completed_triages"], 0)

    def test_expectation_mismatch_reported_and_misordered_checkpoints_denied(self):
        self.plan["checkpoints"][0]["expected_counts"]["completed_triages"] = 1
        report = replay_metrics(self.cases, self.policy, self.plan)
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["checkpoints"][0]["mismatches"]["completed_triages"], {"expected": 1, "observed": 0})
        self.plan["checkpoints"].reverse()
        with self.assertRaisesRegex(ContractError, "checkpoint_order"):
            replay_metrics(self.cases, self.policy, self.plan)
