from base64 import b64encode
import unittest
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from defense.engine import ContractError, digest
from defense.signed_approval import REMEDIATION_RETEST_DOMAIN, signing_message
from defense.soc_remediation_retest import review_retest

BEFORE = "2026-12-27T12:00:00Z"
STAGED = "2026-12-27T12:00:10Z"
AFTER = "2026-12-27T12:00:20Z"
AT = "2026-12-27T12:00:30Z"
EXPIRY = "2026-12-27T12:01:00Z"


class RemediationRetestTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.policy = {"record_type": "post_incident_policy", "contract_version": "1.0", "tenant_id": "tenant-a",
                       "policy_id": "review-policy", "max_review_seconds": 120,
                       "reviewers": [{"key_id": "auditor-key", "reviewer_id": "auditor",
                                      "public_key": b64encode(self.key.public_key().public_bytes_raw()).decode(),
                                      "topics": ["review_detection_mapping"]}]}
        case = {"anchor": "a" * 64, "state": {"tenant_id": "tenant-a", "case_id": "case-a", "updated_at": BEFORE},
                "history": [{"event_digest": "a" * 64, "kind": "create", "request": {"actor_id": "analyst", "at": BEFORE}}]}
        self.cases = Mock(tenant_id="tenant-a")
        self.cases.inspect.return_value = case
        self.people = Mock(tenant_id="tenant-a")
        self.people.inspect.return_value = {"effective_status": "active",
                                           "participant": {"kind": "human", "revision": 1, "at": BEFORE}}
        shared = {"record_type": "soc_purple_fixture_review", "contract_version": "1.0", "mode": "synthetic_fixture",
                  "tenant_id": "tenant-a", "case_id": "case-a", "case_anchor": "a" * 64, "scenario_id": "scenario-a",
                  "asset_id": "asset-a", "signal_id": "signal-a", "detection_id": "rule-a", "fixture_id": "positive-a",
                  "expected_match": True, "observed_match": True, "live_authorization": False}
        self.before = shared | {"assurance_digest": "b" * 64, "review_reasons": ["signal_evidence_incomplete"],
                                "status": "review_required", "evaluated_at": BEFORE}
        self.after = shared | {"assurance_digest": "c" * 64, "review_reasons": [],
                               "status": "linked_fixture_evidence", "evaluated_at": AFTER}
        self.before["review_digest"] = digest(self.before)
        self.after["review_digest"] = digest(self.after)
        self.proposal = {"asset_id": "asset-a", "signal_id": "signal-a", "assurance_digest": "b" * 64,
                         "proposer_id": "proposer"}
        self.record = {"decision": {"proposal": self.proposal}, "tenant_id": "tenant-a",
                       "action": "restore_periodic_collection", "dispatched_at": STAGED,
                       "approval_subject": "repair-approver", "approval_signer_key_digest": "d" * 64,
                       "production_executed": False}
        self.observed = {"record": self.record, "state": "active"}
        self.followup = {"readback_digest": digest(self.observed),
                         "signal_followup": {"new_assurance_digest": "c" * 64, "status": "post_plan_signal_observed"}}
        self.enterContext(patch("defense.soc_remediation_retest.readback", return_value=self.observed))
        self.enterContext(patch("defense.soc_remediation_retest.followup", return_value=self.followup))

    def review(self, **changes):
        payload = {"record_type": "soc_remediation_retest_review", "contract_version": "1.0", "tenant_id": "tenant-a",
                   "case_id": "case-a", "case_anchor": "a" * 64, "policy_digest": digest(self.policy),
                   "before_digest": self.before["review_digest"], "after_digest": self.after["review_digest"],
                   "followup_digest": digest(self.followup), "reviewer_id": "auditor", "reviewer_revision": 1,
                   "issued_at": AT, "expires_at": EXPIRY} | changes
        signed = {"key_id": "auditor-key", "payload": payload,
                  "signature": b64encode(self.key.sign(signing_message(REMEDIATION_RETEST_DOMAIN, payload))).decode()}
        return review_retest(self.cases, self.people, "case-a", self.policy, signed, self.before, self.after,
                             ("fixture.db", {}, "fixture-intent", {}, {}, "request"), ({}, {}, AFTER), AT)

    def test_independent_review_produces_only_a_candidate(self):
        result = self.review()
        self.assertEqual(result["status"], "reviewed_fixture_improvement")
        self.assertFalse(result["candidate"]["training_eligible"])
        self.assertFalse(result["production_remediation_verified"])
        self.followup["signal_followup"]["status"] = "recovery_not_established"
        self.assertIsNone(self.review()["candidate"])

    def test_wrong_signed_binding_and_non_independent_reviewer_deny(self):
        with self.assertRaisesRegex(ContractError, "review_binding"):
            self.review(before_digest="0" * 64)
        self.record["approval_subject"] = "auditor"
        self.followup["readback_digest"] = digest(self.observed)
        with self.assertRaisesRegex(ContractError, "not_independent"):
            self.review()


class RemediationRetestIntegrationTests(unittest.TestCase):
    def test_verified_followup_and_journal_remain_read_only(self):
        from defense.engine import load_json
        from defense.incident_cases import IncidentCases
        from defense.incident_participants import ParticipantRegistry
        from defense.outcome_verification import followup, readback
        import test_outcome_verification as fixture

        sample = fixture.OutcomeTests("test_followup_independent_not_causal")
        self.addCleanup(sample.doCleanups)
        sample.setUp()
        source, request_id, execution_id = sample.x, sample.req, sample.eid
        proposal = sample.r["decision"]["proposal"]
        tenant, case_id = proposal["tenant_id"], "fixture-case"
        created_at, evaluated_at, checked_at = proposal["issued_at"], "2026-12-25T13:00:32Z", "2026-12-25T13:00:33Z"
        cases = IncidentCases.initialize(sample.path.with_name("case-journal.sqlite"), tenant)
        cases.create({"tenant_id": tenant, "case_id": case_id, "request_id": "create-case", "actor_id": "case-analyst",
                      "at": created_at, "severity": "low", "summary": "Synthetic receipt fixture", "evidence": []})
        people = ParticipantRegistry.initialize(sample.path.with_name("participants.sqlite"), tenant)
        people.register({"tenant_id": tenant, "participant_id": "retest-reviewer", "kind": "human", "owner_id": None,
                         "issuer": "https://fixture-broker.example.invalid/", "subject": "fixture-retest-reviewer",
                         "managed_by": "fixture-admin", "at": created_at})
        pinned = cases.inspect(case_id)
        new_bundle = load_json(fixture.fixture.D / "visibility_examples/followup-bundle.json")
        new_evidence = load_json(fixture.fixture.D / "visibility_examples/followup-evidence.json")
        observed = followup(sample.path, source.policy, execution_id, source.args, sample.a, request_id,
                            new_bundle, new_evidence, evaluated_at)
        execution_before = readback(sample.path, source.policy, execution_id)
        shared = {"record_type": "soc_purple_fixture_review", "contract_version": "1.0", "mode": "synthetic_fixture",
                  "tenant_id": tenant, "case_id": case_id, "case_anchor": pinned["anchor"], "scenario_id": "fixture-scenario",
                  "asset_id": proposal["asset_id"], "signal_id": proposal["signal_id"], "detection_id": "fixture-detection",
                  "fixture_id": "positive-a", "expected_match": True, "observed_match": True, "live_authorization": False}
        before = shared | {"assurance_digest": proposal["assurance_digest"], "review_reasons": ["signal_evidence_incomplete"],
                           "status": "review_required", "evaluated_at": created_at}
        after = shared | {"assurance_digest": observed["signal_followup"]["new_assurance_digest"], "review_reasons": [],
                          "status": "linked_fixture_evidence", "evaluated_at": evaluated_at}
        before["review_digest"], after["review_digest"] = digest(before), digest(after)
        key = Ed25519PrivateKey.generate()
        policy = {"record_type": "post_incident_policy", "contract_version": "1.0", "tenant_id": tenant,
                  "policy_id": "case-review", "max_review_seconds": 120,
                  "reviewers": [{"key_id": "retest-key", "reviewer_id": "retest-reviewer",
                                 "public_key": b64encode(key.public_key().public_bytes_raw()).decode(),
                                 "topics": ["review_detection_mapping"]}]}
        claim = {"record_type": "soc_remediation_retest_review", "contract_version": "1.0", "tenant_id": tenant,
                 "case_id": case_id, "case_anchor": pinned["anchor"], "policy_digest": digest(policy),
                 "before_digest": before["review_digest"], "after_digest": after["review_digest"],
                 "followup_digest": digest(observed), "reviewer_id": "retest-reviewer", "reviewer_revision": 1,
                 "issued_at": checked_at, "expires_at": "2026-12-25T13:01:00Z"}
        signed = {"key_id": "retest-key", "payload": claim,
                  "signature": b64encode(key.sign(signing_message(REMEDIATION_RETEST_DOMAIN, claim))).decode()}
        report = review_retest(cases, people, case_id, policy, signed, before, after,
                               (sample.path, source.policy, execution_id, source.args, sample.a, request_id),
                               (new_bundle, new_evidence, evaluated_at), checked_at)
        self.assertEqual(report["status"], "reviewed_fixture_improvement")
        self.assertFalse(report["incident_closed"])
        self.assertEqual(cases.inspect(case_id), pinned)
        self.assertEqual(readback(sample.path, source.policy, execution_id), execution_before)
