from base64 import b64encode
import unittest
from unittest.mock import Mock, patch

from defense.engine import ContractError, digest
from defense.soc_fixture_lab import fixture_digest, review_fixture

AT = "2026-12-27T12:00:30Z"


class FixtureLabTests(unittest.TestCase):
    def setUp(self):
        self.participants = Mock(tenant_id="tenant-a")
        self.cases = Mock(tenant_id="tenant-a")
        self.cases.inspect.return_value = {"anchor": "a" * 64}
        self.replay = ([AT], {}, {}, {})
        self.policy = {"tenant_id": "tenant-a", "enabled": True, "fixture_digests": [fixture_digest(self.replay)]}
        self.workload_policy = {"attestor_id": "runtime-reviewer", "key_id": "runtime-key", "public_key": b64encode(b"a" * 32).decode()}
        self.workload = {"case_id": "case-a", "case_anchor": "a" * 64, "agent_id": "agent-a"}
        self.plan = {"record_type": "soc_fixture_lab_plan", "contract_version": "1.0", "tenant_id": "tenant-a",
                     "case_id": "case-a", "case_anchor": "a" * 64, "run_id": "fixture-run",
                     "policy_digest": digest(self.policy), "fixture_digest": fixture_digest(self.replay),
                     "workload_request_digest": digest(self.workload), "workload_policy_digest": digest(self.workload_policy)}
        self.request = {"case_id": "case-a", "capability": "case.review.recommend", "payload_digest": digest(self.plan)}
        self.reviewer = {"key_id": "review-key", "participant_id": "approval-reviewer",
                         "public_key": b64encode(b"b" * 32).decode()}
        self.access = ({"identity_keys": [], "capability_keys": []}, {"reviewer_keys": [self.reviewer]}, self.request, {}, {}, {"key_id": "review-key"})
        self.isolation = (self.workload_policy, self.workload, {"payload": {"agent_revision": 2, "owner_revision": 1}})
        self.authorize = self.enterContext(patch("defense.soc_fixture_lab.decide", return_value={
            "decision": "approved_local_review", "approval_digest": "b" * 64, "participant_id": "agent-a"}))
        self.enterContext(patch("defense.soc_fixture_lab.assess_isolation", return_value={
            "decision": "isolation_evidence_verified", "review_digest": "c" * 64, "agent_id": "agent-a"}))
        self.validate = self.enterContext(patch("defense.soc_fixture_lab.validate_scenario", return_value={
            "tenant_id": "tenant-a", "status": "passed"}))

    def review(self):
        return review_fixture(self.participants, self.cases, self.policy, self.plan, self.access, self.isolation, self.replay, AT)

    def test_static_fixture_runs_after_approval_and_pinned_isolation(self):
        report = self.review()
        self.validate.assert_called_once_with(*self.replay)
        self.assertEqual(report["mode"], "synthetic_fixture")
        self.assertFalse(report["live_authorization"])

    def test_stopped_invalid_fixture_and_missing_approval_prevent_evaluation(self):
        self.policy["enabled"] = False
        with self.assertRaisesRegex(ContractError, "stopped"):
            self.review()
        self.policy["enabled"] = True
        self.plan["fixture_digest"] = "0" * 64
        with self.assertRaisesRegex(ContractError, "plan_binding"):
            self.review()
        self.plan["fixture_digest"] = fixture_digest(self.replay)
        self.authorize.return_value = {"decision": "approval_required"}
        with self.assertRaisesRegex(ContractError, "approval_required"):
            self.review()
        self.validate.assert_not_called()


class FixtureLabIntegrationTests(unittest.TestCase):
    def test_exact_signed_case_review_and_real_isolation_gate_replay_existing_fixture(self):
        from pathlib import Path
        import tempfile

        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        from defense.incident_capabilities import AUDIENCE
        from defense.incident_participants import ParticipantRegistry
        from defense.signed_approval import (CASE_ACTION_APPROVAL_DOMAIN, CASE_CAPABILITY_DOMAIN,
                                              CASE_IDENTITY_DOMAIN, WORKLOAD_ISOLATION_DOMAIN)
        from defense.soc_workload_isolation import CONTROLS
        from test_incident_capabilities import sign
        import test_incident_triage as fixture

        example = fixture.IncidentTriageTests("test_synthetic_scenario_validates_case_replay_and_preserves_existing_store")
        self.addCleanup(example.doCleanups)
        example.setUp()
        t = example.tenant
        case_id = example.case_id
        case_before = example.cases.inspect(case_id)
        local = tempfile.TemporaryDirectory()
        self.addCleanup(local.cleanup)
        participants = ParticipantRegistry.initialize(Path(local.name) / "people.sqlite", t)
        issuer = "https://fixture-issuer.example.invalid/"
        for pid, kind, owner in (("owner", "human", None), ("reviewer", "human", None), ("agent", "agent", "owner")):
            participants.register({"tenant_id": t, "participant_id": pid, "kind": kind, "issuer": issuer,
                                   "subject": pid, "owner_id": owner, "managed_by": "fixture-admin", "at": fixture.AT})

        def public(key):
            return b64encode(key.public_key().public_bytes_raw()).decode("ascii")

        broker, authority, reviewer, attestor = (Ed25519PrivateKey.generate() for _ in range(4))
        capability = "case.review.recommend"
        caps = {"record_type": "incident_capability_policy", "contract_version": "1.0", "tenant_id": t,
                "policy_id": "cap-fixture", "max_assertion_age_seconds": 60,
                "identity_keys": [{"key_id": "broker", "issuer": issuer, "kind": "agent", "public_key": public(broker)}],
                "capability_keys": [{"key_id": "authority", "authority_id": "cap-admin", "kind": "agent",
                                     "capabilities": [capability], "public_key": public(authority)}]}
        autonomy = {"record_type": "incident_autonomy_policy", "contract_version": "1.0", "tenant_id": t,
                    "policy_id": "autonomy-fixture", "capability_policy_digest": digest(caps), "max_approval_seconds": 120,
                    "rules": [{"kind": "agent", "capability": capability, "mode": "requires_approval"}],
                    "reviewer_keys": [{"key_id": "review-key", "participant_id": "reviewer",
                                       "public_key": public(reviewer), "capabilities": [capability]}]}
        scenario = {"record_type": "incident_validation_scenario", "contract_version": "1.0", "mode": "synthetic_fixture",
                    "tenant_id": t, "scenario_id": "validation", "expected_case_count": 1,
                    "expected_unmatched_reasons": [], "expected_simulated_steps": 1}
        playbook = {"record_type": "incident_review_playbook", "contract_version": "1.0", "tenant_id": t,
                    "playbook_id": "fixture", "version": "1.0.0",
                    "steps": [{"step_id": "review", "action": "prepare_evidence_review",
                               "depends_on": [], "requires_node_kinds": ["source_alert"]}]}
        replay_policy = {"record_type": "incident_playbook_policy", "contract_version": "1.0", "tenant_id": t,
                         "policy_id": "fixture-playbook", "approved_playbooks": [digest(playbook)]}
        review_inputs = (example.bundle, example.profile, fixture.DISCOVERY_AT, example.policy, example.alerts,
                         example.identity_policy, example.identity_claims, example.context_policy, example.context_claims, fixture.AT)
        replay = (review_inputs, scenario, replay_policy, playbook)
        lab = {"tenant_id": t, "enabled": True, "fixture_digests": [fixture_digest(replay)]}
        limits = {"cpu_millicores": 100, "memory_mib": 128, "timeout_seconds": 15}
        workload_policy = {"record_type": "soc_workload_policy", "contract_version": "1.0", "tenant_id": t,
                           "policy_id": "fixture-runtime", "attestor_id": "runtime-reviewer", "key_id": "runtime-key",
                           "public_key": public(attestor), "limits": limits}
        workload = {"tenant_id": t, "case_id": case_id, "case_anchor": case_before["anchor"], "agent_id": "agent",
                    "workload_id": "fixture-workload", "image_digest": "sha256:" + "a" * 64}
        plan = {"record_type": "soc_fixture_lab_plan", "contract_version": "1.0", "tenant_id": t, "case_id": case_id,
                "case_anchor": case_before["anchor"], "run_id": "run-fixture", "policy_digest": digest(lab),
                "fixture_digest": fixture_digest(replay), "workload_request_digest": digest(workload),
                "workload_policy_digest": digest(workload_policy)}
        request = {"tenant_id": t, "case_id": case_id, "case_revision": 1, "request_id": "fixture-request",
                   "capability": capability, "payload_digest": digest(plan)}
        expires = "2026-12-25T12:06:30Z"
        start = fixture.AT
        grant = sign(authority, "authority", CASE_CAPABILITY_DOMAIN, {
            "record_type": "incident_capability_grant", "contract_version": "1.0", "tenant_id": t, "audience": AUDIENCE,
            "grant_id": "fixture-grant", "policy_digest": digest(caps), "participant_id": "agent", "participant_revision": 1,
            "owner_revision": 1, "kind": "agent", "case_id": case_id, "capabilities": [capability],
            "issued_at": start, "expires_at": expires})
        auth = sign(broker, "broker", CASE_IDENTITY_DOMAIN, {
            "record_type": "incident_identity_assertion", "contract_version": "1.0", "tenant_id": t, "issuer": issuer,
            "subject": "agent", "kind": "agent", "audience": AUDIENCE, "request_digest": digest(request),
            "grant_digest": digest(grant), "issued_at": start, "expires_at": expires})
        approval = sign(reviewer, "review-key", CASE_ACTION_APPROVAL_DOMAIN, {
            "record_type": "incident_action_approval", "contract_version": "1.0", "tenant_id": t,
            "approval_id": "fixture-approval", "policy_digest": digest(autonomy), "request_digest": digest(request),
            "grant_digest": digest(grant), "reviewer_id": "reviewer", "reviewer_revision": 1, "decision": "approve",
            "issued_at": start, "expires_at": expires})
        isolated = sign(attestor, "runtime-key", WORKLOAD_ISOLATION_DOMAIN, {
            "record_type": "soc_workload_isolation_evidence", "contract_version": "1.0", "tenant_id": t,
            "attestor_id": "runtime-reviewer", "policy_digest": digest(workload_policy), "request_digest": digest(workload),
            "agent_revision": 1, "owner_revision": 1, "controls": CONTROLS, "limits": limits, "issued_at": start,
            "expires_at": expires})
        report = review_fixture(participants, example.cases, lab, plan, (caps, autonomy, request, auth, grant, approval),
                                (workload_policy, workload, isolated), replay, "2026-12-25T12:06:05Z")
        self.assertEqual(report["validation"]["case_count"], 1)
        self.assertEqual(report["agent_id"], "agent")
        self.assertEqual(example.cases.inspect(case_id), case_before)
