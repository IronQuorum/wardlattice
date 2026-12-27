"""Check release evidence isolation, chronology and ambiguous observations."""
from base64 import b64encode
from copy import deepcopy
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from defense.engine import ContractError, digest
from defense.release_lineage import STAGES, reconcile_release
from defense.signed_approval import RELEASE_LINEAGE_DOMAIN, signing_message

AT = "2026-12-25T12:00:30Z"


def fixture_policy(scope=None):
    tenant = "lab-tenant"
    scope = scope or {
        "tenant_id": tenant,
        "application": {"tenant_id": tenant, "namespace": "apps", "kind": "application", "native_id": "service-1"},
        "workload": {"tenant_id": tenant, "namespace": "kubernetes", "kind": "workload", "native_id": "workload-1"},
        "repository_id": "100",
        "environment": "staging",
        "cluster_uid": "cluster-1",
        "namespace": "team-a",
        "argo_application_uid": "argo-1",
        "container": "app",
    }
    signers = {stage: Ed25519PrivateKey.generate() for stage in STAGES}
    policy = {"record_type": "release_lineage_policy", "contract_version": "1.0", "policy_id": "release-policy",
              "scope": scope, "authorities": {stage: {"key_id": stage, "max_age_seconds": 20,
              "public_key": b64encode(key.public_key().public_bytes_raw()).decode("ascii")}
              for stage, key in signers.items()}}
    return policy, signers


def fixture_receipt(policy, signers, stage, statement, occurred, *, observed=AT, evidence_id=None, release_id="rollout-1"):
    payload = {"record_type": "release_lineage_receipt", "contract_version": "1.0", "policy_digest": digest(policy),
               "release_id": release_id, "evidence_id": evidence_id or stage, "stage": stage,
               "occurred_at": occurred, "observed_at": observed, "statement": statement}
    signature = signers[stage].sign(signing_message(RELEASE_LINEAGE_DOMAIN, payload))
    return {"key_id": stage, "payload": payload, "signature": b64encode(signature).decode("ascii")}


def fixture_bundle(policy, signers, *, release_id="rollout-1"):
    image = "sha256:" + "a" * 64
    revision = "1" * 40
    statements = [
        {"source_revision": revision}, {"source_revision": revision, "artifact_digest": image},
        {"deployment_revision": "2" * 40, "artifact_digest": image, "rollout_uid": release_id},
        {"artifact_digest": image, "rollout_uid": release_id},
    ]
    at = ["2026-12-25T10:00:00Z", "2026-12-25T10:10:00Z", "2026-12-25T12:00:05Z", "2026-12-25T12:00:20Z"]
    return {"record_type": "release_lineage_bundle", "contract_version": "1.0", "policy_digest": digest(policy),
            "release_id": release_id,
            "receipts": [fixture_receipt(policy, signers, stage, body, when, release_id=release_id)
                         for stage, body, when in zip(STAGES, statements, at)]}


class ReleaseLineageTests(unittest.TestCase):
    def setUp(self):
        self.policy, self.signers = fixture_policy()
        self.bundle = fixture_bundle(self.policy, self.signers)

    def review(self):
        return reconcile_release(self.policy, self.bundle, AT)

    def test_exact_lineage_and_rollback_have_separate_rollout_identity(self):
        first = self.review()
        self.assertEqual(first["status"], "confirmed")
        self.assertFalse(first["live_authorization"])
        self.assertEqual(first["lineage"]["runtime_observed_at"], "2026-12-25T12:00:20Z")
        self.bundle["receipts"].reverse()
        self.assertEqual(first, self.review())
        rollback = reconcile_release(self.policy, fixture_bundle(self.policy, self.signers, release_id="rollback"), AT)
        self.assertEqual(rollback["lineage"]["artifact_digest"], first["lineage"]["artifact_digest"])
        self.assertNotEqual(rollback["lineage"]["rollout_uid"], first["lineage"]["rollout_uid"])

    def test_missing_or_resigned_old_runtime_stays_unresolved(self):
        self.bundle["receipts"].pop()
        missing = self.review()
        self.assertEqual(missing["status"], "incomplete")
        self.assertIsNone(missing["lineage"])
        statement = {"artifact_digest": "sha256:" + "a" * 64, "rollout_uid": "rollout-1"}
        self.bundle["receipts"].append(fixture_receipt(self.policy, self.signers, "runtime", statement,
                                                       "2026-12-25T12:00:00Z"))
        self.assertEqual(self.review()["stages"]["runtime"]["status"], "stale")

    def test_divergent_runtime_is_preserved_and_repeated_observations_agree(self):
        runtime = self.bundle["receipts"][-1]["payload"]["statement"]
        self.bundle["receipts"].append(fixture_receipt(self.policy, self.signers, "runtime", runtime,
                                                       "2026-12-25T12:00:25Z", evidence_id="second"))
        self.assertEqual(self.review()["lineage"]["runtime_observed_at"], "2026-12-25T12:00:25Z")
        self.bundle["receipts"].pop()
        different = runtime | {"artifact_digest": "sha256:" + "f" * 64}
        self.bundle["receipts"].append(fixture_receipt(self.policy, self.signers, "runtime", different,
                                                       "2026-12-25T12:00:25Z", evidence_id="second"))
        result = self.review()
        self.assertEqual(result["status"], "conflicting")
        self.assertEqual(len(result["stages"]["runtime"]["evidence"]), 2)
        self.assertIsNone(result["lineage"])
        self.bundle["receipts"].pop(-2)
        self.assertIn({"stage": "runtime", "reason": "identity_conflict", "upstream": "deployment"},
                      self.review()["issues"])

    def test_denies_cross_environment_receipts_mutation_key_reuse_and_tags(self):
        alternative = deepcopy(self.policy)
        alternative["scope"]["environment"] = "production"
        altered = self.bundle | {"policy_digest": digest(alternative)}
        with self.assertRaisesRegex(ContractError, "scope_mismatch"):
            reconcile_release(alternative, altered, AT)
        alternative["scope"]["workload"]["tenant_id"] = "other"
        with self.assertRaisesRegex(ContractError, "asset_scope"):
            reconcile_release(alternative, altered, AT)
        with self.assertRaisesRegex(ContractError, "authority_not_independent"):
            reconcile_release(self.policy | {"authorities": dict(self.policy["authorities"],
                                                                 runtime=self.policy["authorities"]["build"])},
                              self.bundle, AT)
        runtime = self.bundle["receipts"][-1]
        runtime["payload"]["statement"]["artifact_digest"] = "sha256:" + "b" * 64
        with self.assertRaisesRegex(ContractError, "signature_invalid"):
            self.review()
        runtime["payload"]["statement"]["artifact_digest"] = "repository:latest"
        with self.assertRaisesRegex(ContractError, "immutable_identity"):
            self.review()

    def test_signed_edges_cannot_reverse_the_timeline(self):
        stage = self.bundle["receipts"][-2]["payload"]["statement"]
        self.bundle["receipts"][-2] = fixture_receipt(self.policy, self.signers, "deployment", stage,
                                                      "2026-12-25T12:00:29Z")
        self.assertIn({"stage": "runtime", "reason": "timeline_conflict", "upstream": "deployment"},
                      self.review()["issues"])
