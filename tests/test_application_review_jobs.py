from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from defense.application_review_jobs import ApplicationReviewJobs
from defense.engine import ContractError, digest

AT = "2026-12-25T12:00:00Z"
RECOVERY = "2026-12-25T12:00:31Z"
SHARED = "asset-" + "a" * 64


def fixture_policy(count):
    apps = ["asset-" + digest(["app", i]) for i in range(count)]
    routes = {"asset-" + digest(["workload", i]): [app] for i, app in enumerate(apps)}
    routes[SHARED] = apps[:2]
    return {"record_type": "application_review_job_policy", "contract_version": "1.0",
            "tenant_id": "fixture-tenant", "environment": "pilot", "graph_id": "fixture-graph",
            "lease_seconds": 30, "routes": routes}


def change(policy, i, assets):
    return {k: policy[k] for k in ("tenant_id", "environment", "graph_id")} | {
        "change_id": "change-" + str(i), "observed_at": AT, "affected_assets": assets,
        "evidence_digest": digest(["fixture-evidence", i]),
    }


class ApplicationReviewJobTests(unittest.TestCase):
    def test_300_applications_resumed_with_no_duplicate_completions(self):
        policy = fixture_policy(300)
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "jobs.db"
            with ApplicationReviewJobs(path, policy) as before:
                for i in range(300):
                    before.enqueue(change(policy, i, ["asset-" + digest(["workload", i])]), AT)
                abandoned = before.claim("first", AT, 70)
                self.assertEqual(len(abandoned), 70)
            seen = set()
            with ApplicationReviewJobs(path, policy) as after:
                with self.assertRaisesRegex(ContractError, "expired"):
                    job = abandoned[0]
                    after.complete(job["job_id"], "first", job["lease"], "f" * 64, RECOVERY)
                while batch := after.claim("recovered", RECOVERY, 100):
                    for row in batch:
                        self.assertNotIn(row["application_id"], seen)
                        seen.add(row["application_id"])
                        self.assertEqual(after.complete(row["job_id"], "recovered", row["lease"], "f" * 64, RECOVERY)["status"],
                                         "completed")
                self.assertEqual(len(seen), 300)
                self.assertEqual(after.status()["counts"], {"completed": 300})

    def test_shared_asset_targets_both_apps_and_scope_replay_fails_closed(self):
        policy = fixture_policy(3)
        with ApplicationReviewJobs(":memory:", policy) as store:
            data = change(policy, 1, [SHARED, "asset-" + "e" * 64])
            result = store.enqueue(data, AT)
            self.assertEqual(result["applications"], 2)
            self.assertEqual(len(result["unmapped_assets"]), 1)
            self.assertEqual(store.enqueue(data, AT)["status"], "already_seen")
            with self.assertRaisesRegex(ContractError, "replay_conflict"):
                store.enqueue(data | {"evidence_digest": digest(["different"])}, AT)
            with self.assertRaisesRegex(ContractError, "scope_mismatch"):
                store.enqueue(data | {"environment": "production"}, AT)
            items = store.claim("worker", AT)
            self.assertEqual(len(items), 2)
            self.assertFalse(any(i["live_authorization"] for i in [store.status()]))
