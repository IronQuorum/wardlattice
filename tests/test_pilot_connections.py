"""Exercise scope, redaction and the deployed pilot input contract."""
from copy import deepcopy
import json
from pathlib import Path
import unittest

import yaml

from defense.engine import ContractError
from defense.pilot_connections import check_connections

ROOT = Path(__file__).resolve().parents[1]


class PilotConnectionTests(unittest.TestCase):
    def setUp(self):
        manifest = list(yaml.safe_load_all((ROOT / "deploy/pilot/pilot.yaml").read_text()))
        self.config = json.loads(next(i["data"]["config.json"] for i in manifest if i["kind"] == "ConfigMap"))
        self.manifest = manifest
        self.calls = []
        self.replies = {
            "/installation/repositories?per_page=30&page=1": {"repositories": [{
                "id": 1, "full_name": "replace-owner/replace-repository", "owner": {"id": 1}, "private": True}]},
            "/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/payments-pilot": {
                "kind": "Application", "metadata": {"uid": "replace-application-uid", "namespace": "argocd", "name": "payments-pilot"}},
            "/apis/apps/v1/namespaces/payments/deployments/payments-api": {
                "kind": "Deployment", "metadata": {"uid": "replace-workload-uid", "namespace": "payments", "name": "payments-api"}},
            "/_security/_authenticate": {"authentication_type": "api_key", "api_key": {"id": "replace-key-id"}},
            "/wardlattice-pilot/_count?terminate_after=1": {"count": 33, "_shards": {"total": 1, "successful": 1, "failed": 0}},
        }

    def check(self):
        def transport(origin, path, authorization, ca):
            self.calls.append((origin, path, authorization, ca))
            status = self.replies[path]
            return status if "http_status" in status else {"http_status": 200, "data": status}
        return check_connections(self.config, transport=transport, credentials=lambda _: "fixture-token",
                                 clock=lambda: "2026-12-25T12:00:30Z")

    def test_check_four_connections_uses_declared_scope_and_minimized_report(self):
        report = self.check()
        self.assertEqual(report["status"], "ready")
        self.assertEqual([r["provider"] for r in report["connections"]], ["github", "argo_cd", "eks", "elastic"])
        self.assertEqual(self.calls[0][0], "https://api.github.com")
        self.assertTrue(all(r[2].startswith("Bearer ") for r in self.calls[:3]))
        self.assertTrue(all(r[2].startswith("ApiKey ") for r in self.calls[3:]))
        self.assertNotIn("fixture-token", json.dumps(report))
        self.assertNotIn("private", json.dumps(report))
        self.assertFalse(report["live_authorization"])

    def test_wrong_scope_denied_source_and_partial_search_fail_independently(self):
        self.replies["/installation/repositories?per_page=30&page=1"]["repositories"][0]["id"] = 9
        self.replies["/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/payments-pilot"] = {"http_status": 403}
        self.replies["/wardlattice-pilot/_count?terminate_after=1"]["_shards"]["failed"] = 1
        self.assertEqual([r["reason"] for r in self.check()["connections"]],
                         ["source_scope_mismatch", "source_access_denied", None, "source_count_incomplete"])

    def test_insecure_origins_never_contact_provider(self):
        for origin in ("http://example.invalid", "https://name@example.invalid", "https://example.invalid/index"):
            with self.subTest(origin=origin):
                self.config = deepcopy(self.config)
                self.config["elastic"]["origin"] = origin
                with self.assertRaisesRegex(ContractError, "invalid_pilot_origin"):
                    self.check()
        self.assertFalse(self.calls)

    def test_namespaced_job_and_rbac_are_read_only(self):
        roles = [item for item in self.manifest if item["kind"] == "Role"]
        self.assertEqual(len(roles), 2)
        for role in roles:
            for rule in role["rules"]:
                self.assertEqual(rule["verbs"], ["get"])
                self.assertEqual(len(rule["resourceNames"]), 1)
        job = next(i for i in self.manifest if i["kind"] == "Job")
        self.assertEqual(job["spec"]["backoffLimit"], 0)
        container = job["spec"]["template"]["spec"]["containers"][0]
        self.assertTrue(container["securityContext"]["readOnlyRootFilesystem"])
        self.assertFalse(container["securityContext"]["allowPrivilegeEscalation"])
