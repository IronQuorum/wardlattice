"""Verify the deployable workflow catalog and rendered workload boundaries."""

import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]
CHART = ROOT / "deploy/eks/workloads"
PROFILES = yaml.safe_load((CHART / "profiles.yaml").read_text())
IMAGE = {"repository": "registry.example.invalid/wardlattice", "digest": "sha256:" + "a" * 64}
COLLECTOR_IMAGE = {"repository": "registry.example.invalid/collector", "digest": "sha256:" + "b" * 64}


class WorkloadChartTests(unittest.TestCase):
    def test_profiles_point_to_existing_entry_points(self):
        for name, profile in PROFILES.items():
            with self.subTest(profile=name):
                self.assertTrue((ROOT / "scripts" / profile["script"]).is_file())

    def render(self, values, namespace="wardlattice-review"):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "values.json"
            path.write_text(json.dumps(values))
            return subprocess.run(
                ["helm", "template", "pilot", str(CHART), "--namespace", namespace, "--values", str(path)],
                text=True, capture_output=True, check=False,
            )

    @unittest.skipUnless(shutil.which("helm"), "Helm required to render the deployment chart")
    def test_all_profiles_render_with_explicit_inputs(self):
        workflows = {}
        for index, (name, profile) in enumerate(PROFILES.items()):
            spec = {"profile": name}
            if not profile.get("fixture"):
                spec["workspaceClaim"] = f"fixture-{index}"
                if not profile.get("args"):
                    spec["args"] = ["--help"]
                if profile.get("isolatedAgent"):
                    spec["evidenceClaim"] = f"evidence-{index}"
            workflows[f"test-{index}"] = spec
        result = self.render({
            "image": IMAGE,
            "collectorImage": COLLECTOR_IMAGE,
            "workflows": {"demo": None, **workflows},
        })
        self.assertEqual(result.returncode, 0, result.stderr)
        docs = list(yaml.safe_load_all(result.stdout))
        job_count = sum(doc["kind"] == "CronJob" for doc in docs)
        self.assertEqual(job_count, len(PROFILES))
        policies = {
            obj["metadata"]["name"]: obj["spec"]
            for obj in docs if obj["kind"] == "NetworkPolicy"
        }
        for doc in docs:
            if doc["kind"] != "CronJob":
                continue
            with self.subTest(workflow=doc["metadata"]["name"]):
                spec = doc["spec"]
                job = spec["jobTemplate"]["spec"]
                pod = job["template"]["spec"]
                container = pod["containers"][0]
                labels = job["template"]["metadata"]["labels"]
                profile = PROFILES[workflows[labels["wardlattice.io/workflow"]]["profile"]]
                image = COLLECTOR_IMAGE if profile.get("collector") else IMAGE
                self.assertTrue(spec["suspend"])
                self.assertEqual(spec["concurrencyPolicy"], "Forbid")
                self.assertFalse(pod["automountServiceAccountToken"])
                self.assertTrue(container["securityContext"]["readOnlyRootFilesystem"])
                self.assertIn("scripts/" + profile["script"], container["args"])
                if not profile.get("fixture"):
                    self.assertEqual(container["command"], ["python"])
                    self.assertEqual(container["args"][0], "scripts/run_workflow_job.py")
                self.assertEqual(container["image"], image["repository"] + "@" + image["digest"])
                policy = policies[doc["metadata"]["name"]]
                self.assertEqual(policy["podSelector"]["matchLabels"], labels)
                self.assertEqual(policy["egress"], [])
                self.assertEqual(policy["ingress"], [])
                if profile.get("isolatedAgent"):
                    self.assertEqual(job["activeDeadlineSeconds"], 60)
                    self.assertNotIn("envFrom", container)
                    mounts = {mount["name"]: mount for mount in container["volumeMounts"]}
                    self.assertTrue(mounts["evidence"]["readOnly"])
                    self.assertEqual(mounts["evidence"]["mountPath"], "/evidence")
                    volumes = {volume["name"]: volume for volume in pod["volumes"]}
                    self.assertTrue(volumes["evidence"]["persistentVolumeClaim"]["readOnly"])

    def test_packaged_service_manifests_match_standalone_resources(self):
        paths = {
            "reviewer/review.yaml": "deploy/eks/review.yaml",
            "canary/isolation.yaml": "deploy/pilot/gateway/decoy/isolation.yaml",
        }
        for asset, path in paths.items():
            with self.subTest(asset=asset):
                self.assertEqual((CHART / "assets" / asset).read_bytes(), (ROOT / path).read_bytes())

    @unittest.skipUnless(shutil.which("helm"), "Helm required to render the deployment chart")
    def test_platform_services_render_together_with_private_boundaries(self):
        values = yaml.safe_load((CHART / "examples/platform.values.yaml").read_text())
        values["image"] = IMAGE
        values["telemetry"]["image"] = COLLECTOR_IMAGE
        result = self.render(values)
        self.assertEqual(result.returncode, 0, result.stderr)
        docs = list(yaml.safe_load_all(result.stdout))
        deployments = {doc["metadata"]["name"]: doc for doc in docs if doc["kind"] == "Deployment"}
        self.assertEqual(set(deployments), {"wardlattice-review", "wardlattice-canary", "pilot-logs"})
        for name, doc in deployments.items():
            with self.subTest(service=name):
                spec = doc["spec"]["template"]["spec"]
                image = COLLECTOR_IMAGE if name == "pilot-logs" else IMAGE
                container = spec["containers"][0]
                self.assertFalse(spec["automountServiceAccountToken"])
                self.assertTrue(container["securityContext"]["readOnlyRootFilesystem"])
                self.assertEqual(container["image"], image["repository"] + "@" + image["digest"])
        policies = {doc["metadata"]["name"]: doc["spec"] for doc in docs if doc["kind"] == "NetworkPolicy"}
        for name in ("wardlattice-review", "wardlattice-canary-isolation", "pilot-logs"):
            with self.subTest(policy=name):
                self.assertEqual(policies[name]["egress"], [])
                peer = policies[name]["ingress"][0]["from"][0]
                self.assertEqual(set(peer), {"namespaceSelector", "podSelector"})
        self.assertEqual(deployments["wardlattice-canary"]["metadata"]["namespace"], "wardlattice-decoy")
        wrong_namespace = self.render(values, namespace="pilot")
        self.assertNotEqual(wrong_namespace.returncode, 0)
        self.assertIn("reviewer release must be installed in wardlattice-review", wrong_namespace.stderr)

    @unittest.skipUnless(shutil.which("helm"), "Helm required to render the deployment chart")
    def test_rejects_implicit_schedules_missing_workspace_and_fixture_credentials(self):
        examples = (
            ({"profile": "demo", "suspend": False}, "needs a schedule"),
            ({"profile": "file-evidence"}, "needs an operator-owned workspaceClaim"),
            ({"profile": "demo", "credentialsSecret": "unexpected"}, "uses only bundled inputs and identity"),
            ({"profile": "not-a-profile"}, "uses unknown profile"),
            ({"profile": "soc-agent", "workspaceClaim": "outputs"}, "needs a read-only evidenceClaim"),
            ({"profile": "soc-agent", "workspaceClaim": "outputs", "evidenceClaim": "outputs"},
             "must use separate agent evidence and output claims"),
            ({"profile": "soc-agent", "workspaceClaim": "outputs", "evidenceClaim": "inputs",
              "mountServiceAccountToken": True}, "uses fixed agent inputs"),
            ({"profile": "soc-agent", "workspaceClaim": "outputs", "evidenceClaim": "inputs",
              "deadlineSeconds": 120}, "exceeds the 60 second agent deadline"),
        )
        for workflow, expected in examples:
            with self.subTest(workflow=workflow):
                result = self.render({"image": IMAGE, "workflows": {"check": workflow}})
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(expected, result.stderr)


    @unittest.skipUnless(shutil.which("helm"), "Helm required to render the deployment chart")
    def test_agent_claims_are_separate_from_workflow_and_reviewer_writes(self):
        for claim, expected in (
            ("case-evidence", "as a writable workspace"),
            ("case-results", "must not share the agent output claim"),
        ):
            with self.subTest(claim=claim):
                result = self.render({"image": IMAGE, "workflows": {
                    "agent": {"profile": "soc-agent", "workspaceClaim": "case-results",
                              "evidenceClaim": "case-evidence"},
                    "importer": {"profile": "file-evidence", "workspaceClaim": claim, "args": ["--help"]},
                }})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected, result.stderr)

        result = self.render({"image": IMAGE, "reviewer": {"enabled": True}, "workflows": {
            "agent": {"profile": "soc-agent", "workspaceClaim": "case-results",
                      "evidenceClaim": "wardlattice-review-state"},
        }})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("claims separate from reviewer state", result.stderr)


if __name__ == "__main__":
    unittest.main()
