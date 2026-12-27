from base64 import b64encode
from pathlib import Path
import unittest

import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from defense.continuous_risk import review
from defense.discovery import asset_id
from defense.engine import ContractError, digest
from defense.environment_context import enrich
from defense.runtime_exposure import TYPES, review_observations
from defense.signed_approval import RUNTIME_EXPOSURE_DOMAIN, signing_message
from scripts.build_synthetic_risk_case import synthetic_case


class RuntimeExposureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.case = synthetic_case()
        cls.catalog = yaml.safe_load((Path(__file__).resolve().parents[1] / "catalog/detections.yaml").read_text())
        c = cls.case
        context = enrich(c["bundle"], c["discovery_profile"], c["context_policy"], c["context_claims"], c["evaluated_at"])
        current = {a["asset_id"] for a in context["assets"] if a["asset_status"] == "observed_current"}
        flow = next(f for f in context["flows"] if f["to_asset_id"] in current and f["from_asset_id"] in current
                    and f["boundary_status"] in ("same_zone", "cross_zone"))
        c["asset_mappings"]["exposure_bindings"][0]["asset"] = flow["to_key"]
        cls.flow = flow["flow_id"]
        cls.risk = review(c, cls.catalog)

    def setUp(self):
        self.keys = {kind: Ed25519PrivateKey.generate() for kind in TYPES}
        self.policy = {"tenant_id": self.risk["tenant_id"], "max_age_seconds": 60, "max_correlation_seconds": 20,
                       "sources": {kind: {"key_id": kind, "public_key": b64encode(key.public_key().public_bytes_raw()).decode()}
                                   for kind, key in self.keys.items()}}
        self.request = {"binding_id": "cloud-exposure", "exposure_id": "lab-known-01", "deployment_digest": "sha256:" + "a" * 64}
        mapping = self.case["asset_mappings"]["exposure_bindings"][0]
        aid = asset_id(mapping["asset"])
        snapshot = self.case["exposure_inputs"]["records"][0]["snapshot"]
        self.binding = digest([digest(self.policy), digest(self.risk), digest(snapshot), aid, self.request])

    def receipt(self, kind, at, flow=None):
        payload = {"record_type": "runtime_exposure_observation", "contract_version": "1.0",
                   "binding_digest": self.binding, "kind": kind, "observed_at": at, "evidence_id": "fixture", "flow_id": flow}
        signature = self.keys[kind].sign(signing_message(RUNTIME_EXPOSURE_DOMAIN, payload))
        return {"key_id": kind, "payload": payload, "signature": b64encode(signature).decode()}

    def test_observation_join_has_no_exploit_or_execution_claim(self):
        observations = {"component_loaded": self.receipt("component_loaded", "2026-12-25T12:00:10Z"),
                        "connection_delivered": self.receipt("connection_delivered", "2026-12-25T12:00:15Z", self.flow)}
        result = review_observations(self.case, self.catalog, self.policy, self.request, observations)
        self.assertEqual(result["correlation_status"], "component_and_connection_observed")
        self.assertFalse(result["exploitation_established"])
        self.assertFalse(result["live_authorization"])

    def test_unknown_evidence_and_invalid_connection_stay_bounded(self):
        result = review_observations(self.case, self.catalog, self.policy, self.request, {})
        self.assertEqual(result["component_observation"], "unknown")
        self.assertEqual(result["correlation_status"], "evidence_incomplete")
        invalid = self.receipt("connection_delivered", self.case["evaluated_at"], "outside-flow")
        with self.assertRaisesRegex(ContractError, "outside_current_context"):
            review_observations(self.case, self.catalog, self.policy, self.request, {"connection_delivered": invalid})
