from base64 import b64encode
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from defense.engine import ContractError, digest
from defense.intelligence_acquisition import reassess_acquired
from defense.signed_approval import INTELLIGENCE_FEED_DOMAIN, signing_message

FIXTURES = Path(__file__).resolve().parents[1] / "defense" / "intelligence_examples"
AT = "2026-12-25T12:00:30Z"


class IntelligenceAcquisitionTests(unittest.TestCase):
    def setUp(self):
        self.base, self.profile, self.bundle = [json.loads((FIXTURES / (name + ".json")).read_text())
                                               for name in ("base", "profile", "bundle")]
        keys = {kind: Ed25519PrivateKey.generate() for kind in self.bundle["feeds"]}
        self.policy = {"scope": self.base["scope"], "max_receipt_seconds": 3600,
                       "sources": {kind: {"source_id": feed["source_id"], "key_id": "fixture-" + kind,
                                          "public_key": b64encode(keys[kind].public_key().public_bytes_raw()).decode()}
                                   for kind, feed in self.bundle["feeds"].items()}}
        self.checkpoint = {"policy_digest": digest(self.policy), "cursors": {}}
        self.receipts = {}
        for kind, feed in self.bundle["feeds"].items():
            payload = {"record_type": "intelligence_feed_receipt", "contract_version": "1.0",
                       "policy_digest": digest(self.policy), "kind": kind, "source_id": feed["source_id"],
                       "sequence": 1, "observed_at": feed["observed_at"], "issued_at": AT,
                       "expires_at": "2026-12-25T12:01:00Z", "feed_digest": digest(feed), "original_sha256": "a" * 64}
            signature = keys[kind].sign(signing_message(INTELLIGENCE_FEED_DOMAIN, payload))
            self.receipts[kind] = {"key_id": "fixture-" + kind, "payload": payload, "signature": b64encode(signature).decode()}

    def test_evidence_provenance_and_monotonic_checkpoint(self):
        result = reassess_acquired(self.base, self.profile, self.bundle, AT, self.policy, self.receipts, self.checkpoint)
        provenance = result["acquisition_provenance"]
        self.assertIn("kev", provenance["feeds"])
        self.assertFalse(result["execution"]["live_authorization"])
        with self.assertRaisesRegex(ContractError, "replayed"):
            reassess_acquired(self.base, self.profile, self.bundle, AT, self.policy, self.receipts,
                              provenance["next_checkpoint"])

    def test_modified_feed_does_not_match_signed_receipt(self):
        self.bundle["feeds"]["advisories"]["data"]["records"] = []
        with self.assertRaisesRegex(ContractError, "receipt_mismatch"):
            reassess_acquired(self.base, self.profile, self.bundle, AT, self.policy, self.receipts, self.checkpoint)


    def test_cli_requires_all_receipt_inputs_and_emits_checkpoint(self):
        root = FIXTURES.parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            extra = []
            for option, document in (("acquisition-policy", self.policy), ("acquisition-receipts", self.receipts),
                                     ("acquisition-checkpoint", self.checkpoint)):
                path = directory / (option + ".json")
                path.write_text(json.dumps(document), encoding="utf-8")
                extra.extend(("--" + option, str(path)))
            base = [sys.executable, str(root / "scripts/run_vulnerability_intelligence.py"),
                    "--base", str(FIXTURES / "base.json"), "--profile", str(FIXTURES / "profile.json"),
                    "--bundle", str(FIXTURES / "bundle.json"), "--at", AT]
            success = subprocess.run(base + extra, capture_output=True, text=True, check=True)
            result = json.loads(success.stdout)
            self.assertEqual(result["acquisition_provenance"]["next_checkpoint"]["cursors"]["kev"], 1)
            incomplete = subprocess.run(base + extra[:2], capture_output=True, text=True)
            self.assertEqual(incomplete.returncode, 2)
            self.assertIn("intelligence_acquisition_inputs_required", incomplete.stderr)
