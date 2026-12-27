"""Exercise the signed projection, atomic checkpoint and compatibility."""
from base64 import b64encode
from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from defense.engine import ContractError, digest
from defense.pilot_intake import PilotEvidenceInbox, pull_elastic_page
from defense.signed_approval import PILOT_EVIDENCE_DOMAIN, signing_message
from defense.telemetry_assurance import assess
from scripts.run_synthetic_release_case import _case_inputs
from scripts.run_synthetic_release_review import synthetic_release_inputs

ROOT = Path(__file__).resolve().parents[1]
AT = "2026-12-25T12:00:45Z"


class PilotEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        config, _, self.lineage_policy, cycles, releases, _ = synthetic_release_inputs()
        self.cycle = cycles[1]
        tenant = config["tenant_id"]
        triage = _case_inputs(config, self.cycle, self.lineage_policy["scope"]["workload"])
        case = self.cycle["case"]
        self.policy = {"record_type": "pilot_intake_policy", "contract_version": "1.0", "tenant_id": tenant,
                       "source_id": "fixture-elastic", "key_id": "fixture-review",
                       "public_key": b64encode(self.key.public_key().public_bytes_raw()).decode("ascii"),
                       "max_page_age_seconds": 30, "telemetry_profile_digest": digest(case["telemetry_profile"]),
                       "release_policy_digests": [digest(self.lineage_policy)]}
        self.page = {"record_type": "pilot_evidence_page", "contract_version": "1.0", "tenant_id": tenant,
                     "source_id": self.policy["source_id"], "policy_digest": digest(self.policy), "position": 1,
                     "graph_id": triage["alerts"]["graph_id"], "collected_at": AT,
                     "telemetry_profile_digest": self.policy["telemetry_profile_digest"],
                     "alerts": triage["alerts"]["records"], "delivery_receipts": case["delivery_evidence"]["receipts"],
                     "releases": [releases[1]]}
        manifest = list(yaml.safe_load_all((ROOT / "deploy/pilot/pilot.yaml").read_text()))
        self.connection = json.loads(next(i["data"]["config.json"] for i in manifest if i["kind"] == "ConfigMap"))
        self.connection["tenant_id"] = tenant

    def signed(self, **changes):
        page = self.page | changes
        signature = self.key.sign(signing_message(PILOT_EVIDENCE_DOMAIN, page))
        return {"key_id": self.policy["key_id"], "payload": page, "signature": b64encode(signature).decode("ascii")}

    def test_commit_replay_restart_and_existing_contracts(self):
        with TemporaryDirectory() as temp:
            path = Path(temp) / "inbox.sqlite"
            with PilotEvidenceInbox(path, self.policy, [self.lineage_policy]) as store:
                self.assertEqual(store.accept(self.signed(), AT)["status"], "processed")
            with PilotEvidenceInbox(path, self.policy, [self.lineage_policy]) as store:
                self.assertEqual(store.next_position(), 2)
                self.assertEqual(store.accept(self.signed(), "2026-12-25T12:03:00Z")["status"], "already_processed")
                report = store.export(self.page["graph_id"])
                self.assertEqual(report["alerts"]["records"], self.page["alerts"])
                self.assertEqual(report["release_bundles"], self.page["releases"])
                case = self.cycle["case"]
                telemetry = assess(*(case[name] for name in ("bundle", "discovery_profile", "telemetry_profile", "monitor_policy")),
                                   report["delivery"], AT)
                expected = assess(*(case[name] for name in ("bundle", "discovery_profile", "telemetry_profile", "monitor_policy")),
                                  case["delivery_evidence"], AT)
                self.assertEqual(telemetry["summary"], expected["summary"])

    def test_bad_scope_sequence_staleness_and_release_claim_do_not_advance(self):
        with PilotEvidenceInbox(":memory:", self.policy, [self.lineage_policy]) as store:
            corrupt = deepcopy(self.page["releases"])
            corrupt[0]["receipts"][0]["payload"]["statement"]["source_revision"] = "f" * 40
            for envelope, now, reason in [
                (self.signed(position=2), AT, "out_of_order"), (self.signed(tenant_id="other"), AT, "scope"),
                (self.signed(), "2026-12-25T12:03:00Z", "stale"), (self.signed(releases=corrupt), AT, "signature"),
            ]:
                with self.subTest(reason=reason), self.assertRaisesRegex(ContractError, reason):
                    store.accept(envelope, now)
                self.assertEqual(store.next_position(), 1)
            store.accept(self.signed(), AT)
            with self.assertRaisesRegex(ContractError, "replay_conflict"):
                store.accept(self.signed(alerts=[]), AT)
            self.assertEqual(store.next_position(), 2)

    def test_elastic_retrieval_reads_only_the_next_projection_document(self):
        requested = []
        def transport(_url, path, _authorization, _ca):
            requested.append(path)
            replies = {
                "/_security/_authenticate": {"authentication_type": "api_key", "api_key": {"id": "replace-key-id"}},
                "/wardlattice-pilot/_count?terminate_after=1": {"count": 1, "_shards": {"failed": 0}},
                "/wardlattice-pilot/_doc/fixture-elastic-1": {"_index": "wardlattice-pilot",
                    "_id": "fixture-elastic-1", "found": True, "_source": self.signed()},
            }
            return {"http_status": 200, "data": replies[path]}
        with PilotEvidenceInbox(":memory:", self.policy, [self.lineage_policy]) as store:
            result = pull_elastic_page(store, self.connection, AT, transport=transport, credentials=lambda _: "fixture-token")
            self.assertEqual(result["position"], 1)
            self.assertEqual(requested[-1], "/wardlattice-pilot/_doc/fixture-elastic-1")
