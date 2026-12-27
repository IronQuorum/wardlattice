from hashlib import sha256
import json
import unittest
from unittest.mock import MagicMock, patch

from defense.engine import ContractError
from defense.kev_collection import KEV_URL, collect_kev

NOW = "2026-12-27T12:00:00Z"


class KevCollectionTests(unittest.TestCase):
    def setUp(self):
        response = MagicMock(status=200)
        response.__enter__.return_value = response
        self.data = {"dateReleased": "2026-12-27T11:00:00Z", "count": 1,
                     "vulnerabilities": [{"cveID": "CVE-2099-0001", "dateAdded": "2026-12-27",
                                          "shortDescription": "Fixture metadata omitted from projection"}]}
        response.geturl.return_value = KEV_URL
        response.read.return_value = json.dumps(self.data).encode()
        self.response = response
        self.opener = self.enterContext(patch("defense.kev_collection.build_opener")).return_value
        self.opener.open.return_value = response
        clock = self.enterContext(patch("defense.kev_collection.datetime"))
        clock.now.return_value.strftime.return_value = NOW

    def test_fixed_origin_minimized_projection_and_original_provenance(self):
        feed, checksum, original = collect_kev("fixture-kev", 7200)
        self.assertEqual(self.opener.open.call_args.args[0].full_url, KEV_URL)
        self.assertEqual(checksum, sha256(original).hexdigest())
        self.assertEqual(feed["data"]["vulnerabilities"], [{"cveID": "CVE-2099-0001", "dateAdded": "2026-12-27"}])

    def test_unexpected_origin_and_malformed_export_deny(self):
        self.response.geturl.return_value = "https://example.invalid"
        with self.assertRaisesRegex(ContractError, "origin_unexpected"):
            collect_kev("fixture-kev", 7200)
        self.response.geturl.return_value = KEV_URL
        self.response.read.return_value = b'{"count":1,"count":2}'
        with self.assertRaises(ContractError):
            collect_kev("fixture-kev", 7200)
