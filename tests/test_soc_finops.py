import unittest

from defense.engine import ContractError, digest
from defense.soc_finops import assess_period

START = "2026-12-01T00:00:00Z"
END = "2027-01-01T00:00:00Z"


class SocFinOpsTests(unittest.TestCase):
    def setUp(self):
        self.card = {"record_type": "soc_rate_card", "contract_version": "1.0", "tenant_id": "tenant-a",
                     "rate_card_id": "card", "currency": "USD", "starts_at": START, "expires_at": END,
                     "rates": [{"meter_id": "analyst", "unit": "analyst_minute", "rate_micros": 200000}]}
        self.row = {"cost_center": "soc", "meter_id": "analyst", "unit": "analyst_minute", "units": 2}
        self.usage = {"record_type": "soc_meter_period", "contract_version": "1.0", "tenant_id": "tenant-a",
                      "rate_card_digest": digest(self.card), "period_start": START, "period_end": END,
                      "budget_micros": 500000, "declared_actual": [self.row], "projected": [self.row | {"units": 3}]}

    def test_uses_exact_integer_microcurrency_and_separate_forecast(self):
        result = assess_period(self.card, self.usage)
        self.assertEqual(result["declared_actual"]["computed_micros"], 400000)
        self.assertEqual(result["projected"]["computed_micros"], 600000)
        self.assertFalse(result["declared_actual_over_budget"])
        self.assertTrue(result["projected_over_budget"])

    def test_rejects_duplicate_meter_rows_unit_mismatch_and_tenant_drift(self):
        for invalid in (self.usage | {"tenant_id": "tenant-b"},
                        self.usage | {"declared_actual": [self.row, self.row]},
                        self.usage | {"declared_actual": [self.row | {"unit": "request"}]},
                        self.usage | {"projected": [self.row | {"units": True}]}):
            with self.subTest(invalid=invalid), self.assertRaises(ContractError):
                assess_period(self.card, invalid)
