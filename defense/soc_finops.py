"""Estimate tenant SOC chargeback from an offline metering period."""
from collections import defaultdict
import re

from defense.discovery import require
from defense.engine import digest, timestamp
from defense.inventory_adapters import exact, identifier, sequence

CURRENCY = re.compile("[A-Z]{3}")
UNITS = {"cpu_second", "gib_day", "request", "token", "analyst_minute"}
LIMIT = 10**12


def _quantity(value):
    require(type(value) is int and 0 <= value <= LIMIT, "invalid_soc_meter_quantity")
    return value


def assess_period(rate_card, usage):
    exact(rate_card, "record_type contract_version tenant_id rate_card_id currency starts_at expires_at rates",
          "invalid_soc_rate_card")
    exact(usage, "record_type contract_version tenant_id rate_card_digest period_start period_end "
          "budget_micros declared_actual projected", "invalid_soc_usage")
    require(rate_card["record_type"] == "soc_rate_card" and usage["record_type"] == "soc_meter_period"
            and rate_card["contract_version"] == usage["contract_version"] == "1.0"
            and rate_card["tenant_id"] == usage["tenant_id"] and usage["rate_card_digest"] == digest(rate_card),
            "soc_meter_scope_mismatch")
    identifier(rate_card["tenant_id"])
    identifier(rate_card["rate_card_id"])
    require(isinstance(rate_card["currency"], str) and CURRENCY.fullmatch(rate_card["currency"]) is not None,
            "invalid_soc_rate_currency")
    active, end, start, until = map(timestamp, (rate_card["starts_at"], rate_card["expires_at"],
                                               usage["period_start"], usage["period_end"]))
    require(active <= start < until <= end and (until - start).days < 32, "invalid_soc_meter_period")
    sequence(rate_card["rates"], 128, "soc_rate_limit")
    rates = {}
    for item in rate_card["rates"]:
        exact(item, "meter_id unit rate_micros", "invalid_soc_rate")
        key = identifier(item["meter_id"])
        unit = identifier(item["unit"])
        require(key not in rates and unit in UNITS, "invalid_soc_rate")
        rates[key] = (unit, _quantity(item["rate_micros"]))

    def estimate(rows):
        sequence(rows, 1024, "soc_usage_limit")
        seen = set()
        breakdown = defaultdict(int)
        for row in rows:
            exact(row, "cost_center meter_id unit units", "invalid_soc_meter")
            center, meter = identifier(row["cost_center"]), identifier(row["meter_id"])
            require((center, meter) not in seen and meter in rates and rates[meter][0] == row["unit"],
                    "soc_meter_missing_rate_duplicate_or_unit_mismatch")
            seen.add((center, meter))
            breakdown[center] += _quantity(row["units"]) * rates[meter][1]
        require(sum(breakdown.values()) <= 2**63 - 1, "soc_cost_overflow")
        return {"reported_rows": len(rows), "computed_micros": sum(breakdown.values()),
                "by_cost_center": dict(sorted(breakdown.items()))}

    actual, projected = estimate(usage["declared_actual"]), estimate(usage["projected"])
    budget = _quantity(usage["budget_micros"])
    report = {"record_type": "soc_cost_estimate", "contract_version": "1.0", "tenant_id": usage["tenant_id"],
              "currency": rate_card["currency"], "period_start": usage["period_start"], "period_end": usage["period_end"],
              "rate_card_digest": usage["rate_card_digest"], "usage_digest": digest(usage),
              "budget_micros": budget, "declared_actual": actual, "projected": projected,
              "declared_actual_over_budget": actual["computed_micros"] > budget,
              "projected_over_budget": projected["computed_micros"] > budget}
    return {**report, "estimate_digest": digest(report)}
