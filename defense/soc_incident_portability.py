"""Verify a minimized, offline incident exchange against the local journal."""
import re
from collections import Counter

from defense.discovery import require
from defense.engine import digest
from defense.inventory_adapters import exact

EXCHANGE_ID = re.compile(r"exchange-[0-9a-f]{32}")


def prepare_export(cases, case_id, exchange_id):
    require(isinstance(exchange_id, str) and EXCHANGE_ID.fullmatch(exchange_id) is not None,
            "incident_portability_invalid_exchange_id")
    case = cases.inspect(case_id)
    state = case["state"]
    projection = {"status": state["status"], "severity": state["severity"],
                  "revision": state["revision"],
                  "evidence_counts": dict(sorted(Counter(item["kind"] for item in state["evidence"]).items()))}
    package = {"record_type": "incident_portable_package", "contract_version": "1.0",
               "exchange_id": exchange_id, "projection": projection}
    binding = {"tenant_id": cases.tenant_id, "case_id": case_id, "case_anchor": case["anchor"],
               "package_digest": digest(package)}
    return {"package": package, "binding": binding}


def verify_readback(cases, case_id, exchange_id, binding, readback):
    """Require both a current source anchor and an exact destination projection."""
    prepared = prepare_export(cases, case_id, exchange_id)
    require(prepared["binding"] == binding, "incident_portability_source_changed")
    exact(readback, "record_type contract_version exchange_id package_digest projection",
          "invalid_incident_portability_readback")
    package = prepared["package"]
    require(readback["record_type"] == "incident_portable_readback" and readback["contract_version"] == "1.0"
            and readback["exchange_id"] == exchange_id and readback["package_digest"] == binding["package_digest"]
            and digest(readback["projection"]) == digest(package["projection"]),
            "incident_portability_projection_mismatch")
    report = {"record_type": "incident_portability_review", "contract_version": "1.0",
              **binding, "exchange_id": exchange_id, "readback_digest": digest(readback),
              "projection_matches": True, "live_authorization": False}
    return {**report, "review_digest": digest(report)}
