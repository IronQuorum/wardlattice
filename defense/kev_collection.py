"""Read a bounded CISA KEV metadata snapshot from its official mirror."""
from datetime import datetime, timezone
from hashlib import sha256
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
import json

from defense.engine import ContractError, _reject_float, _reject_nonfinite, _unique_object
from defense.intelligence import parse_kev
from defense.inventory_adapters import identifier

KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
MAX_BYTES = 8 * 1024 * 1024


class _RefuseRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        """The feed authority and path are fixed."""
        return None


def collect_kev(source_id, max_age_seconds):
    """Return a minimal feed, original checksum and original bytes for custody."""
    identifier(source_id)
    if type(max_age_seconds) is not int or not 1 <= max_age_seconds <= 366 * 86400:
        raise ContractError("invalid_kev_collection_age")
    opener = build_opener(ProxyHandler({}), _RefuseRedirect())
    request = Request(KEV_URL, headers={"Accept": "application/json", "User-Agent": "wardlattice-kev-reader/1"})
    try:
        with opener.open(request, timeout=10) as response:
            if response.status != 200 or response.geturl() != KEV_URL:
                raise ContractError("kev_collection_origin_unexpected")
            data = response.read(MAX_BYTES + 1)
    except HTTPError as exc:
        exc.close()
        raise ContractError("kev_collection_unavailable") from None
    except OSError:
        raise ContractError("kev_collection_unavailable") from None
    if len(data) > MAX_BYTES:
        raise ContractError("kev_collection_document_too_large")
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object,
                         parse_constant=_reject_nonfinite, parse_float=_reject_float)
    except (UnicodeError, ValueError, RecursionError):
        raise ContractError("invalid_kev_collection_document") from None
    at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    parse_kev(doc, at, max_age_seconds)
    projection = {"dateReleased": doc["dateReleased"], "count": doc["count"],
                  "vulnerabilities": [{"cveID": row["cveID"], "dateAdded": row["dateAdded"]}
                                      for row in doc["vulnerabilities"]]}
    return {"source_id": source_id, "observed_at": at, "data": projection}, sha256(data).hexdigest(), data
