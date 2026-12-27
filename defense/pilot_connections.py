"""Read-only, scoped provider checks for a Wardlattice pilot."""
import json
from pathlib import Path
import re
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener

from defense.collection_runtime import utc_now
from defense.discovery import require
from defense.engine import ContractError, _reject_nonfinite, _unique_object
from defense.inventory_adapters import exact, identifier

GITHUB_ORIGIN = "https://api.github.com"
MAX_RESPONSE = 1024 * 1024
MAX_TOKEN = 16 * 1024
NAME = re.compile(r"[a-z0-9][a-z0-9.-]{0,127}")
GITHUB_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}")
SECRET = re.compile(r"[!-~]+", re.ASCII)


class _RefuseRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _get(origin, path, authorization, ca_file):
    context = ssl.create_default_context(cafile=ca_file)
    opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context), _RefuseRedirects())
    headers = {"Authorization": authorization, "Accept": "application/json", "User-Agent": "Wardlattice-Pilot"}
    request = Request(origin + path, headers=headers, method="GET")
    try:
        with opener.open(request, timeout=8) as response:
            require(response.status == 200 and response.geturl() == origin + path, "response_origin_unexpected")
            raw = response.read(MAX_RESPONSE + 1)
    except HTTPError as exc:
        code = exc.code
        exc.close()
        return {"http_status": code}
    except (URLError, OSError):
        raise ContractError("source_unavailable") from None
    require(len(raw) <= MAX_RESPONSE, "response_too_large")
    try:
        data = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_nonfinite)
    except (ValueError, RecursionError):
        raise ContractError("invalid_source_response") from None
    require(isinstance(data, dict), "invalid_source_response")
    return {"http_status": 200, "data": data}


def _value(value, pattern, reason):
    require(isinstance(value, str) and pattern.fullmatch(value) and not value.endswith(".")
            and ".." not in value, reason)


def _origin(value):
    require(isinstance(value, str) and 1 <= len(value) <= 256 and value.isascii()
            and all(33 <= ord(c) < 127 for c in value), "invalid_pilot_origin")
    try:
        parsed = urlsplit(value)
        require(parsed.scheme == "https" and parsed.hostname and parsed.netloc and not parsed.username
                and parsed.password is None and parsed.path == "" and not parsed.query and not parsed.fragment
                and "\\" not in parsed.netloc and "%" not in parsed.netloc
                and (parsed.port is None or 1 <= parsed.port <= 65535), "invalid_pilot_origin")
    except ValueError:
        raise ContractError("invalid_pilot_origin") from None


def _credential(path):
    require(isinstance(path, str) and path.startswith("/") and 1 < len(path) <= 512, "invalid_credential_path")
    try:
        with Path(path).open("rb") as stream:
            raw = stream.read(MAX_TOKEN + 1)
        token = raw.decode("ascii").rstrip("\r\n")
        require(0 < len(raw) <= MAX_TOKEN and SECRET.fullmatch(token), "invalid_credential_file")
    except (OSError, UnicodeError):
        raise ContractError("credentials_unavailable") from None
    return token


def _config(config):
    exact(config, "record_type contract_version tenant_id github kubernetes elastic", "invalid_pilot_config")
    require(config["record_type"] == "enterprise_pilot_config" and config["contract_version"] == "1.0",
            "invalid_pilot_config")
    identifier(config["tenant_id"])
    github, kube, elastic = (config[x] for x in ("github", "kubernetes", "elastic"))
    exact(github, "owner repository owner_id repository_id token_file", "invalid_pilot_github_config")
    for field in ("owner", "repository"):
        _value(github[field], GITHUB_NAME, "invalid_github_repository_name")
    require(all(type(github[x]) is int and 0 < github[x] <= 2**63 - 1
                for x in ("owner_id", "repository_id")), "invalid_github_pilot_ids")
    exact(kube, "origin token_file ca_file application workload", "invalid_pilot_kube_config")
    for field in ("application", "workload"):
        scope = kube[field]
        exact(scope, "namespace name uid", "invalid_pilot_kube_scope")
        for name in ("namespace", "name"):
            _value(scope[name], NAME, "invalid_pilot_kube_name")
        identifier(scope["uid"], "native_id")
    exact(elastic, "origin token_file ca_file api_key_id index", "invalid_pilot_elastic_config")
    _value(elastic["index"], NAME, "invalid_pilot_index_name")
    identifier(elastic["api_key_id"], "native_id")
    for source in (kube, elastic):
        _origin(source["origin"])
        ca_file = source["ca_file"]
        require(ca_file is None or (isinstance(ca_file, str) and ca_file.startswith("/") and len(ca_file) <= 512),
                "invalid_pilot_ca_file")


def _request(transport, origin, path, authorization, ca_file=None):
    result = transport(origin, path, authorization, ca_file)
    require(isinstance(result, dict), "invalid_source_response")
    status = result.get("http_status")
    require(status not in (401, 403), "source_access_denied")
    require(status != 404, "source_not_found")
    require(status == 200, "source_unavailable")
    require(isinstance(result.get("data"), dict), "invalid_source_response")
    return result["data"]


def _github(config, authorization, transport):
    name = config["owner"] + "/" + config["repository"]
    for page in range(1, 11):
        data = _request(transport, GITHUB_ORIGIN, f"/installation/repositories?per_page=30&page={page}", authorization)
        repositories = data.get("repositories")
        require(isinstance(repositories, list) and len(repositories) <= 30
                and all(isinstance(row, dict) for row in repositories), "invalid_source_response")
        for row in repositories:
            if row.get("full_name") != name:
                continue
            owner = row.get("owner")
            require(type(row.get("id")) is int and row["id"] == config["repository_id"]
                    and isinstance(owner, dict) and type(owner.get("id")) is int
                    and owner["id"] == config["owner_id"], "source_scope_mismatch")
            return
        if len(repositories) < 30:
            break
    raise ContractError("source_scope_not_confirmed")


def _kube(config, authorization, transport, resource):
    scope = config[resource]
    prefix, plural, kind = (("/apis/argoproj.io/v1alpha1", "applications", "Application") if resource == "application"
                            else ("/apis/apps/v1", "deployments", "Deployment"))
    path = f"{prefix}/namespaces/{scope['namespace']}/{plural}/{scope['name']}"
    data = _request(transport, config["origin"], path, authorization, config["ca_file"])
    meta = data.get("metadata")
    require(data.get("kind") == kind and isinstance(meta, dict)
            and all(meta.get(key) == scope[key] for key in ("namespace", "name", "uid")), "source_scope_mismatch")


def _elastic(config, authorization, transport):
    origin, ca = config["origin"], config["ca_file"]
    subject = _request(transport, origin, "/_security/_authenticate", authorization, ca)
    key = subject.get("api_key")
    require(subject.get("authentication_type") == "api_key" and isinstance(key, dict)
            and key.get("id") == config["api_key_id"], "source_scope_mismatch")
    counted = _request(transport, origin, "/" + config["index"] + "/_count?terminate_after=1", authorization, ca)
    shards = counted.get("_shards")
    require(type(counted.get("count")) is int and counted["count"] >= 0
            and isinstance(shards, dict) and type(shards.get("failed")) is int and shards["failed"] == 0,
            "source_count_incomplete")


def check_connections(config, *, transport=_get, credentials=_credential, clock=utc_now):
    """Report scoped access using fixed GET requests without printing provider data."""
    _config(config)
    providers = (
        ("github", "github", "Bearer", _github, ()),
        ("argo_cd", "kubernetes", "Bearer", _kube, ("application",)),
        ("eks", "kubernetes", "Bearer", _kube, ("workload",)),
        ("elastic", "elastic", "ApiKey", _elastic, ()),
    )
    results = []
    valid_reasons = {"invalid_credential_path", "invalid_credential_file", "credentials_unavailable",
                     "response_origin_unexpected", "source_unavailable", "response_too_large", "invalid_source_response",
                     "source_access_denied", "source_not_found", "source_scope_mismatch", "source_scope_not_confirmed",
                     "source_count_incomplete"}
    for provider, source, scheme, probe, args in providers:
        target = config[source]
        try:
            probe(target, scheme + " " + credentials(target["token_file"]), transport, *args)
            result = {"provider": provider, "status": "ready", "reason": None}
        except (ContractError, OSError, ValueError) as exc:
            reason = str(exc) if isinstance(exc, ContractError) and str(exc) in valid_reasons else "source_unavailable"
            result = {"provider": provider, "status": "review_required", "reason": reason}
        results.append(result)
    return {"record_type": "pilot_connection_review", "contract_version": "1.0", "tenant_id": config["tenant_id"],
            "checked_at": clock(), "status": "ready" if all(r["status"] == "ready" for r in results) else "review_required",
            "connections": results, "live_authorization": False}
