#!/usr/bin/env python3
"""Serve an authenticated local application follow-up queue."""
import argparse
from http.server import BaseHTTPRequestHandler
import json
from pathlib import Path
import re
import sqlite3
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.collection_runtime import read_cycle, utc_now
from defense.engine import ContractError, load_json, _reject_nonfinite, _unique_object
from defense.pilot_http import PilotHTTPServer
from defense.incident_cases import IncidentCases
from defense.inventory_adapters import exact
from defense.pilot_review_queue import PilotReviewQueue, ReviewAccess, render_review_queue

ASSIGNMENT = re.compile(r"/reviews/([0-9a-f]{64})/assignment")


def handler_for(queue):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            # Header values and untrusted query strings stay outside server logs.
            return

        def setup(self):
            super().setup()
            self.connection.settimeout(5)

        def _response(self, code, value, mime="application/json"):
            if mime == "application/json":
                value = json.dumps(value, sort_keys=True)
            body = value.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", mime + "; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
            self.send_header("Referrer-Policy", "no-referrer")
            if code == 401:
                self.send_header("WWW-Authenticate", "Bearer")
            self.end_headers()
            self.wfile.write(body)

        def _token(self):
            values = self.headers.get_all("Authorization") or []
            if len(values) != 1 or not values[0].startswith("Bearer "):
                raise ContractError("review_authentication_required")
            return values[0][7:]

        def _failure(self, exc):
            detail = str(exc) if isinstance(exc, ContractError) else "invalid_review_request"
            if not re.fullmatch("[a-z_]{1,90}", detail):
                detail = "invalid_review_request"
            if detail in ("review_authentication_required", "invalid_review_token"):
                code = 401
            elif detail in ("review_access_denied", "review_assignment_denied"):
                code = 403
            elif detail == "review_revision_conflict":
                code = 409
            else:
                code = 400
            self._response(code, {"error": detail})

        def do_GET(self):
            try:
                if self.path not in ("/reviews", "/reviews?format=html"):
                    self._response(404, {"error": "review_route_missing"})
                    return
                results = queue.list_items(self._token())
                if self.path.endswith("?format=html"):
                    self._response(200, render_review_queue(results), "text/html")
                else:
                    self._response(200, {"reviews": results})
            except (ContractError, ValueError, sqlite3.Error) as exc:
                self._failure(exc)

        def do_POST(self):
            try:
                match = ASSIGNMENT.fullmatch(self.path)
                if match is None:
                    self._response(404, {"error": "review_route_missing"})
                    return
                content_types = self.headers.get_all("Content-Type") or []
                if (len(content_types) != 1 or self.headers.get_content_type() != "application/json"
                        or self.headers.get_all("Transfer-Encoding")):
                    raise ContractError("invalid_review_content_type")
                size = self.headers.get_all("Content-Length") or []
                if len(size) != 1 or not re.fullmatch(r"[0-9]{1,4}", size[0]) or not 1 <= int(size[0]) <= 2048:
                    raise ContractError("invalid_review_body_length")
                token = self._token()
                length = int(size[0])
                raw = self.rfile.read(length)
                if len(raw) != length:
                    raise ContractError("invalid_review_body_length")
                body = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_nonfinite)
                exact(body, "owner expected_revision", "invalid_review_assignment")
                response = queue.assign(token, match[1], body["owner"], body["expected_revision"], utc_now())
                self._response(200, response)
            except (ContractError, ValueError, sqlite3.Error, RecursionError, TimeoutError) as exc:
                self._failure(exc)
    return Handler


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", required=True, type=Path)
    parser.add_argument("--access-policy", required=True, type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    register = commands.add_parser("register")
    register.add_argument("--dossier", type=Path, required=True)
    link = commands.add_parser("link-case")
    link.add_argument("--cases", type=Path, required=True)
    for option in ("dossier-digest", "case-id", "anchor"):
        link.add_argument("--" + option, required=True)
    serve = commands.add_parser("serve")
    serve.add_argument("--port", type=int, default=8080)
    serve.add_argument("--bind-address", choices=("127.0.0.1", "0.0.0.0"), default="127.0.0.1",
                       help="Use a pod-wide listener only behind controlled ingress.")
    args = parser.parse_args(argv)
    try:
        access = ReviewAccess(load_json(args.access_policy))
        with PilotReviewQueue(args.database, access) as queue:
            if args.command == "register":
                result = queue.register(read_cycle(args.dossier))
            elif args.command == "link-case":
                result = queue.link_case(IncidentCases(args.cases, access.tenant_id), args.dossier_digest,
                                         args.case_id, args.anchor)
            else:
                with PilotHTTPServer((args.bind_address, args.port), handler_for(queue)) as server:
                    server.serve_forever()
                return 0
    except KeyboardInterrupt:
        return 0
    except (ContractError, OSError, ValueError, KeyError, TypeError, sqlite3.Error, RecursionError) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, ContractError) else "invalid_review_input"), file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
