#!/usr/bin/env python3
"""Run a local canary responder behind a separately controlled gateway."""
import argparse
from base64 import b64decode
from http.server import BaseHTTPRequestHandler
import json
from pathlib import Path
import re
import sqlite3
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from defense.ai_decoy import DecoyJournal
from defense.collection_runtime import utc_now
from defense.engine import ContractError, load_json, _unique_object
from defense.pilot_http import PilotHTTPServer


def responder(journal):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            return

        def setup(self):
            super().setup()
            self.connection.settimeout(5)

        def do_GET(self):
            try:
                values = self.headers.get_all("X-Wardlattice-Canary-Ticket") or []
                if self.path != "/canary" or len(values) != 1 or not re.fullmatch(r"[A-Za-z0-9_=-]{1,4096}", values[0]):
                    raise ContractError("decoy_ticket_required")
                raw = b64decode(values[0], altchars=b"-_", validate=True)
                ticket = json.loads(raw, object_pairs_hook=_unique_object)
                visit = journal.redeem(ticket, utc_now())
                code, body = 200, visit["response"]
            except (ValueError, TypeError, RecursionError, sqlite3.Error, TimeoutError):
                code, body = 404, {"status": "unavailable"}
            content = json.dumps(body, sort_keys=True).encode("utf-8")
            self.send_response(code)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
    return Handler


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--port", type=int, default=8081)
    parser.add_argument("--bind", choices=("127.0.0.1", "0.0.0.0"), default="127.0.0.1")
    parser.add_argument("command", choices=("serve", "stop"))
    args = parser.parse_args(argv)
    try:
        with DecoyJournal(args.database, load_json(args.policy)) as journal:
            if args.command == "stop":
                journal.stop()
            else:
                with PilotHTTPServer((args.bind, args.port), responder(journal)) as server:
                    server.serve_forever()
    except KeyboardInterrupt:
        return 0
    except (ValueError, sqlite3.Error, OSError) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, ContractError) else "decoy_configuration_invalid"), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
