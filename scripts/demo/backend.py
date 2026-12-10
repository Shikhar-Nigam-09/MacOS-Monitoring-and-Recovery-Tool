"""Tiny demo HTTP server exposing /health, depending on demo db."""

from __future__ import annotations

import os
import signal
import socket
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


class _HealthHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/health":
            body = b'{"ok":true}\n'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, fmt: str, *args: object) -> None:
        print(f"[demo-backend] {fmt % args}", flush=True)


class _ReuseHTTPServer(HTTPServer):
    allow_reuse_address = True


def main() -> None:
    db_port = int(os.environ.get("DEMO_DB_PORT", "18432"))
    port = int(os.environ.get("DEMO_BACKEND_PORT", "18400"))

    # Verify dependency is reachable at startup
    try:
        with socket.create_connection(("127.0.0.1", db_port), timeout=2.0):
            pass
    except OSError as exc:
        print(f"[demo-backend] db dependency on {db_port} unreachable: {exc}", flush=True)
        sys.exit(1)

    srv = _ReuseHTTPServer(("127.0.0.1", port), _HealthHandler)
    print(f"[demo-backend] serving /health on http://127.0.0.1:{port}", flush=True)

    def _stop(_sig: int, _frame: object) -> None:
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        srv.serve_forever(poll_interval=0.3)
    except SystemExit:
        pass
    finally:
        srv.server_close()
        print("[demo-backend] stopped cleanly", flush=True)


if __name__ == "__main__":
    main()
