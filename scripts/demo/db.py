"""Tiny demo TCP listener representing a database service."""

from __future__ import annotations

import os
import signal
import socket
import sys


def main() -> None:
    port = int(os.environ.get("DEMO_DB_PORT", "18432"))
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", port))
    sock.listen(16)
    print(f"[demo-db] listening on 127.0.0.1:{port}", flush=True)

    running = True

    def _stop(_sig: int, _frame: object) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    sock.settimeout(0.5)
    while running:
        try:
            conn, _ = sock.accept()
            conn.close()
        except TimeoutError:
            continue
        except OSError:
            break
    sock.close()
    print("[demo-db] stopped cleanly", flush=True)
    sys.exit(0)


if __name__ == "__main__":
    main()
