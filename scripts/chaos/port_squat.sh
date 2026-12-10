#!/usr/bin/env bash
set -euo pipefail

# Spawn a dummy TCP listener on PORT for DURATION seconds.
PORT="${1:-3999}"
DURATION="${2:-30}"
PY_BIN="${3:-python3}"
LPID=""

cleanup() {
  if [ -n "${LPID}" ]; then
    kill -9 "${LPID}" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

"${PY_BIN}" -c "import socket, time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1', ${PORT})); s.listen(1); print('LISTENING', flush=True); time.sleep(${DURATION})" &
LPID=$!
echo "PORT_SQUAT_PID=${LPID}"
wait "${LPID}" 2>/dev/null || true
