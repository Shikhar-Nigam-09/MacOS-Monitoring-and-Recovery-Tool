#!/usr/bin/env bash
set -euo pipefail

PING_TARGET="${1:-${SENTINEL_PING_TARGET:-1.1.1.1}}"
DNS_HOST="${2:-${SENTINEL_DNS_HOST:-example.com}}"
PING_COUNT="${SENTINEL_PING_COUNT:-2}"
PING_TIMEOUT="${SENTINEL_PING_TIMEOUT:-2}"

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\t'/\\t}"
  printf '%s' "$s"
}

get_default_gateway() {
  if command -v ip >/dev/null 2>&1; then
    ip route show default 2>/dev/null | awk '/default/ {print $3; exit}' || true
  elif command -v route >/dev/null 2>&1; then
    route -n get default 2>/dev/null | awk '/gateway:/ {print $2; exit}' || true
  fi
}

run_ping() {
  local host="$1"
  local out=""
  local rc=0
  local os_name
  os_name=$(uname -s)

  if ! command -v ping >/dev/null 2>&1; then
    printf '{"target":"%s","reachable":false,"loss_percent":100,"avg_rtt_ms":null,"error":"ping not found"}' "$(json_escape "$host")"
    return
  fi

  if [[ "$os_name" == "Darwin" ]]; then
    # macOS: -t sets overall timeout in seconds, -W is ms per packet
    local wait_ms=$((PING_TIMEOUT * 1000))
    out=$(ping -c "$PING_COUNT" -t "$PING_TIMEOUT" -W "$wait_ms" "$host" 2>&1) || rc=$?
  else
    out=$(ping -c "$PING_COUNT" -W "$PING_TIMEOUT" "$host" 2>&1) || rc=$?
  fi

  local loss="100"
  if [[ "$out" =~ ([0-9]+(\.[0-9]+)?)%[[:space:]]+packet[[:space:]]+loss ]]; then
    loss="${BASH_REMATCH[1]}"
  fi

  local avg_rtt="null"
  if [[ "$out" =~ (rtt|round-trip)[[:space:]]+min/avg/max/(mdev|stddev)[[:space:]]*=[[:space:]]*[0-9.]+/([0-9.]+)/ ]]; then
    avg_rtt="${BASH_REMATCH[3]}"
  fi

  local reachable="false"
  if [[ "$rc" -eq 0 && "$loss" != "100" && "$loss" != "100.0" ]]; then
    reachable="true"
  fi

  printf '{"target":"%s","reachable":%s,"loss_percent":%s,"avg_rtt_ms":%s}' \
    "$(json_escape "$host")" "$reachable" "$loss" "$avg_rtt"
}

probe_dns() {
  local host="$1"
  local py_bin="python3"
  if ! command -v "$py_bin" >/dev/null 2>&1; then
    printf '{"host":"%s","ok":false,"duration_ms":null,"error":"python3 not found for DNS timing"}' "$(json_escape "$host")"
    return
  fi

  local result
  if result=$("$py_bin" -c '
import socket, sys, time
host = sys.argv[1]
t0 = time.monotonic()
try:
    socket.getaddrinfo(host, None)
    ms = int((time.monotonic() - t0) * 1000)
    print(f"ok {ms}")
except OSError as exc:
    ms = int((time.monotonic() - t0) * 1000)
    print(f"err {ms}")
' "$host" 2>/dev/null); then
    local status="${result%% *}"
    local ms="${result#* }"
    if [[ "$status" == "ok" ]]; then
      printf '{"host":"%s","ok":true,"duration_ms":%s}' "$(json_escape "$host")" "$ms"
    else
      printf '{"host":"%s","ok":false,"duration_ms":%s}' "$(json_escape "$host")" "$ms"
    fi
  else
    printf '{"host":"%s","ok":false,"duration_ms":null}' "$(json_escape "$host")"
  fi
}

gateway=$(get_default_gateway)
if [[ -n "$gateway" ]]; then
  gw_json=$(run_ping "$gateway")
else
  gw_json='{"target":null,"reachable":false,"loss_percent":100,"avg_rtt_ms":null,"error":"no default gateway"}'
fi

upstream_json=$(run_ping "$PING_TARGET")
dns_json=$(probe_dns "$DNS_HOST")

printf '{"gateway":%s,"upstream":%s,"dns":%s}\n' "$gw_json" "$upstream_json" "$dns_json"
