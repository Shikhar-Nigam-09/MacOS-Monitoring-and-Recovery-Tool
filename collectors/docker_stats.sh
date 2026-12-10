#!/usr/bin/env bash
set -euo pipefail

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\t'/\\t}"
  printf '%s' "$s"
}

if ! command -v docker >/dev/null 2>&1; then
  printf '{"available":false,"containers":[],"reason":"docker CLI not installed"}\n'
  exit 0
fi

if ! docker info >/dev/null 2>&1; then
  printf '{"available":false,"containers":[],"reason":"docker daemon not reachable"}\n'
  exit 0
fi

stats_out=$(docker stats --no-stream --format '{{.Name}}\t{{.CPUPerc}}\t{{.MemPerc}}' 2>/dev/null || true)

entries=""
while IFS=$'\t' read -r cname cstate; do
  [[ -z "$cname" ]] && continue
  ccpu="0.00%"
  cmem="0.00%"
  if [[ -n "$stats_out" ]]; then
    stat_line=$(printf '%s\n' "$stats_out" | awk -F'\t' -v n="$cname" '$1 == n {print $2 "\t" $3; exit}')
    if [[ -n "$stat_line" ]]; then
      ccpu="${stat_line%%$'\t'*}"
      cmem="${stat_line#*$'\t'}"
    fi
  fi
  cpu_num="${ccpu%%%}"
  mem_num="${cmem%%%}"
  [[ "$cpu_num" =~ ^[0-9]+(\.[0-9]+)?$ ]] || cpu_num="0"
  [[ "$mem_num" =~ ^[0-9]+(\.[0-9]+)?$ ]] || mem_num="0"

  item=$(printf '{"name":"%s","state":"%s","cpu_percent":%s,"mem_percent":%s}' \
    "$(json_escape "$cname")" "$(json_escape "$cstate")" "$cpu_num" "$mem_num")
  if [[ -n "$entries" ]]; then
    entries="${entries},${item}"
  else
    entries="${item}"
  fi
done < <(docker ps -a --format '{{.Names}}\t{{.State}}' 2>/dev/null || true)

printf '{"available":true,"containers":[%s]}\n' "$entries"
