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

if ! command -v lsof >/dev/null 2>&1; then
  printf 'lsof command not found; listening ports collector requires lsof\n' >&2
  exit 1
fi

err_tmp=$(mktemp)
trap 'rm -f "$err_tmp"' EXIT

lsof_out=""
rc=0
lsof_out=$(lsof -nP -iTCP -sTCP:LISTEN 2>"$err_tmp") || rc=$?

if [[ "$rc" -ne 0 && -z "$lsof_out" ]]; then
  if [[ -s "$err_tmp" ]]; then
    cat "$err_tmp" >&2
  else
    printf 'lsof exited with code %d\n' "$rc" >&2
  fi
  exit 1
fi

entries=""
seen=" "
while IFS= read -r line; do
  [[ -z "$line" ]] && continue
  [[ "$line" == COMMAND* ]] && continue

  # Extract proc (col 1), pid (col 2), and address:port before "(LISTEN)"
  proc_name=$(printf '%s\n' "$line" | awk '{print $1}')
  pid=$(printf '%s\n' "$line" | awk '{print $2}')
  [[ "$pid" =~ ^[0-9]+$ ]] || continue

  addr_field=$(printf '%s\n' "$line" | awk '{for(i=1;i<=NF;i++) if($i=="(LISTEN)") print $(i-1)}')
  if [[ -z "$addr_field" ]]; then
    addr_field=$(printf '%s\n' "$line" | awk '{print $NF}')
  fi
  port="${addr_field##*:}"
  [[ "$port" =~ ^[0-9]+$ ]] || continue

  key="${port}:${pid}:${proc_name}"
  if [[ "$seen" == *" ${key} "* ]]; then
    continue
  fi
  seen="${seen}${key} "

  escaped_proc=$(json_escape "$proc_name")
  item=$(printf '{"port":%s,"pid":%s,"proc":"%s"}' "$port" "$pid" "$escaped_proc")
  if [[ -n "$entries" ]]; then
    entries="${entries},${item}"
  else
    entries="${item}"
  fi
done <<< "$lsof_out"

printf '{"listening":[%s],"limited_visibility":true}\n' "$entries"
