#!/usr/bin/env bash
set -euo pipefail

LINES="${1:-${SENTINEL_JOURNAL_LINES:-20}}"
MAX_LINE_LEN=240
MAX_BYTES="${SENTINEL_JOURNAL_MAX_BYTES:-4096}"

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\t'/\\t}"
  printf '%s' "$s"
}

emit_lines_json() {
  local source_name="$1"
  local raw_output="$2"
  local entries=""
  local count=0
  local total_bytes=0

  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    [[ "$line" == Filtering\ the\ log\ data* ]] && continue
    [[ "$line" == Timestamp\ * ]] && continue
    if (( count >= LINES )); then
      break
    fi
    if (( ${#line} > MAX_LINE_LEN )); then
      line="${line:0:$((MAX_LINE_LEN - 3))}..."
    fi
    local next_bytes=$((total_bytes + ${#line}))
    if (( next_bytes > MAX_BYTES && count > 0 )); then
      break
    fi
    total_bytes=$next_bytes

    local esc
    esc=$(json_escape "$line")
    if [[ -n "$entries" ]]; then
      entries="${entries},\"${esc}\""
    else
      entries="\"${esc}\""
    fi
    count=$((count + 1))
  done <<< "$raw_output"

  printf '{"available":true,"source":"%s","count":%d,"lines":[%s]}\n' \
    "$source_name" "$count" "$entries"
}

if [[ "$(uname -s)" == "Darwin" ]] && [[ -x /usr/bin/log ]]; then
  err_tmp=$(mktemp)
  trap 'rm -f "$err_tmp"' EXIT
  out=""
  if out=$(/usr/bin/log show --last 2m --style compact --predicate 'messageType >= 16' 2>"$err_tmp"); then
    if [[ "$out" == *"Cannot run while sandboxed"* ]]; then
      printf '{"available":false,"source":null,"count":0,"lines":[],"reason":"log show blocked in sandbox"}\n'
      exit 0
    fi
    trimmed=$(printf '%s\n' "$out" | tail -n "$LINES")
    emit_lines_json "macos_log" "$trimmed"
    exit 0
  else
    reason=$(tr '\n' ' ' < "$err_tmp" | head -c 200)
    [[ -z "$reason" ]] && reason="macos log show failed"
    printf '{"available":false,"source":null,"count":0,"lines":[],"reason":"%s"}\n' "$(json_escape "$reason")"
    exit 0
  fi
fi

if command -v journalctl >/dev/null 2>&1; then
  if out=$(journalctl -p warning..emerg -n "$LINES" --no-pager -o short-iso 2>/dev/null); then
    emit_lines_json "journalctl" "$out"
    exit 0
  fi
fi

if command -v dmesg >/dev/null 2>&1; then
  if out=$(dmesg 2>/dev/null | grep -iE 'error|warn|fail|panic|oom' | tail -n "$LINES"); then
    emit_lines_json "dmesg" "$out"
    exit 0
  fi
fi

printf '{"available":false,"source":null,"count":0,"lines":[],"reason":"log/journalctl/dmesg unavailable or require privileges"}\n'
