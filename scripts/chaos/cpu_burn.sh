#!/usr/bin/env bash
set -euo pipefail

# Spawn N low-priority (nice 15) CPU burners for DURATION seconds.
COUNT="${1:-5}"
DURATION="${2:-40}"
PIDS=""

cleanup() {
  for p in ${PIDS}; do
    kill -9 "${p}" 2>/dev/null || true
  done
}
trap cleanup EXIT INT TERM

i=0
while [ "${i}" -lt "${COUNT}" ]; do
  nice -n 15 /usr/bin/yes >/dev/null 2>&1 &
  PIDS="${PIDS} $!"
  i=$((i + 1))
done

echo "CPU_BURN_STARTED count=${COUNT} duration=${DURATION}s"
sleep "${DURATION}" &
wait "$!" 2>/dev/null || true
