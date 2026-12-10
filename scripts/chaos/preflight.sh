#!/usr/bin/env bash
set -euo pipefail

# Preflight safety checks before running any chaos scenario:
# 1) Primary disk free space > 5 GB
# 2) macOS memory pressure is normal
# 3) Battery is AC-connected or > 30%

avail_kb=$(df -k / | awk 'NR==2 {print $4}')
min_kb=$((5 * 1024 * 1024))
if [ "${avail_kb}" -le "${min_kb}" ]; then
  echo "PREFLIGHT FAIL: free space on / is ${avail_kb} KB (need > ${min_kb} KB)" >&2
  exit 1
fi

if command -v memory_pressure >/dev/null 2>&1; then
  mp_out=$(memory_pressure -Q 2>/dev/null || true)
  if grep -qiE "warn|critical" <<< "${mp_out}"; then
    echo "PREFLIGHT FAIL: memory pressure is not normal: ${mp_out}" >&2
    exit 1
  fi
fi

if command -v pmset >/dev/null 2>&1; then
  batt_out=$(pmset -g batt 2>/dev/null || true)
  if ! grep -qi "AC Power" <<< "${batt_out}"; then
    pct=$(echo "${batt_out}" | grep -Eo '[0-9]+%' | head -n 1 | tr -d '%' || echo "100")
    if [ -n "${pct}" ] && [ "${pct}" -le 30 ]; then
      echo "PREFLIGHT FAIL: on battery at ${pct}% (need > 30% or AC power)" >&2
      exit 1
    fi
  fi
fi

echo "PREFLIGHT OK: free_kb=${avail_kb}, memory_pressure=normal, power=ok"
