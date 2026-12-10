#!/usr/bin/env bash
set -euo pipefail

# Create a 300 MB sparse disk image (SentinelChaos), mount it, fill ~96% with dd, and clean up on exit.
ACTION="${1:-run}"
IMG_DIR="${2:-/tmp/sentinel_chaos_img}"
IMG_PATH="${IMG_DIR}/SentinelChaos.sparseimage"
VOL_PATH="/Volumes/SentinelChaos"

cleanup() {
  if [ -d "${VOL_PATH}" ]; then
    hdiutil detach "${VOL_PATH}" -force >/dev/null 2>&1 || true
  fi
  rm -rf "${IMG_DIR}"
}

if [ "${ACTION}" = "cleanup" ]; then
  cleanup
  echo "DISK_SANDBOX_CLEANED"
  exit 0
fi

trap cleanup EXIT INT TERM

mkdir -p "${IMG_DIR}"
if [ -d "${VOL_PATH}" ]; then
  hdiutil detach "${VOL_PATH}" -force >/dev/null 2>&1 || true
fi
rm -f "${IMG_PATH}"

hdiutil create -size 300m -type SPARSE -fs APFS -volname SentinelChaos "${IMG_PATH}" >/dev/null
hdiutil attach "${IMG_PATH}" -nobrowse >/dev/null

CACHE_DIR="${VOL_PATH}/chaos_cache"
mkdir -p "${CACHE_DIR}"

# Fill ~270 MB into chaos_cache so free space drops to ~4% (~96% full)
dd if=/dev/zero of="${CACHE_DIR}/fill_blob.bin" bs=1048576 count=270 >/dev/null 2>&1 || true
echo "DISK_SANDBOX_READY mount=${VOL_PATH} cache=${CACHE_DIR}"

# Hold mounted until caller kills us or timeout expires
sleep "${3:-90}" &
wait "$!" 2>/dev/null || true
