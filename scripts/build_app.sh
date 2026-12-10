#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${HOME}/Applications/Sentinel.app"
CONTENTS_DIR="${APP_DIR}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VENV_PY="${REPO_DIR}/.venv/bin/python"

if [[ ! -x "${VENV_PY}" ]]; then
  echo "Virtualenv python not found at ${VENV_PY}" >&2
  exit 1
fi

mkdir -p "${MACOS_DIR}"

cat > "${CONTENTS_DIR}/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>Sentinel</string>
  <key>CFBundleIdentifier</key>
  <string>com.sentinel.menubar</string>
  <key>CFBundleVersion</key>
  <string>0.1.0</string>
  <key>CFBundleExecutable</key>
  <string>sentinel-launcher</string>
  <key>LSUIElement</key>
  <true/>
</dict>
</plist>
PLIST

cat > "${MACOS_DIR}/sentinel-launcher" <<EOF
#!/usr/bin/env bash
set -euo pipefail
cd "${REPO_DIR}"
exec "${VENV_PY}" -m sentinel.gui.menubar "\$@"
EOF
chmod +x "${MACOS_DIR}/sentinel-launcher"

echo "Built ${APP_DIR}"
