# Environment Check

Detected during **P0 (Setup)** on `2026-12-09`.

## Host Summary

| Property | Value |
|---|---|
| OS | macOS 26.0.1 (Build 25A362) — best-effort platform per PRD 3.1 |
| Kernel | Darwin 25.0.0 (`RELEASE_ARM64_T8122`, `arm64`) |
| Shell | `/bin/zsh` |
| Python | `3.13.3` |
| pip | `26.0.1` |
| git | `2.50.1` (Apple Git-155) |

## Tool Availability

| Tool | Status | Version / Path | Note for Sentinel |
|---|---|---|---|
| `python3` | available | `3.13.3` | Meets `>= 3.11` requirement |
| `pip` | available | `26.0.1` | Used to install Sentinel and dependencies in `.venv` |
| `git` | available | `2.50.1` | Required for repo management and stale-repo automation |
| `docker` | available | `29.5.3` | Enables `docker` collector and container service management |
| `rsync` | available | `openrsync` (protocol 29) | Enables backup automation (`scripts/backup.sh`) |
| `lsof` | available | `/usr/sbin/lsof` | Used by `ports.sh` on macOS (non-root `limited_visibility: true`) |
| `log` | available | `/usr/bin/log` | Used by `journal_tail.sh` on macOS (`log show --last 2m`) |
| `ss` | missing | — | Linux socket tool; macOS uses `lsof` instead |
| `journalctl` | missing | — | systemd journal; macOS uses `/usr/bin/log` instead |
| `systemctl` | missing | — | systemd service manager; daemon falls back to plain background process on macOS |
| `shellcheck` | available | `0.12.0` (`/opt/homebrew/bin/shellcheck`) | Installed via Homebrew; Bash scripts linted cleanly |
| `notify-send` | missing | — | Linux desktop notification CLI; desktop alerts will use log/webhook or macOS fallback later |
