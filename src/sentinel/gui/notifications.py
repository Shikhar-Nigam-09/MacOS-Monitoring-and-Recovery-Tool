"""Safe macOS osascript notifications with persistence, de-duplication, and rate limiting."""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

_FIXED_APPLESCRIPT = """on run argv
  set nTitle to item 1 of argv
  set nMsg to item 2 of argv
  display notification nMsg with title nTitle
end run
"""


def send_macos_notification(title: str, message: str, timeout_seconds: float = 5.0) -> bool:
    """Send a macOS notification passing title/message via osascript ARGV (no interpolation)."""
    try:
        proc = subprocess.run(
            ["osascript", "-", str(title), str(message)],
            input=_FIXED_APPLESCRIPT,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
            shell=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


class NotificationTracker:
    """Tracks notified incidents across restarts and enforces a 30s rate limit."""

    def __init__(
        self,
        state_path: Path,
        min_interval_seconds: float = 30.0,
        sender: Callable[[str, str], bool] = send_macos_notification,
    ) -> None:
        self.state_path = state_path
        self.min_interval_seconds = min_interval_seconds
        self.sender = sender
        self.muted: bool = False
        self.last_sent_ts: float = 0.0
        self.notified_open: set[str] = set()
        self.notified_resolved: set[str] = set()
        self._load()

    def _load(self) -> None:
        if not self.state_path.exists():
            return
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                self.notified_open = {str(x) for x in data.get("open", [])}
                self.notified_resolved = {str(x) for x in data.get("resolved", [])}
                self.muted = bool(data.get("muted", False))
        except (OSError, json.JSONDecodeError):
            pass

    def save(self) -> None:
        """Persist notified incident IDs atomically (0600)."""
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "open": sorted(self.notified_open)[-500:],
            "resolved": sorted(self.notified_resolved)[-500:],
            "muted": self.muted,
        }
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload), encoding="utf-8")
        with contextlib.suppress(OSError):
            os.chmod(tmp, 0o600)
        os.replace(tmp, self.state_path)

    def set_muted(self, muted: bool) -> None:
        self.muted = muted
        self.save()

    def process_incidents(
        self,
        incidents: list[dict[str, Any]],
        now_ts: float | None = None,
    ) -> list[tuple[str, str]]:
        """Emit at most 1 notification per 30s for newly opened/resolved warning|critical incidents."""
        now = now_ts if now_ts is not None else time.time()
        sent: list[tuple[str, str]] = []
        changed = False

        for inc in incidents:
            inc_id = str(inc.get("id") or "")
            sev = str(inc.get("severity") or "info").lower()
            status = str(inc.get("status") or "open").lower()
            title = str(inc.get("title") or inc_id)
            if not inc_id or sev not in ("warning", "critical"):
                continue

            if status in ("open", "captured", "healing"):
                if inc_id not in self.notified_open:
                    if not self.muted and (now - self.last_sent_ts) >= self.min_interval_seconds:
                        n_title = f"Sentinel [{sev.upper()}]"
                        if self.sender(n_title, title):
                            self.last_sent_ts = now
                            sent.append((n_title, title))
                            self.notified_open.add(inc_id)
                            changed = True
                    elif self.muted:
                        self.notified_open.add(inc_id)
                        changed = True
            elif (
                status == "resolved"
                and inc_id in self.notified_open
                and inc_id not in self.notified_resolved
            ):
                if not self.muted and (now - self.last_sent_ts) >= self.min_interval_seconds:
                    n_title = "Sentinel [RESOLVED]"
                    if self.sender(n_title, title):
                        self.last_sent_ts = now
                        sent.append((n_title, title))
                        self.notified_resolved.add(inc_id)
                        changed = True
                elif self.muted:
                    self.notified_resolved.add(inc_id)
                    changed = True

        if changed:
            self.save()
        return sent
