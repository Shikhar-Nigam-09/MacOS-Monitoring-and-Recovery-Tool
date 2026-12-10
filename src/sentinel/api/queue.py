"""Thread-safe command queue bridging API requests to daemon-owned components."""

from __future__ import annotations

import queue
import threading
from dataclasses import dataclass, field
from typing import Any


@dataclass
class DaemonCommand:
    """A single queued mutating/planning command for the daemon loop."""

    cmd: str
    payload: dict[str, Any] = field(default_factory=dict)
    done: threading.Event = field(default_factory=threading.Event)
    result: dict[str, Any] | None = None
    error: str | None = None
    status_code: int = 200


class DaemonCommandQueue:
    """Thread-safe queue processed by SentinelDaemon."""

    def __init__(self, maxsize: int = 128) -> None:
        self._q: queue.Queue[DaemonCommand] = queue.Queue(maxsize=maxsize)

    def submit(self, cmd: str, payload: dict[str, Any] | None = None, timeout: float = 15.0) -> DaemonCommand:
        """Enqueue a command and block until the daemon completes it or times out."""
        item = DaemonCommand(cmd=cmd, payload=payload or {})
        try:
            self._q.put(item, timeout=1.0)
        except queue.Full:
            item.error = "Daemon command queue is full"
            item.status_code = 503
            return item
        if not item.done.wait(timeout=timeout):
            item.error = f"Timed out waiting for daemon to process '{cmd}'"
            item.status_code = 504
        return item

    def drain(self, limit: int = 16) -> list[DaemonCommand]:
        """Drain up to `limit` pending commands (called on daemon loop)."""
        out: list[DaemonCommand] = []
        for _ in range(limit):
            try:
                out.append(self._q.get_nowait())
            except queue.Empty:
                break
        return out
