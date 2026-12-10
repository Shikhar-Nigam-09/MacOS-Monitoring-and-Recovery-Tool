"""Thread-safe in-memory flight recorder ring buffer with atomic gzipped persistence."""

from __future__ import annotations

import gzip
import json
import os
import tempfile
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

from sentinel.collectors.processes import redact_cmdline
from sentinel.profiler import TaskProfiler


def _redact_snapshot_value(obj: Any) -> Any:
    """Recursively apply secret redaction to all strings (and truncate cmdline) in a snapshot."""
    if isinstance(obj, str):
        return redact_cmdline(obj, max_len=None)
    if isinstance(obj, dict):
        return {
            k: (
                redact_cmdline(v, max_len=200)
                if k == "cmdline" and isinstance(v, str)
                else _redact_snapshot_value(v)
            )
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [_redact_snapshot_value(item) for item in obj]
    return obj


class RingBuffer:
    """Thread-safe rolling window of per-tick system snapshots."""

    def __init__(self, window_seconds: int = 300, max_entries: int = 600) -> None:
        self.window_seconds = max(1, window_seconds)
        self.max_entries = max(1, max_entries)
        self._buf: deque[dict[str, Any]] = deque(maxlen=self.max_entries)
        self._lock = threading.Lock()

    def append(self, snapshot: dict[str, Any]) -> None:
        """Append a redacted snapshot (must contain or receive 'ts') and evict expired entries."""
        entry = _redact_snapshot_value(dict(snapshot))
        if "ts" not in entry:
            entry["ts"] = time.time()
        ts = float(entry["ts"])
        cutoff = ts - self.window_seconds

        with self._lock:
            self._buf.append(entry)
            while self._buf and float(self._buf[0].get("ts", 0.0)) < cutoff:
                self._buf.popleft()

    def window(self, seconds: float) -> list[dict[str, Any]]:
        """Return snapshots within the last `seconds`."""
        with self._lock:
            if not self._buf:
                return []
            anchor = float(self._buf[-1].get("ts", time.time()))
            cutoff = anchor - max(0.0, seconds)
            return [dict(s) for s in self._buf if float(s.get("ts", 0.0)) >= cutoff]

    def dump(self) -> list[dict[str, Any]]:
        """Return all snapshots currently held in the ring buffer."""
        with self._lock:
            return [dict(s) for s in self._buf]

    @property
    def size(self) -> int:
        """Return current number of snapshots in the buffer."""
        with self._lock:
            return len(self._buf)

    @property
    def oldest(self) -> float | None:
        """Return timestamp of the oldest snapshot, or None if empty."""
        with self._lock:
            return float(self._buf[0]["ts"]) if self._buf else None

    @property
    def newest(self) -> float | None:
        """Return timestamp of the newest snapshot, or None if empty."""
        with self._lock:
            return float(self._buf[-1]["ts"]) if self._buf else None

    def flush_to_file(
        self,
        path: Path,
        now_ts: float | None = None,
        profiler: TaskProfiler | None = None,
        redact: bool = True,
    ) -> None:
        """Atomically write ring buffer snapshots to a gzipped JSON file (level 1 for speed)."""
        path.parent.mkdir(parents=True, exist_ok=True)
        if redact:
            if profiler is not None:
                with profiler.measure("ring_buffer.flush_redact"):
                    snapshots = _redact_snapshot_value(self.dump())
            else:
                snapshots = _redact_snapshot_value(self.dump())
        else:
            snapshots = self.dump()

        payload = {
            "flushed_at": now_ts if now_ts is not None else time.time(),
            "window_seconds": self.window_seconds,
            "snapshots": snapshots,
        }
        if profiler is not None:
            with profiler.measure("ring_buffer.flush_json"):
                raw_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        else:
            raw_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")

        fd, tmp_name = tempfile.mkstemp(prefix=".buffer-", suffix=".tmp", dir=str(path.parent))
        tmp_path = Path(tmp_name)
        try:
            if profiler is not None:
                with (
                    profiler.measure("ring_buffer.flush_gzip"),
                    os.fdopen(fd, "wb") as fh,
                    gzip.GzipFile(fileobj=fh, mode="wb", compresslevel=1) as gz,
                ):
                    gz.write(raw_bytes)
            else:
                with (
                    os.fdopen(fd, "wb") as fh,
                    gzip.GzipFile(fileobj=fh, mode="wb", compresslevel=1) as gz,
                ):
                    gz.write(raw_bytes)
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, path)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise

    def restore_from_file(
        self,
        path: Path,
        max_age_seconds: float = 300.0,
        now_ts: float | None = None,
    ) -> int:
        """Restore snapshots from a gzipped snapshot file if it is fresh (< max_age_seconds)."""
        if not path.exists() or not path.is_file():
            return 0
        now = now_ts if now_ts is not None else time.time()
        try:
            with gzip.open(path, "rb") as gz:
                payload = json.loads(gz.read().decode("utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            return 0

        if not isinstance(payload, dict):
            return 0
        flushed_at = payload.get("flushed_at")
        if not isinstance(flushed_at, (int, float)):
            return 0
        if (now - float(flushed_at)) > max_age_seconds:
            return 0

        snapshots = payload.get("snapshots")
        if not isinstance(snapshots, list):
            return 0

        restored = 0
        for snap in snapshots:
            if isinstance(snap, dict) and isinstance(snap.get("ts"), (int, float)):
                self.append(snap)
                restored += 1
        return restored
