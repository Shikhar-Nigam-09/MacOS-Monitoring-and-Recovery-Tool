"""Lightweight thread-safe task timer for daemon self-profiling."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass


@dataclass
class _TaskStats:
    count: int = 0
    total_wall_ms: float = 0.0
    max_wall_ms: float = 0.0
    total_cpu_ms: float = 0.0
    max_cpu_ms: float = 0.0


class TaskProfiler:
    """Aggregates per-task wall and process CPU durations with minimal overhead."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._stats: dict[str, _TaskStats] = {}

    @contextmanager
    def measure(self, task: str) -> Iterator[None]:
        """Time a block's wall-clock and process CPU duration."""
        w0 = time.perf_counter()
        c0 = time.process_time()
        try:
            yield
        finally:
            wall_ms = max(0.0, (time.perf_counter() - w0) * 1000.0)
            cpu_ms = max(0.0, (time.process_time() - c0) * 1000.0)
            with self._lock:
                st = self._stats.get(task)
                if st is None:
                    self._stats[task] = _TaskStats(
                        count=1,
                        total_wall_ms=wall_ms,
                        max_wall_ms=wall_ms,
                        total_cpu_ms=cpu_ms,
                        max_cpu_ms=cpu_ms,
                    )
                else:
                    st.count += 1
                    st.total_wall_ms += wall_ms
                    if wall_ms > st.max_wall_ms:
                        st.max_wall_ms = wall_ms
                    st.total_cpu_ms += cpu_ms
                    if cpu_ms > st.max_cpu_ms:
                        st.max_cpu_ms = cpu_ms

    def flush_metric_rows(self, ts: float) -> list[tuple[float, str, str, float]]:
        """Drain accumulated stats into metric rows for SQLite persistence."""
        with self._lock:
            if not self._stats:
                return []
            snapshot = self._stats
            self._stats = {}

        rows: list[tuple[float, str, str, float]] = []
        for task, st in snapshot.items():
            lbl = json.dumps({"task": task}, sort_keys=True)
            rows.append((ts, "sentinel_task_ms", lbl, round(st.total_wall_ms, 3)))
            rows.append((ts, "sentinel_task_cpu_ms", lbl, round(st.total_cpu_ms, 3)))
            rows.append((ts, "sentinel_task_count", lbl, float(st.count)))
            rows.append((ts, "sentinel_task_max_ms", lbl, round(st.max_wall_ms, 3)))
        return rows

    def snapshot_summary(self, limit: int = 10) -> list[dict[str, float | int | str]]:
        """Return current top tasks sorted by CPU time without draining stats."""
        with self._lock:
            items: list[dict[str, float | int | str]] = [
                {
                    "task": task,
                    "count": st.count,
                    "cpu_ms": round(st.total_cpu_ms, 3),
                    "wall_ms": round(st.total_wall_ms, 3),
                    "mean_wall_ms": round(st.total_wall_ms / max(1, st.count), 3),
                    "max_wall_ms": round(st.max_wall_ms, 3),
                }
                for task, st in self._stats.items()
            ]
        items.sort(key=lambda r: float(r["cpu_ms"]), reverse=True)
        return items[:limit]
