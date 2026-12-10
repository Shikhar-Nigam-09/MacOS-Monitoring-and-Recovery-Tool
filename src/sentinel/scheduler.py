"""Interval-based collector scheduler with non-overlapping pool, backoff, and sleep/wake detection."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from typing import Any

from sentinel.collectors.base import Collector, CollectorResult, run_collector_safely
from sentinel.profiler import TaskProfiler
from sentinel.store.ring_buffer import RingBuffer
from sentinel.store.writer import StorageWriter


@dataclass
class CollectorState:
    """Runtime scheduling and health state for a single collector."""

    collector: Collector
    interval_seconds: int
    next_run_mono: float
    running: bool = False
    future: Future[CollectorResult] | None = None
    last_ok_ts: float | None = None
    last_run_ts: float | None = None
    consecutive_failures: int = 0
    backoff_seconds: float = 0.0
    backoff_until_mono: float = 0.0
    last_error: str | None = None
    skipped_ticks: int = 0


class CollectorScheduler:
    """Schedules collectors at independent intervals using a bounded thread pool."""

    def __init__(
        self,
        collectors: list[Collector],
        writer: StorageWriter | None = None,
        ring_buffer: RingBuffer | None = None,
        tick_interval_seconds: float = 1.0,
        worker_pool_size: int = 4,
        backoff_base_seconds: float = 5.0,
        backoff_max_seconds: float = 300.0,
        mono_clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
        profiler: TaskProfiler | None = None,
    ) -> None:
        self.writer = writer
        self.ring_buffer = ring_buffer
        self.profiler = profiler
        self.tick_interval_seconds = max(0.1, tick_interval_seconds)
        self.backoff_base_seconds = max(1.0, backoff_base_seconds)
        self.backoff_max_seconds = max(self.backoff_base_seconds, backoff_max_seconds)
        self.mono_clock = mono_clock
        self.wall_clock = wall_clock

        self._lock = threading.Lock()
        self._pool = ThreadPoolExecutor(
            max_workers=max(1, worker_pool_size), thread_name_prefix="sentinel-col"
        )
        now_mono = self.mono_clock()
        self._states: dict[str, CollectorState] = {
            c.name: CollectorState(
                collector=c,
                interval_seconds=max(1, c.interval_seconds),
                next_run_mono=now_mono,
            )
            for c in collectors
        }
        self.latest_results: dict[str, dict[str, Any]] = {}

        self._last_tick_mono: float | None = None
        self._expected_next_tick_mono: float | None = None
        self._loop_lag_samples: int = 0
        self._loop_lag_sum_ms: float = 0.0
        self.last_loop_lag_ms: float = 0.0
        self.max_loop_lag_ms: float = 0.0
        self.sleep_gaps_detected: int = 0

    def _harvest_completed(self) -> list[CollectorResult]:
        completed: list[CollectorResult] = []
        for state in self._states.values():
            if not state.running or state.future is None or not state.future.done():
                continue
            try:
                res = state.future.result()
            except Exception as exc:  # noqa: BLE001
                res = CollectorResult(
                    name=state.collector.name,
                    ts=self.wall_clock(),
                    ok=False,
                    duration_ms=0,
                    data={},
                    error=f"{type(exc).__name__}: {exc}",
                )

            state.running = False
            state.future = None
            state.last_run_ts = res.ts
            if res.ok:
                state.last_ok_ts = res.ts
                state.consecutive_failures = 0
                state.backoff_seconds = 0.0
                state.backoff_until_mono = 0.0
                state.last_error = None
            else:
                state.consecutive_failures += 1
                state.last_error = res.error
                backoff = min(
                    self.backoff_max_seconds,
                    self.backoff_base_seconds * (2 ** (state.consecutive_failures - 1)),
                )
                state.backoff_seconds = backoff
                state.backoff_until_mono = self.mono_clock() + backoff

            self.latest_results[res.name] = res.model_dump()
            completed.append(res)
        return completed

    def _run_one(self, collector: Collector) -> CollectorResult:
        if self.profiler is not None:
            with self.profiler.measure(f"collector.{collector.name}"):
                return run_collector_safely(collector)
        return run_collector_safely(collector)

    def step(self, wait_for_pool: bool = False) -> list[CollectorResult]:
        """Execute one scheduler tick: check sleep/wake, harvest results, dispatch due collectors."""
        now_mono = self.mono_clock()
        now_wall = self.wall_clock()

        with self._lock:
            if self._last_tick_mono is not None:
                gap = now_mono - self._last_tick_mono
                if gap > (3.0 * self.tick_interval_seconds):
                    self.sleep_gaps_detected += 1
                    if self.writer is not None:
                        self.writer.enqueue_event(
                            now_wall,
                            "scheduler",
                            "warning",
                            f"system gap detected: slept/paused for {gap:.1f}s",
                            {"gap_seconds": round(gap, 2)},
                        )
                    for st in self._states.values():
                        st.next_run_mono = now_mono
                        if st.backoff_until_mono > 0:
                            st.backoff_until_mono = min(st.backoff_until_mono, now_mono + st.backoff_seconds)
                    self._expected_next_tick_mono = now_mono + self.tick_interval_seconds
                elif self._expected_next_tick_mono is not None:
                    lag_ms = max(0.0, (now_mono - self._expected_next_tick_mono) * 1000.0)
                    self.last_loop_lag_ms = round(lag_ms, 2)
                    self.max_loop_lag_ms = round(max(self.max_loop_lag_ms, lag_ms), 2)
                    self._loop_lag_samples += 1
                    self._loop_lag_sum_ms += lag_ms

            self._last_tick_mono = now_mono
            self._expected_next_tick_mono = now_mono + self.tick_interval_seconds

            completed = self._harvest_completed()

            submitted: list[Future[CollectorResult]] = []
            for st in self._states.values():
                if now_mono < st.next_run_mono:
                    continue
                if now_mono < st.backoff_until_mono:
                    st.next_run_mono = now_mono + st.interval_seconds
                    continue
                if st.running:
                    st.skipped_ticks += 1
                    st.next_run_mono = now_mono + st.interval_seconds
                    continue

                st.running = True
                st.next_run_mono = now_mono + st.interval_seconds
                st.future = self._pool.submit(self._run_one, st.collector)
                submitted.append(st.future)

            if wait_for_pool and submitted:
                wait(submitted, timeout=5.0)
                completed.extend(self._harvest_completed())

            if completed and self.writer is not None:
                self.writer.enqueue_results(completed)

            if self.ring_buffer is not None and self.latest_results:
                snap_payload = {
                    "ts": now_wall,
                    "results": {k: dict(v) for k, v in self.latest_results.items()},
                }
                if self.profiler is not None:
                    with self.profiler.measure("ring_buffer.append"):
                        self.ring_buffer.append(snap_payload)
                else:
                    self.ring_buffer.append(snap_payload)

            return completed

    def reconfigure(
        self,
        collectors: list[Collector],
        tick_interval_seconds: float | None = None,
    ) -> None:
        """Update scheduled collectors and intervals without losing runtime stats."""
        now_mono = self.mono_clock()
        with self._lock:
            if tick_interval_seconds is not None:
                self.tick_interval_seconds = max(0.1, tick_interval_seconds)

            new_states: dict[str, CollectorState] = {}
            for c in collectors:
                existing = self._states.get(c.name)
                if existing is not None:
                    existing.collector = c
                    existing.interval_seconds = max(1, c.interval_seconds)
                    new_states[c.name] = existing
                else:
                    new_states[c.name] = CollectorState(
                        collector=c,
                        interval_seconds=max(1, c.interval_seconds),
                        next_run_mono=now_mono,
                    )
            self._states = new_states

    def get_status(self) -> dict[str, Any]:
        """Return a thread-safe snapshot of scheduler and per-collector status."""
        with self._lock:
            avg_lag = (
                round(self._loop_lag_sum_ms / self._loop_lag_samples, 2)
                if self._loop_lag_samples > 0
                else 0.0
            )
            total_skipped = sum(st.skipped_ticks for st in self._states.values())
            total_failures = sum(st.consecutive_failures for st in self._states.values())
            now_mono = self.mono_clock()
            collectors_status = {
                name: {
                    "interval_seconds": st.interval_seconds,
                    "running": st.running,
                    "last_ok_ts": st.last_ok_ts,
                    "last_run_ts": st.last_run_ts,
                    "consecutive_failures": st.consecutive_failures,
                    "backoff_seconds": round(st.backoff_seconds, 1),
                    "backoff_remaining_s": round(max(0.0, st.backoff_until_mono - now_mono), 1),
                    "last_error": st.last_error,
                    "skipped_ticks": st.skipped_ticks,
                }
                for name, st in sorted(self._states.items())
            }
            return {
                "last_loop_lag_ms": self.last_loop_lag_ms,
                "avg_loop_lag_ms": avg_lag,
                "max_loop_lag_ms": self.max_loop_lag_ms,
                "sleep_gaps_detected": self.sleep_gaps_detected,
                "total_skipped_ticks": total_skipped,
                "total_consecutive_failures": total_failures,
                "collectors": collectors_status,
            }

    def shutdown(self, wait_seconds: float = 3.0) -> list[CollectorResult]:
        """Wait briefly for in-flight collectors, harvest results, and close the pool."""
        with self._lock:
            in_flight = [
                st.future for st in self._states.values() if st.running and st.future is not None
            ]
        if in_flight:
            wait(in_flight, timeout=max(0.1, wait_seconds))
        with self._lock:
            completed = self._harvest_completed()
            if completed and self.writer is not None:
                self.writer.enqueue_results(completed)
        self._pool.shutdown(wait=False, cancel_futures=True)
        return completed
