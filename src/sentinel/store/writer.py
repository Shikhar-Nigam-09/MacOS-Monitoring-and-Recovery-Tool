"""Single-writer SQLite thread fed by a batched queue."""

from __future__ import annotations

import queue
import threading
import time
from pathlib import Path
from typing import Any

from sentinel.collectors.base import CollectorResult
from sentinel.profiler import TaskProfiler
from sentinel.store.db import SentinelStore


class _FlushItem:
    def __init__(self, done: threading.Event) -> None:
        self.done = done


class _PruneItem:
    def __init__(self, raw_days: int, max_db_mb: float | None = None) -> None:
        self.raw_days = raw_days
        self.max_db_mb = max_db_mb


class _EventItem:
    def __init__(
        self,
        ts: float,
        source: str,
        level: str,
        message: str,
        data: dict[str, Any] | None = None,
    ) -> None:
        self.ts = ts
        self.source = source
        self.level = level
        self.message = message
        self.data = data


class _IncidentItem:
    def __init__(self, incident: dict[str, Any]) -> None:
        self.incident = incident


class _ActionItem:
    def __init__(self, action_row: dict[str, Any]) -> None:
        self.action_row = action_row


class _MetricsItem:
    def __init__(self, rows: list[tuple[float, str, str, float]]) -> None:
        self.rows = rows


class StorageWriter:
    """Owns the single SQLite writer thread and batches queued writes."""

    def __init__(
        self,
        db_path: Path,
        flush_interval_seconds: float = 2.0,
        batch_size: int = 50,
        profiler: TaskProfiler | None = None,
    ) -> None:
        self.db_path = db_path
        self.flush_interval_seconds = max(0.05, flush_interval_seconds)
        self.batch_size = max(1, batch_size)
        self.profiler = profiler
        self._queue: queue.Queue[Any] = queue.Queue()
        self._stop_event = threading.Event()
        self._ready_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        """Start the background writer thread."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._ready_event.clear()
        self._thread = threading.Thread(target=self._run, name="sentinel-db-writer", daemon=True)
        self._thread.start()
        self._ready_event.wait(timeout=5.0)

    def stop(self, timeout: float = 5.0) -> None:
        """Signal shutdown, flush all queued items, and join the writer thread."""
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)
            self._thread = None

    @property
    def queue_depth(self) -> int:
        """Return current number of pending items in the writer queue."""
        return self._queue.qsize()

    def enqueue_results(self, results: list[CollectorResult]) -> None:
        """Queue a batch of CollectorResults for persistence."""
        if results:
            self._queue.put(results)

    def enqueue_metrics(self, rows: list[tuple[float, str, str, float]]) -> None:
        """Queue raw metric rows (e.g. sentinel_* self-health metrics)."""
        if rows:
            self._queue.put(_MetricsItem(rows))

    def enqueue_event(
        self,
        ts: float,
        source: str,
        level: str,
        message: str,
        data: dict[str, Any] | None = None,
    ) -> None:
        """Queue an event row."""
        self._queue.put(_EventItem(ts=ts, source=source, level=level, message=message, data=data))

    def enqueue_prune(self, raw_days: int, max_db_mb: float | None = None) -> None:
        """Queue a raw-sample retention pruning and optional max_db_mb safety valve job."""
        self._queue.put(_PruneItem(raw_days=raw_days, max_db_mb=max_db_mb))

    def enqueue_incident(self, incident: dict[str, Any]) -> None:
        """Queue an incident upsert."""
        self._queue.put(_IncidentItem(incident=dict(incident)))

    def enqueue_action(self, action_row: dict[str, Any]) -> None:
        """Queue an action audit row insert."""
        self._queue.put(_ActionItem(action_row=dict(action_row)))

    def flush_now(self, timeout: float = 5.0) -> bool:
        """Block until all currently queued items have been flushed to SQLite."""
        done = threading.Event()
        self._queue.put(_FlushItem(done))
        return done.wait(timeout=timeout)

    def _flush_batch(self, store: SentinelStore, batch: list[Any]) -> None:
        if not batch:
            return
        results_acc: list[CollectorResult] = []
        metrics_acc: list[tuple[float, str, str, float]] = []
        events_acc: list[_EventItem] = []
        incidents_acc: list[dict[str, Any]] = []
        actions_acc: list[dict[str, Any]] = []
        prunes_acc: list[_PruneItem] = []
        flush_events: list[threading.Event] = []

        for item in batch:
            if isinstance(item, list):
                results_acc.extend(item)
            elif isinstance(item, _MetricsItem):
                metrics_acc.extend(item.rows)
            elif isinstance(item, _EventItem):
                events_acc.append(item)
            elif isinstance(item, _IncidentItem):
                incidents_acc.append(item.incident)
            elif isinstance(item, _ActionItem):
                actions_acc.append(item.action_row)
            elif isinstance(item, _PruneItem):
                prunes_acc.append(item)
            elif isinstance(item, _FlushItem):
                flush_events.append(item.done)

        if results_acc or metrics_acc or events_acc or incidents_acc or actions_acc:
            if self.profiler is not None:
                with self.profiler.measure("writer.flush_batch"):
                    if results_acc:
                        store.persist_results(results_acc)
                    if metrics_acc:
                        store.insert_metrics(metrics_acc)
                    for ev in events_acc:
                        store.insert_event(ev.ts, ev.source, ev.level, ev.message, ev.data)
                    for inc in incidents_acc:
                        store.upsert_incident(inc)
                    for act in actions_acc:
                        store.insert_action(act)
            else:
                if results_acc:
                    store.persist_results(results_acc)
                if metrics_acc:
                    store.insert_metrics(metrics_acc)
                for ev in events_acc:
                    store.insert_event(ev.ts, ev.source, ev.level, ev.message, ev.data)
                for inc in incidents_acc:
                    store.upsert_incident(inc)
                for act in actions_acc:
                    store.insert_action(act)
        for p_item in prunes_acc:
            if self.profiler is not None:
                with self.profiler.measure("retention.prune"):
                    store.prune_raw_samples(p_item.raw_days)
                    if p_item.max_db_mb is not None:
                        store.enforce_max_db_size(p_item.max_db_mb)
            else:
                store.prune_raw_samples(p_item.raw_days)
                if p_item.max_db_mb is not None:
                    store.enforce_max_db_size(p_item.max_db_mb)
        for done_ev in flush_events:
            done_ev.set()

    def _run(self) -> None:
        with SentinelStore(self.db_path) as store:
            self._ready_event.set()
            pending: list[Any] = []
            last_flush = time.monotonic()

            while True:
                if self._stop_event.is_set() and self._queue.empty():
                    break

                timeout = max(0.02, self.flush_interval_seconds - (time.monotonic() - last_flush))
                try:
                    item = self._queue.get(timeout=timeout)
                    pending.append(item)
                    # Drain any additional immediately available items up to batch_size
                    while len(pending) < self.batch_size:
                        try:
                            pending.append(self._queue.get_nowait())
                        except queue.Empty:
                            break
                except queue.Empty:
                    pass

                now = time.monotonic()
                has_flush_marker = any(isinstance(x, _FlushItem) for x in pending)
                if pending and (
                    len(pending) >= self.batch_size
                    or has_flush_marker
                    or (now - last_flush) >= self.flush_interval_seconds
                    or self._stop_event.is_set()
                ):
                    self._flush_batch(store, pending)
                    pending.clear()
                    last_flush = time.monotonic()

            if pending:
                self._flush_batch(store, pending)
                pending.clear()
