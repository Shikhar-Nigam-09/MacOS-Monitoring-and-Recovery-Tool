"""Unit tests for Milestone P2: scheduler, ring buffer, writer thread, pidfile, and reload."""

from __future__ import annotations

import gzip
import json
import os
import threading
import time
from pathlib import Path

import pytest

from sentinel.collectors.base import Collector, CollectorResult
from sentinel.config import SentinelConfig
from sentinel.daemon import (
    DaemonAlreadyRunningError,
    PidFileLock,
    SentinelDaemon,
    read_live_pid,
)
from sentinel.scheduler import CollectorScheduler
from sentinel.store.db import SentinelStore
from sentinel.store.ring_buffer import RingBuffer
from sentinel.store.writer import StorageWriter


class _FakeClock:
    def __init__(self, initial: float = 1000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += seconds
        return self.now


class _FakeCollector(Collector):
    def __init__(
        self,
        name: str,
        interval_seconds: int = 5,
        fail: bool = False,
        raise_exc: bool = False,
        gate: threading.Event | None = None,
    ) -> None:
        self.name = name
        self.default_interval = interval_seconds
        super().__init__(interval_seconds=interval_seconds, timeout_seconds=5)
        self.fail = fail
        self.raise_exc = raise_exc
        self.gate = gate
        self.calls = 0

    def collect(self) -> CollectorResult:
        self.calls += 1
        if self.gate is not None:
            self.gate.wait(timeout=2.0)
        if self.raise_exc:
            raise RuntimeError("boom")
        return CollectorResult(
            name=self.name,
            ts=time.time(),
            ok=not self.fail,
            duration_ms=1,
            data={"calls": self.calls} if not self.fail else {},
            error="failed" if self.fail else None,
        )


def test_scheduler_intervals_and_failure_isolation() -> None:
    mono = _FakeClock(100.0)
    wall = _FakeClock(1700000000.0)
    fast = _FakeCollector("fast", interval_seconds=2)
    slow = _FakeCollector("slow", interval_seconds=5)
    broken = _FakeCollector("broken", interval_seconds=2, raise_exc=True)

    sched = CollectorScheduler(
        collectors=[fast, slow, broken],
        tick_interval_seconds=1.0,
        mono_clock=mono,
        wall_clock=wall,
    )
    try:
        # t=100: all 3 fire
        sched.step(wait_for_pool=True)
        assert fast.calls == 1
        assert slow.calls == 1
        assert broken.calls == 1

        # t=101: none due
        mono.advance(1.0)
        wall.advance(1.0)
        sched.step(wait_for_pool=True)
        assert fast.calls == 1
        assert slow.calls == 1

        # t=102: fast is due; broken is in 5s backoff (100 + 5 = 105)
        mono.advance(1.0)
        wall.advance(1.0)
        sched.step(wait_for_pool=True)
        assert fast.calls == 2
        assert slow.calls == 1
        assert broken.calls == 1
        st = sched.get_status()
        assert st["collectors"]["broken"]["consecutive_failures"] == 1
        assert st["collectors"]["broken"]["backoff_seconds"] == 5.0
        assert st["collectors"]["fast"]["consecutive_failures"] == 0
    finally:
        sched.shutdown(wait_seconds=1.0)


def test_scheduler_no_self_overlap() -> None:
    mono = _FakeClock(100.0)
    gate = threading.Event()
    blocked = _FakeCollector("blocked", interval_seconds=1, gate=gate)
    sched = CollectorScheduler(collectors=[blocked], tick_interval_seconds=1.0, mono_clock=mono)
    try:
        # t=100: dispatches blocked (now running, waiting on gate)
        sched.step(wait_for_pool=False)
        assert sched.get_status()["collectors"]["blocked"]["running"] is True

        # t=101: still running -> must skip and count skip
        mono.advance(1.0)
        sched.step(wait_for_pool=False)
        assert sched.get_status()["collectors"]["blocked"]["skipped_ticks"] == 1
        assert blocked.calls == 1
    finally:
        gate.set()
        sched.shutdown(wait_seconds=2.0)


def test_scheduler_backoff_sleep_wake_and_loop_lag(tmp_path: Path) -> None:
    mono = _FakeClock(100.0)
    wall = _FakeClock(1700000000.0)
    flaky = _FakeCollector("flaky", interval_seconds=1, fail=True)
    db_path = tmp_path / "sched.db"
    writer = StorageWriter(db_path, flush_interval_seconds=0.1, batch_size=10)
    writer.start()

    sched = CollectorScheduler(
        collectors=[flaky],
        writer=writer,
        tick_interval_seconds=1.0,
        backoff_base_seconds=5.0,
        backoff_max_seconds=20.0,
        mono_clock=mono,
        wall_clock=wall,
    )
    try:
        sched.step(wait_for_pool=True)  # fail #1 -> backoff 5s (until 105)
        assert sched.get_status()["collectors"]["flaky"]["backoff_seconds"] == 5.0

        # Normal tick with 0.25s lag (t=101.25 vs expected 101.0 -> 250ms lag)
        mono.advance(1.25)
        wall.advance(1.25)
        sched.step(wait_for_pool=True)
        assert sched.get_status()["last_loop_lag_ms"] == pytest.approx(250.0, abs=1.0)

        # Sleep/wake gap of 10s (> 3 * 1.0s)
        mono.advance(10.0)
        wall.advance(10.0)
        sched.step(wait_for_pool=True)
        st = sched.get_status()
        assert st["sleep_gaps_detected"] == 1
        assert st["collectors"]["flaky"]["consecutive_failures"] == 2
        assert st["collectors"]["flaky"]["backoff_seconds"] == 10.0
    finally:
        sched.shutdown(wait_seconds=1.0)
        writer.stop(timeout=2.0)

    with SentinelStore(db_path) as store:
        events = store.conn.execute("SELECT message FROM events WHERE source='scheduler'").fetchall()
        assert any("system gap detected" in r["message"] for r in events)


def test_ring_buffer_eviction_thread_safety_and_persistence(tmp_path: Path) -> None:
    rb = RingBuffer(window_seconds=10, max_entries=5)
    for i in range(7):
        rb.append({"ts": 100.0 + i, "results": {"i": i}})
    # max_entries=5 keeps last 5 (102..106)
    assert rb.size == 5
    assert rb.oldest == 102.0
    assert rb.newest == 106.0

    # Time-based eviction: jump +20s -> evicts all old entries
    rb.append(
        {
            "ts": 130.0,
            "results": {"processes": {"data": {"cmdline": "python app --token=secret123"}}},
        }
    )
    assert rb.size == 1
    assert len(rb.window(5.0)) == 1

    # Thread safety
    errors: list[Exception] = []

    def _worker(tid: int) -> None:
        try:
            for j in range(20):
                rb.append({"ts": 131.0 + tid * 0.01 + j * 0.001, "results": {}})
                _ = rb.dump()
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=_worker, args=(t,)) for t in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors

    # Flush with redaction + restore
    snap_path = tmp_path / "buffer.snapshot.json.gz"
    rb2 = RingBuffer(window_seconds=300, max_entries=100)
    rb2.append(
        {
            "ts": 1000.0,
            "results": {
                "processes": {"data": {"cmdline": "app --password supersecret"}}
            },
        }
    )
    rb2.flush_to_file(snap_path, now_ts=1000.0)
    with gzip.open(snap_path, "rb") as gz:
        raw_json = json.loads(gz.read().decode("utf-8"))
    dumped_cmd = raw_json["snapshots"][0]["results"]["processes"]["data"]["cmdline"]
    assert "supersecret" not in dumped_cmd
    assert "***REDACTED***" in dumped_cmd

    # Fresh restore succeeds
    rb_fresh = RingBuffer(window_seconds=300, max_entries=100)
    assert rb_fresh.restore_from_file(snap_path, max_age_seconds=300.0, now_ts=1100.0) == 1
    assert rb_fresh.size == 1

    # Stale restore (> 5 min) ignored
    rb_stale = RingBuffer(window_seconds=300, max_entries=100)
    assert rb_stale.restore_from_file(snap_path, max_age_seconds=300.0, now_ts=1500.0) == 0
    assert rb_stale.size == 0


def test_storage_writer_batching_and_flush_on_shutdown(tmp_path: Path) -> None:
    db_path = tmp_path / "writer.db"
    writer = StorageWriter(db_path, flush_interval_seconds=60.0, batch_size=100)
    writer.start()
    writer.enqueue_metrics([(1000.0, "sentinel_test_metric", "{}", 42.0)])
    writer.enqueue_event(1000.0, "test", "info", "queued event")
    # Stop must flush immediately even though flush_interval=60s and batch_size=100
    writer.stop(timeout=3.0)

    with SentinelStore(db_path) as store:
        m = store.fetch_latest_metrics(["sentinel_test_metric"])
        assert m["sentinel_test_metric"]["value"] == 42.0
        ev = store.conn.execute("SELECT message FROM events").fetchone()
        assert ev is not None and ev["message"] == "queued event"


def test_pidfile_locking_and_stale_cleanup(tmp_path: Path) -> None:
    pidfile = tmp_path / "sentinel.pid"
    lock1 = PidFileLock(pidfile)
    lock1.acquire()
    assert read_live_pid(pidfile) == os.getpid()

    lock2 = PidFileLock(pidfile)
    with pytest.raises(DaemonAlreadyRunningError):
        lock2.acquire()
    lock1.release()
    assert not pidfile.exists()

    # Stale pidfile with non-existent PID
    pidfile.write_text("99999999\n", encoding="utf-8")
    assert read_live_pid(pidfile) is None
    assert not pidfile.exists()


def test_daemon_sighup_reload_good_and_bad_config(tmp_path: Path) -> None:
    cfg_path = tmp_path / "sentinel.yaml"
    data_dir = tmp_path / "data"
    log_dir = tmp_path / "logs"
    cfg_path.write_text(
        f"data_dir: {data_dir}\nlog_dir: {log_dir}\nlog_level: INFO\n",
        encoding="utf-8",
    )
    cfg = SentinelConfig(data_dir=str(data_dir), log_dir=str(log_dir))
    daemon = SentinelDaemon(config=cfg, config_path=cfg_path, collectors_override=[])
    daemon.writer.start()
    try:
        # Bad config -> rejected, keeps old config
        cfg_path.write_text("api:\n  port: 99999\n", encoding="utf-8")
        assert daemon.handle_reload() is False
        assert daemon.config.log_level == "INFO"

        # Good config -> accepted
        cfg_path.write_text(
            f"data_dir: {data_dir}\nlog_dir: {log_dir}\nlog_level: DEBUG\n",
            encoding="utf-8",
        )
        assert daemon.handle_reload() is True
        assert daemon.config.log_level == "DEBUG"
    finally:
        daemon.scheduler.shutdown(wait_seconds=1.0)
        daemon.writer.stop(timeout=2.0)
