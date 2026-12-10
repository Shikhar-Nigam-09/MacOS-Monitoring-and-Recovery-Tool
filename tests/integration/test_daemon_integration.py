"""Integration test running SentinelDaemon in foreground mode with fast fake collectors."""

from __future__ import annotations

import time
from pathlib import Path

from sentinel.collectors.base import Collector, CollectorResult
from sentinel.config import SentinelConfig
from sentinel.daemon import SentinelDaemon
from sentinel.store.db import SentinelStore
from sentinel.store.ring_buffer import RingBuffer


class _FastFakeCollector(Collector):
    def __init__(self, name: str, interval_seconds: int = 1) -> None:
        self.name = name
        self.default_interval = interval_seconds
        super().__init__(interval_seconds=interval_seconds, timeout_seconds=2)

    def collect(self) -> CollectorResult:
        return CollectorResult(
            name=self.name,
            ts=time.time(),
            ok=True,
            duration_ms=1,
            data={"cpu_percent_total": 12.5, "ram": {"percent": 50.0, "available_bytes": 1024}},
        )


def test_daemon_foreground_integration(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    log_dir = tmp_path / "logs"
    cfg = SentinelConfig(
        data_dir=str(data_dir),
        log_dir=str(log_dir),
    )
    cfg.daemon.tick_interval_seconds = 0.2
    cfg.daemon.writer_flush_seconds = 0.2
    cfg.daemon.self_health_interval_seconds = 1

    fake = _FastFakeCollector("cpu_mem", interval_seconds=1)
    daemon = SentinelDaemon(config=cfg, collectors_override=[fake])
    daemon.run(max_ticks=4)

    # Pidfile and status file must be cleaned up on graceful shutdown
    assert not (data_dir / "sentinel.pid").exists()
    assert not (data_dir / "daemon.status.json").exists()

    # Ring buffer snapshot must be flushed and restorable
    buf_path = data_dir / "buffer.snapshot.json.gz"
    assert buf_path.exists()
    rb = RingBuffer(window_seconds=300, max_entries=100)
    assert rb.restore_from_file(buf_path, max_age_seconds=300.0) >= 1

    # DB must have metrics, events, collector_status, and sentinel_* self-health metrics
    db_path = data_dir / "sentinel.db"
    assert db_path.exists()
    with SentinelStore(db_path) as store:
        counts = store.fetch_table_counts()
        assert counts["metrics"] > 0
        assert counts["events"] >= 2  # started + stopped
        assert counts["collector_status"] == 1
        health = store.fetch_latest_metrics(["sentinel_loop_lag_ms", "sentinel_daemon_rss_bytes"])
        assert "sentinel_loop_lag_ms" in health
        assert "sentinel_daemon_rss_bytes" in health
