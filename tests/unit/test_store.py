"""Unit tests for sentinel.store.db (schema, WAL, batch insert, status, retention)."""

from __future__ import annotations

import time
from pathlib import Path

from sentinel.collectors.base import CollectorResult
from sentinel.store.db import SCHEMA_VERSION, SentinelStore


def test_store_init_wal_and_migration(tmp_path: Path) -> None:
    db_path = tmp_path / "data" / "sentinel.db"
    with SentinelStore(db_path) as store:
        assert store.get_schema_version() == SCHEMA_VERSION
        mode_row = store.conn.execute("PRAGMA journal_mode;").fetchone()
        assert mode_row is not None
        assert str(mode_row[0]).lower() == "wal"

        # Idempotent migration
        store.migrate()
        assert store.get_schema_version() == SCHEMA_VERSION


def test_persist_results_and_collector_status(tmp_path: Path) -> None:
    db_path = tmp_path / "sentinel.db"
    now = time.time()
    results = [
        CollectorResult(
            name="cpu_mem",
            ts=now,
            ok=True,
            duration_ms=12,
            data={
                "cpu_percent_total": 25.5,
                "cpu_percent_per_core": [20.0, 31.0],
                "load_avg": {"1m": 1.2, "5m": 1.0, "15m": 0.9},
                "ram": {"percent": 60.0, "used_bytes": 1000, "available_bytes": 500},
                "swap": {"percent": 0.0, "used_bytes": 0},
            },
        ),
        CollectorResult(
            name="processes",
            ts=now,
            ok=True,
            duration_ms=20,
            data={
                "total_processes": 2,
                "top_by_cpu": [
                    {
                        "pid": 101,
                        "name": "python",
                        "cpu_percent": 10.0,
                        "rss_bytes": 2048,
                        "threads": 2,
                        "open_fds": 5,
                    }
                ],
                "top_by_rss": [
                    {
                        "pid": 101,
                        "name": "python",
                        "cpu_percent": 10.0,
                        "rss_bytes": 2048,
                        "threads": 2,
                        "open_fds": 5,
                    },
                    {
                        "pid": 202,
                        "name": "node",
                        "cpu_percent": 1.0,
                        "rss_bytes": 4096,
                        "threads": 4,
                        "open_fds": None,
                    },
                ],
            },
        ),
        CollectorResult(
            name="ports",
            ts=now,
            ok=False,
            duration_ms=3,
            data={},
            error="ss not found",
        ),
    ]

    with SentinelStore(db_path) as store:
        store.persist_results(results)

        metric_count = store.conn.execute("SELECT COUNT(*) FROM metrics").fetchone()[0]
        assert metric_count > 5

        proc_count = store.conn.execute("SELECT COUNT(*) FROM process_samples").fetchone()[0]
        assert proc_count == 2  # deduplicated pid 101

        event_row = store.conn.execute("SELECT source, level, message FROM events").fetchone()
        assert event_row is not None
        assert event_row["source"] == "collector.ports"
        assert event_row["level"] == "warning"
        assert "ss not found" in event_row["message"]

        # Fail ports a second time to verify consecutive_failures increments
        store.persist_results(
            [CollectorResult(name="ports", ts=now + 5, ok=False, duration_ms=2, error="still missing")]
        )
        status_row = store.conn.execute(
            "SELECT consecutive_failures, last_error FROM collector_status WHERE name='ports'"
        ).fetchone()
        assert status_row["consecutive_failures"] == 2
        assert status_row["last_error"] == "still missing"

        # Recover ports and verify reset
        store.persist_results(
            [CollectorResult(name="ports", ts=now + 10, ok=True, duration_ms=5, data={"listening": []})]
        )
        status_row = store.conn.execute(
            "SELECT consecutive_failures, last_error, last_ok_ts FROM collector_status WHERE name='ports'"
        ).fetchone()
        assert status_row["consecutive_failures"] == 0
        assert status_row["last_error"] is None
        assert status_row["last_ok_ts"] == now + 10


def test_prune_raw_samples(tmp_path: Path) -> None:
    db_path = tmp_path / "sentinel.db"
    now = 1_750_000_000.0
    old_ts = now - (10 * 86400)
    recent_ts = now - (2 * 86400)

    with SentinelStore(db_path) as store:
        store.persist_results(
            [
                CollectorResult(
                    name="cpu_mem",
                    ts=old_ts,
                    ok=True,
                    duration_ms=5,
                    data={"cpu_percent_total": 10.0},
                ),
                CollectorResult(
                    name="cpu_mem",
                    ts=recent_ts,
                    ok=True,
                    duration_ms=5,
                    data={"cpu_percent_total": 20.0},
                ),
            ]
        )
        deleted = store.prune_raw_samples(raw_days=7, now_ts=now)
        assert deleted["metrics"] == 1
        remaining = store.conn.execute("SELECT value FROM metrics").fetchall()
        assert len(remaining) == 1
        assert remaining[0]["value"] == 20.0
