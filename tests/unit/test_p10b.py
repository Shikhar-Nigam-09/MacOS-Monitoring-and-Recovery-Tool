"""Unit tests for P10b: self-profiling, sentinel_self rule, and snapshot compatibility."""

from __future__ import annotations

import json
import time
from pathlib import Path

import yaml
from typer.testing import CliRunner

from sentinel.cli import app
from sentinel.config import SentinelConfig
from sentinel.detect.rules import SentinelSelfRule
from sentinel.incidents.postmortem import generate_postmortem
from sentinel.profiler import TaskProfiler
from sentinel.store.db import SentinelStore


def test_task_profiler_measure_and_flush(tmp_path: Path) -> None:
    prof = TaskProfiler()
    with prof.measure("collector.cpu_mem"):
        _ = sum(range(1000))
    with prof.measure("collector.cpu_mem"):
        _ = sum(range(1000))
    with prof.measure("writer.flush_batch"):
        pass

    snap = prof.snapshot_summary(limit=5)
    assert len(snap) == 2
    tasks = {str(item["task"]): item for item in snap}
    assert tasks["collector.cpu_mem"]["count"] == 2
    assert float(tasks["collector.cpu_mem"]["wall_ms"]) >= 0.0

    rows = prof.flush_metric_rows(1000.0)
    assert len(rows) == 8  # 4 metrics x 2 tasks
    assert prof.flush_metric_rows(1001.0) == []

    db_path = tmp_path / "sentinel.db"
    with SentinelStore(db_path) as store:
        store.insert_metrics(rows)
        summary = store.fetch_task_profile(hours=24.0, now_ts=1010.0)
        assert len(summary) == 2
        by_name = {str(r["task"]): r for r in summary}
        assert by_name["collector.cpu_mem"]["count"] == 2


def test_task_profiler_overhead_negligible() -> None:
    prof = TaskProfiler()
    t0 = time.perf_counter()
    for _ in range(1000):
        with prof.measure("noop"):
            pass
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    # 1000 calls should take well under 100ms total (< 0.1ms per call)
    assert elapsed_ms < 100.0


def test_cli_status_profile(tmp_path: Path, monkeypatch) -> None:
    cfg = SentinelConfig(
        data_dir=str(tmp_path / "data"),
        config_dir=str(tmp_path / "cfg"),
        log_dir=str(tmp_path / "logs"),
    )
    cfg.resolved_data_dir.mkdir(parents=True, exist_ok=True)
    cfg_path = tmp_path / "sentinel.yaml"
    cfg_path.write_text(yaml.safe_dump(cfg.model_dump(mode="json"), sort_keys=False), encoding="utf-8")

    with SentinelStore(cfg.resolved_data_dir / "sentinel.db") as store:
        now = time.time()
        lbl = json.dumps({"task": "collector.processes"}, sort_keys=True)
        store.insert_metrics(
            [
                (now, "sentinel_task_ms", lbl, 42.5),
                (now, "sentinel_task_cpu_ms", lbl, 18.2),
                (now, "sentinel_task_count", lbl, 10.0),
                (now, "sentinel_task_max_ms", lbl, 9.4),
            ]
        )

    monkeypatch.setenv("SENTINEL_CONFIG", str(cfg_path))
    runner = CliRunner()
    res = runner.invoke(app, ["status", "--profile", "--hours", "1"])
    assert res.exit_code == 0, res.output
    assert "collector.processes" in res.output
    assert "18.20" in res.output


def test_sentinel_self_rule_cpu_and_rss() -> None:
    rule = SentinelSelfRule(cpu_avg_warning_pct=5.0, cpu_window_seconds=300.0, rss_warning_mb=120.0)
    state: dict[str, object] = {}

    # Normal RSS and initial sample -> not triggered
    ev1 = rule.evaluate(
        {
            "sentinel_self": {
                "ts": 100.0,
                "cpu_percent": 12.0,
                "rss_bytes": 40 * 1024 * 1024,
                "top_tasks": [{"task": "collector.cpu_mem", "count": 5, "cpu_ms": 50.0, "mean_wall_ms": 10.0, "max_wall_ms": 15.0}],
            }
        },
        state,
    )
    assert ev1 is not None
    assert ev1.triggered is False

    # Span >= 60s with avg CPU > 5% -> triggers warning
    ev2 = rule.evaluate(
        {
            "sentinel_self": {
                "ts": 170.0,
                "cpu_percent": 8.0,
                "rss_bytes": 42 * 1024 * 1024,
                "top_tasks": [{"task": "collector.cpu_mem", "count": 10, "cpu_ms": 120.0, "mean_wall_ms": 12.0, "max_wall_ms": 18.0}],
            }
        },
        state,
    )
    assert ev2 is not None
    assert ev2.triggered is True
    assert ev2.severity == "warning"
    assert ev2.details["top_tasks"][0]["task"] == "collector.cpu_mem"

    # RSS > 120 MB triggers immediately even with low CPU
    state2: dict[str, object] = {}
    ev3 = rule.evaluate(
        {
            "sentinel_self": {
                "ts": 100.0,
                "cpu_percent": 1.0,
                "rss_bytes": 135 * 1024 * 1024,
                "top_tasks": [],
            }
        },
        state2,
    )
    assert ev3 is not None
    assert ev3.triggered is True
    assert "RSS 135.0 MB > 120.0 MB" in ev3.message


def test_sentinel_self_postmortem_includes_top_tasks() -> None:
    inc = {
        "id": "self-1",
        "rule": "sentinel_self",
        "dedupe_key": "daemon",
        "severity": "warning",
        "status": "captured",
        "title": "Daemon self-health warning",
        "opened_at": 1000.0,
        "first_seen_at": 1000.0,
        "captured_at": 1030.0,
        "resolved_at": None,
        "occurrences": 1,
        "eval_count": 1,
        "peak_value": 7.5,
        "trigger": {
            "rule": "sentinel_self",
            "details": {
                "avg_cpu_percent": 7.5,
                "cpu_avg_warning_pct": 5.0,
                "cpu_window_seconds": 300.0,
                "rss_mb": 45.2,
                "rss_warning_mb": 120.0,
                "top_tasks": [
                    {
                        "task": "collector.processes",
                        "count": 12,
                        "cpu_ms": 644.1,
                        "mean_wall_ms": 50.0,
                        "max_wall_ms": 62.1,
                    }
                ],
            },
        },
    }
    md = generate_postmortem(
        incident=inc,
        snapshots=[],
        events=[],
    )
    assert "## Daemon self-profile" in md
    assert "collector.processes" in md
    assert "644.1" in md
    assert "rolling avg CPU `7.5%`" in md


def test_disk_low_postmortem_old_timemachine_format() -> None:
    inc = {
        "id": "disk-old-tm",
        "rule": "disk_low",
        "dedupe_key": "/System/Volumes/Data",
        "severity": "critical",
        "status": "captured",
        "title": "Disk low on /System/Volumes/Data",
        "opened_at": 1000.0,
        "first_seen_at": 990.0,
        "captured_at": 1030.0,
        "resolved_at": None,
        "occurrences": 1,
        "eval_count": 3,
        "peak_value": 2.9,
        "trigger": {"rule": "disk_low", "details": {"mountpoint": "/System/Volumes/Data"}},
    }
    space_consumers = {
        "scan_duration_seconds": 4.2,
        "timed_out_paths": [],
        "entries": [
            {
                "path": "~/Library/Caches",
                "size_bytes": 10 * 1024**3,
                "classification": "cache: generally safe to clear",
                "status": "ok",
            }
        ],
        "timemachine_snapshots": {
            "count": 4,
            "names": [
                "com.apple.os.update-ABCDEF",
                "com.apple.os.update-123456",
                "com.apple.os.update-789012",
                "com.apple.TimeMachine.2026-12-08-120000.local",
            ],
            "status": "ok",
        },
    }
    md = generate_postmortem(
        incident=inc,
        snapshots=[],
        events=[],
        space_consumers=space_consumers,
    )
    assert "3 macOS OS update snapshot(s)" in md
    assert "1 Time Machine snapshot(s)" in md
