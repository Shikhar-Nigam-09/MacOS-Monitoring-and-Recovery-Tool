"""Unit tests for Milestone P10a: detection-time, early/late capture, LaunchAgent, safety valve, history."""

from __future__ import annotations

import json
import os
import plistlib
import shutil
import time
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from sentinel.cli import app
from sentinel.config import SentinelConfig
from sentinel.detect.engine import RuleEngine
from sentinel.detect.rules import CpuSustainedRule, DiskLowRule
from sentinel.incidents.manager import IncidentManager
from sentinel.service import (
    get_service_status,
    install_service,
    render_launchd_plist,
    restart_installed_service,
    start_installed_service,
    stop_installed_service,
    uninstall_service,
    validate_plist,
)
from sentinel.store.db import SentinelStore
from sentinel.store.ring_buffer import RingBuffer
from sentinel.store.writer import StorageWriter

runner = CliRunner()


def _cpu_snap(ts: float, cpu: float) -> dict[str, Any]:
    return {
        "ts": ts,
        "results": {
            "cpu_mem": {
                "ok": True,
                "ts": ts,
                "data": {"cpu_percent_total": cpu, "load_avg": {"1m": 2.0}},
            }
        },
    }


def test_duration_rule_first_seen_and_detection_basis(tmp_path: Path) -> None:
    rule = CpuSustainedRule(warning_pct=60.0, warning_duration_seconds=15.0, open_consecutive=1)
    engine = RuleEngine(rules=[rule], open_consecutive=1)
    mgr = IncidentManager(data_dir=tmp_path, capture_window_seconds=0)

    # Raw condition starts at t=1000.0
    assert engine.evaluate_snapshot(_cpu_snap(1000.0, 75.0)) == []
    assert engine.evaluate_snapshot(_cpu_snap(1010.0, 75.0)) == []
    sigs = engine.evaluate_snapshot(_cpu_snap(1016.0, 75.0))
    assert len(sigs) == 1
    assert sigs[0].first_seen_at == 1000.0

    inc = mgr.process_signal(sigs[0], now_wall=1016.0, now_mono=16.0)
    assert inc is not None
    assert inc["first_seen_at"] == 1000.0
    assert inc["trigger"]["detection_basis"]["time_to_detect_seconds"] == 16.0
    mgr.shutdown()


def test_shutdown_early_capture_and_restart_late_capture(tmp_path: Path) -> None:
    db_path = tmp_path / "cap.db"
    writer = StorageWriter(db_path, flush_interval_seconds=0.05, batch_size=5)
    writer.start()
    rb = RingBuffer(window_seconds=300, max_entries=50)
    engine = RuleEngine(rules=[DiskLowRule()], open_consecutive=1)

    snap = {
        "ts": 1000.0,
        "results": {
            "disk": {
                "ok": True,
                "data": {
                    "mounts": [
                        {
                            "mountpoint": "/System/Volumes/Data",
                            "primary": True,
                            "total_bytes": 100_000_000_000,
                            "free_bytes": 3_000_000_000,
                            "used_bytes": 97_000_000_000,
                        }
                    ]
                },
            }
        },
    }
    rb.append(snap)

    # 1. Stop during 30s capture window -> finalize_early=True writes capture_truncated=True
    mgr1 = IncidentManager(data_dir=tmp_path, writer=writer, capture_window_seconds=30)
    sig = engine.evaluate_snapshot(snap)[0]
    inc = mgr1.process_signal(sig, now_wall=1000.0, now_mono=10.0)
    assert inc is not None
    rb.append({**snap, "ts": 1005.0})
    written = mgr1.tick_captures(
        now_mono=15.0,
        now_wall=1005.0,
        ring_buffer=rb,
        scheduler_status={"collectors": {}},
        uptime_seconds=5.0,
        wait_for_scans=True,
        finalize_early=True,
    )
    assert len(written) == 1
    ctx = json.loads((written[0] / "context.json").read_text(encoding="utf-8"))
    assert ctx["bundle"]["capture_truncated"] is True
    assert ctx["bundle"]["span_after_trigger_s"] == 5.0
    mgr1.shutdown()
    writer.stop(timeout=2.0)

    # 2. Simulate crash during capture window (bundle missing on disk), then restart
    shutil.rmtree(written[0])
    with SentinelStore(db_path) as store:
        inc_row = store.get_incident(inc["id"])
        assert inc_row is not None
        inc_row["bundle_path"] = None
        inc_row["status"] = "open"
        store.upsert_incident(inc_row)

    writer2 = StorageWriter(db_path, flush_interval_seconds=0.05, batch_size=5)
    writer2.start()
    mgr2 = IncidentManager(data_dir=tmp_path, writer=writer2, capture_window_seconds=30)
    try:
        with SentinelStore(db_path) as store:
            reattached = mgr2.reattach_unresolved(store, now_wall=1060.0, now_mono=100.0)
            assert len(reattached) == 1
        late_written = mgr2.tick_captures(
            now_mono=100.0,
            now_wall=1060.0,
            ring_buffer=rb,
            scheduler_status={"collectors": {}},
            uptime_seconds=1.0,
            wait_for_scans=True,
        )
        assert len(late_written) == 1
        late_ctx = json.loads((late_written[0] / "context.json").read_text(encoding="utf-8"))
        assert "after daemon restart" in (late_ctx["bundle"]["capture_note"] or "")
    finally:
        mgr2.shutdown()
        writer2.stop(timeout=2.0)


def test_plist_rendering_and_plutil_lint(tmp_path: Path) -> None:
    cfg = SentinelConfig(data_dir=str(tmp_path / "data"), log_dir=str(tmp_path / "logs"))
    cfg_path = tmp_path / "sentinel.yaml"
    cfg_path.write_text("log_level: INFO\n", encoding="utf-8")

    plist_bytes = render_launchd_plist(
        cfg,
        config_path=cfg_path,
        python_exe=Path("/tmp/venv/bin/python"),
        working_dir=tmp_path,
    )
    parsed = plistlib.loads(plist_bytes)
    assert parsed["Label"] == "com.sentinel.daemon"
    assert parsed["RunAtLoad"] is True
    assert parsed["KeepAlive"] == {"SuccessfulExit": False}
    assert parsed["ThrottleInterval"] == 30
    assert parsed["Nice"] == 5
    assert parsed["LowPriorityIO"] is True
    assert "/opt/homebrew/bin" in parsed["EnvironmentVariables"]["PATH"]
    assert "ProcessType" not in parsed

    plist_file = tmp_path / "com.sentinel.daemon.plist"
    plist_file.write_bytes(plist_bytes)
    validate_plist(plist_file)


def test_service_commands_with_fake_launchctl(tmp_path: Path, monkeypatch: Any) -> None:
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    log_file = tmp_path / "launchctl.calls"
    launchctl = fake_bin / "launchctl"
    launchctl.write_text(
        f"""#!/bin/sh
echo "$@" >> "{log_file}"
if [ "$1" = "print" ]; then
  echo "state = running"
  exit 0
fi
exit 0
""",
        encoding="utf-8",
    )
    launchctl.chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake_bin}:{os.environ.get('PATH', '')}")

    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "sentinel.pid").write_text(f"{os.getpid()}\n", encoding="utf-8")
    cfg = SentinelConfig(data_dir=str(data_dir), log_dir=str(tmp_path / "logs"))
    cfg_path = tmp_path / "sentinel.yaml"
    cfg_path.write_text(f"data_dir: {data_dir}\n", encoding="utf-8")
    agents_dir = tmp_path / "LaunchAgents"

    target, _, pid = install_service(
        cfg, cfg_path, launch_agents_dir=agents_dir, wait_seconds=1.0
    )
    assert target.exists()
    assert pid == os.getpid()

    info = get_service_status(cfg, launch_agents_dir=agents_dir)
    assert info["installed"] is True and info["loaded"] is True

    assert start_installed_service(cfg, launch_agents_dir=agents_dir, wait_seconds=1.0) == os.getpid()
    assert restart_installed_service(cfg, launch_agents_dir=agents_dir, wait_seconds=1.0) == os.getpid()
    stopped, _ = stop_installed_service(cfg, grace_seconds=0.5)
    assert stopped is True
    _, existed = uninstall_service(cfg, launch_agents_dir=agents_dir)
    assert existed is True and not target.exists()

    calls = log_file.read_text(encoding="utf-8")
    assert "bootstrap " in calls
    assert "kickstart -k " in calls
    assert "bootout " in calls
    assert "print " in calls
    assert "load " not in calls and "unload " not in calls


def test_max_db_mb_safety_valve_and_self_health_history(tmp_path: Path) -> None:
    db_path = tmp_path / "sentinel.db"
    cfg_file = tmp_path / "sentinel.yaml"
    cfg_file.write_text(f"data_dir: {tmp_path}\n", encoding="utf-8")
    now = time.time()

    with SentinelStore(db_path) as store:
        rows = [(now - 1000 + i, "cpu.total_percent", "{}", float(i % 50)) for i in range(600)]
        rows.extend(
            [
                (now - 60, "sentinel_daemon_rss_bytes", "{}", 30_000_000.0),
                (now - 30, "sentinel_daemon_rss_bytes", "{}", 32_000_000.0),
                (now - 60, "sentinel_daemon_cpu_percent", "{}", 1.2),
                (now - 30, "sentinel_daemon_cpu_percent", "{}", 1.6),
                (now - 30, "sentinel_loop_lag_ms", "{}", 4.5),
                (now - 30, "sentinel_db_size_bytes", "{}", 100_000.0),
            ]
        )
        store.insert_metrics(rows)
        store.insert_event(now - 60, "daemon", "info", "Sentinel daemon started (pid=1)")

        # Trigger safety valve with tiny max_db_mb
        res = store.enforce_max_db_size(max_db_mb=0.01, chunk_rows=200)
        assert res["pruned"] is True
        assert res["deleted_metrics"] > 0
        warn = store.conn.execute(
            "SELECT message FROM events WHERE source='storage' AND level='warning'"
        ).fetchone()
        assert warn is not None and "max_db_mb" in warn["message"]

    hist_res = runner.invoke(
        app, ["status", "--history", "--hours", "24", "--config", str(cfg_file)]
    )
    assert hist_res.exit_code == 0
    assert "Sentinel Self-Health History" in hist_res.stdout
    assert "RSS (MB)" in hist_res.stdout
