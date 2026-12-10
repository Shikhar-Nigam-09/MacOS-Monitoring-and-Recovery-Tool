"""Unit tests for Milestone P3.1 corrections and Space Consumers scanner."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from sentinel.cli import app
from sentinel.collectors.base import Collector, CollectorResult
from sentinel.config import SentinelConfig
from sentinel.daemon import SentinelDaemon
from sentinel.detect.engine import RuleEngine
from sentinel.detect.rules import DiskLowRule
from sentinel.incidents.manager import IncidentManager
from sentinel.incidents.postmortem import generate_postmortem
from sentinel.incidents.space_scan import scan_space_consumers
from sentinel.store.db import SentinelStore
from sentinel.store.ring_buffer import RingBuffer
from sentinel.store.writer import StorageWriter

runner = CliRunner()


def _disk_snap(ts: float, free_pct: float = 3.0) -> dict[str, Any]:
    total = 100_000_000_000
    free_b = int(total * (free_pct / 100.0))
    return {
        "ts": ts,
        "results": {
            "disk": {
                "ok": True,
                "data": {
                    "mounts": [
                        {
                            "mountpoint": "/System/Volumes/Data",
                            "primary": True,
                            "role": "primary",
                            "total_bytes": total,
                            "free_bytes": free_b,
                            "used_bytes": total - free_b,
                            "percent": 100.0 - free_pct,
                        },
                        {
                            "mountpoint": "/System/Volumes/VM",
                            "primary": False,
                            "role": "swap",
                            "total_bytes": total,
                            "free_bytes": free_b,
                            "used_bytes": 4_000_000_000,
                            "percent": 4.0,
                        },
                    ]
                },
            }
        },
    }


def test_no_stale_postmortem_on_capture_ack_resolve(tmp_path: Path) -> None:
    cfg_file = tmp_path / "sentinel.yaml"
    cfg_file.write_text(f"data_dir: {tmp_path}\n", encoding="utf-8")
    db_path = tmp_path / "sentinel.db"
    writer = StorageWriter(db_path, flush_interval_seconds=0.05, batch_size=5)
    writer.start()
    mgr = IncidentManager(data_dir=tmp_path, writer=writer, capture_window_seconds=30)
    engine = RuleEngine(rules=[DiskLowRule()], open_consecutive=1, resolve_consecutive=1)
    rb = RingBuffer(window_seconds=300, max_entries=50)

    try:
        s1 = _disk_snap(1000.0, free_pct=3.0)
        rb.append(s1)
        sig = engine.evaluate_snapshot(s1)[0]
        inc = mgr.process_signal(sig, now_wall=1002.0, now_mono=10.0)
        assert inc is not None

        written = mgr.tick_captures(41.0, 1032.0, rb, {"collectors": {}}, 32.0, wait_for_scans=True)
        assert len(written) == 1
        pm_text = (written[0] / "postmortem.md").read_text(encoding="utf-8")
        assert "**Status:** `captured`" in pm_text
        assert "**Time to capture:** 30.0s" in pm_text
        assert "pending" not in pm_text.lower()
    finally:
        mgr.shutdown()
        writer.stop(timeout=2.0)

    # CLI ack and show reflect updated status
    res_ack = runner.invoke(app, ["incidents", "ack", inc["id"], "--config", str(cfg_file)])
    assert res_ack.exit_code == 0
    res_show = runner.invoke(app, ["incidents", "show", inc["id"], "--config", str(cfg_file)])
    assert res_show.exit_code == 0
    assert "**Status:** `acknowledged`" in res_show.stdout
    assert "Stats  : snapshots=" in res_show.stdout
    assert "compressed=" in res_show.stdout
    assert "uncompressed=" in res_show.stdout


def test_episodes_vs_eval_count_and_timeline_dedupe(tmp_path: Path) -> None:
    cfg_file = tmp_path / "sentinel.yaml"
    cfg_file.write_text(f"data_dir: {tmp_path}\n", encoding="utf-8")
    db_path = tmp_path / "sentinel.db"
    writer = StorageWriter(db_path, flush_interval_seconds=0.05, batch_size=20)
    writer.start()
    mgr = IncidentManager(
        data_dir=tmp_path, writer=writer, cooldown_seconds=1800, capture_window_seconds=0
    )
    engine = RuleEngine(rules=[DiskLowRule()], open_consecutive=3, resolve_consecutive=1)

    try:
        # 5 triggered evaluations in episode 1
        inc_id = ""
        for i in range(5):
            snap = _disk_snap(1000.0 + i, free_pct=3.0)
            for sig in engine.evaluate_snapshot(snap):
                inc = mgr.process_signal(sig, now_wall=1000.0 + i, now_mono=10.0 + i)
                if inc:
                    inc_id = inc["id"]

        assert inc_id
        # Resolve
        res_sig = engine.evaluate_snapshot(_disk_snap(1010.0, free_pct=20.0))[0]
        mgr.process_signal(res_sig, now_wall=1010.0, now_mono=20.0)

        # Episode 2 within cooldown (3 consecutive triggers)
        for i in range(3):
            for sig in engine.evaluate_snapshot(_disk_snap(1020.0 + i, free_pct=3.0)):
                inc2 = mgr.process_signal(sig, now_wall=1020.0 + i, now_mono=30.0 + i)

        assert inc2 is not None
        assert inc2["id"] == inc_id
        assert inc2["occurrences"] == 2
        assert inc2["eval_count"] == 4  # 3 in ep1 (evals 3,4,5) + 1 in ep2 (eval 3)
    finally:
        mgr.shutdown()
        writer.stop(timeout=2.0)

    list_res = runner.invoke(
        app, ["incidents", "list", "--status", "all", "--config", str(cfg_file)]
    )
    assert list_res.exit_code == 0
    assert inc_id in list_res.stdout

    show_res = runner.invoke(app, ["incidents", "show", inc_id, "--config", str(cfg_file)])
    assert show_res.exit_code == 0
    assert "Episodes: 2 | Triggered evaluations: 4" in show_res.stdout
    assert "immediate" not in show_res.stdout.lower()
    assert "**Time to detect:** 2.0s" in show_res.stdout

    # Timeline must not repeat identical lines across 100 evaluations in 2 minutes
    noisy_history = [
        {"ts": 1000.0 + i, "triggered": True, "severity": "critical", "message": "low"}
        for i in range(100)
    ]
    md = generate_postmortem(inc2, [_disk_snap(1000.0)], trigger_history=noisy_history)
    assert md.count("Sampled evaluation") <= 2


class _AlwaysLowDiskCollector(Collector):
    name = "disk"
    default_interval = 1

    def collect(self) -> CollectorResult:
        return CollectorResult(
            name="disk",
            ts=time.time(),
            ok=True,
            duration_ms=1,
            data=_disk_snap(time.time(), free_pct=3.0)["results"]["disk"]["data"],
        )


def test_daemon_restart_reattaches_without_duplicate(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    log_dir = tmp_path / "logs"
    cfg = SentinelConfig(data_dir=str(data_dir), log_dir=str(log_dir))
    cfg.daemon.tick_interval_seconds = 0.1
    cfg.daemon.writer_flush_seconds = 0.1
    cfg.detection.open_consecutive = 1
    cfg.incidents.capture_window_seconds = 0
    cfg.api.enabled = False
    cfg.detection.rules["sentinel_self"].enabled = False

    d1 = SentinelDaemon(config=cfg, collectors_override=[_AlwaysLowDiskCollector()])
    d1.run(max_ticks=3)

    d2 = SentinelDaemon(config=cfg, collectors_override=[_AlwaysLowDiskCollector()])
    d2.run(max_ticks=3)

    with SentinelStore(data_dir / "sentinel.db") as store:
        incs = store.list_incidents(status="all")
        assert len(incs) == 1
        events = store.conn.execute("SELECT message FROM events").fetchall()
        assert any("Re-attached to existing incident" in r["message"] for r in events)


def test_space_scan_with_fake_executables(tmp_path: Path, monkeypatch: Any) -> None:
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    ok_dir = tmp_path / "Caches"
    ok_dir.mkdir()
    denied_dir = tmp_path / "Denied"
    denied_dir.mkdir()
    slow_dir = tmp_path / "Slow"
    slow_dir.mkdir()
    brew_dir = tmp_path / "BrewCache"
    brew_dir.mkdir()
    missing_dir = tmp_path / "DoesNotExist"

    du_script = fake_bin / "du"
    du_script.write_text(
        f"""#!/bin/sh
target="$2"
if [ "$target" = "{ok_dir}" ]; then
  echo "2048\t$target"
  exit 0
elif [ "$target" = "{denied_dir}" ]; then
  echo "du: $target: Operation not permitted" >&2
  exit 1
elif [ "$target" = "{slow_dir}" ]; then
  sleep 2
  echo "100\t$target"
  exit 0
elif [ "$target" = "{brew_dir}" ]; then
  echo "1024\t$target"
  exit 0
fi
echo "512\t$target"
""",
        encoding="utf-8",
    )
    du_script.chmod(0o755)

    brew_script = fake_bin / "brew"
    brew_script.write_text(f"#!/bin/sh\necho '{brew_dir}'\n", encoding="utf-8")
    brew_script.chmod(0o755)

    tm_script = fake_bin / "tmutil"
    tm_script.write_text(
        "#!/bin/sh\necho 'Snapshots for disk /:'\necho 'com.apple.TimeMachine.2026-12-09-010000.local'\n",
        encoding="utf-8",
    )
    tm_script.chmod(0o755)

    monkeypatch.setenv("PATH", f"{fake_bin}:{os.environ.get('PATH', '')}")
    res = scan_space_consumers(
        custom_targets=[
            (str(ok_dir), "cache: generally safe to clear", False),
            (str(denied_dir), "review manually", False),
            (str(slow_dir), "needs care", False),
            (str(missing_dir), "review manually", False),
        ],
        total_budget_seconds=10.0,
        per_path_timeout_seconds=1.0,
    )
    by_path = {e["path"]: e for e in res["entries"]}
    assert str(missing_dir) not in by_path
    assert by_path[str(ok_dir)]["size_bytes"] == 2048 * 1024
    assert by_path[str(denied_dir)]["status"] == "no permission"
    assert by_path[str(slow_dir)]["status"] == "timeout"
    assert by_path[str(brew_dir)]["size_bytes"] == 1024 * 1024
    assert res["timemachine_snapshots"]["count"] == 1


def test_replay_uses_primary_disk_and_no_na_gap(tmp_path: Path) -> None:
    cfg_file = tmp_path / "sentinel.yaml"
    cfg_file.write_text(f"data_dir: {tmp_path}\n", encoding="utf-8")
    base_ts = (int(time.time() // 60) * 60) - 60

    with SentinelStore(tmp_path / "sentinel.db") as store:
        store.insert_metrics(
            [
                (base_ts + 5, "cpu.total_percent", "{}", 12.0),
                (base_ts + 5, "ram.percent", "{}", 80.0),
                (base_ts + 5, "swap.percent", "{}", 50.0),
                (base_ts + 5, "disk.percent", json.dumps({"mount": "/", "primary": False}), 58.0),
                (
                    base_ts + 5,
                    "disk.percent",
                    json.dumps({"mount": "/System/Volumes/Data", "primary": True}),
                    96.7,
                ),
                (
                    base_ts + 5,
                    "disk.free_bytes",
                    json.dumps({"mount": "/System/Volumes/Data", "primary": True}),
                    float(14 * 1024**3),
                ),
                # Second minute has CPU/RAM but no disk sample -> should carry forward 96.7%
                (base_ts + 65, "cpu.total_percent", "{}", 15.0),
                (base_ts + 65, "ram.percent", "{}", 81.0),
                (base_ts + 65, "swap.percent", "{}", 50.0),
            ]
        )

    t_str = time.strftime("%H:%M", time.localtime(base_ts + 60))
    d_str = time.strftime("%Y-%m-%d", time.localtime(base_ts + 60))
    res = runner.invoke(
        app, ["replay", "--at", t_str, "--date", d_str, "--window", "5m", "--config", str(cfg_file)]
    )
    assert res.exit_code == 0
    assert "96.7%" in res.stdout
    assert "14.0GB" in res.stdout
    assert "58.0%" not in res.stdout
    assert "N/A" not in res.stdout
