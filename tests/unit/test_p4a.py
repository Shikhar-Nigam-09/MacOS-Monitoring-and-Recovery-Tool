"""Unit tests for Milestone P4a: Step 0 fixes, 5 new static rules, BaselineEngine, and CLI."""

from __future__ import annotations

import datetime
import time
from pathlib import Path
from typing import Any

import numpy as np
import pytest
from typer.testing import CliRunner

from sentinel.cli import app
from sentinel.config import SentinelConfig
from sentinel.detect.baseline import BaselineEngine, bucket_for_ts
from sentinel.detect.engine import RuleEngine
from sentinel.detect.rules import (
    BatteryLowRule,
    CollectorDownRule,
    CpuSustainedRule,
    NetworkDownRule,
    SwapThrashRule,
    build_rules,
)
from sentinel.incidents.postmortem import generate_postmortem
from sentinel.store.db import SentinelStore

runner = CliRunner()


def _snap(
    ts: float,
    cpu: float = 10.0,
    load1: float = 1.0,
    sout: int = 0,
    sin: int = 0,
    pressure: str = "normal",
    gw_ok: bool = True,
    up_ok: bool = True,
    dns_ok: bool = True,
    batt_pct: float = 80.0,
    plugged: bool = True,
    sleep_gap: bool = False,
) -> dict[str, Any]:
    return {
        "ts": ts,
        "sleep_gap": sleep_gap,
        "results": {
            "cpu_mem": {
                "ok": True,
                "ts": ts,
                "data": {
                    "cpu_percent_total": cpu,
                    "load_avg": {"1m": load1},
                    "pressure_level": pressure,
                    "swap": {"swapins_bytes": sin, "swapouts_bytes": sout},
                },
            },
            "network_probe": {
                "ok": True,
                "ts": ts,
                "data": {
                    "gateway": {"reachable": gw_ok, "avg_rtt_ms": 5.0 if gw_ok else None, "loss_percent": 0.0 if gw_ok else 100.0},
                    "upstream": {"reachable": up_ok, "avg_rtt_ms": 12.0 if up_ok else None, "loss_percent": 0.0 if up_ok else 100.0},
                    "dns": {"ok": dns_ok, "duration_ms": 10.0 if dns_ok else None},
                },
            },
            "battery_temp": {
                "ok": True,
                "ts": ts,
                "data": {"battery": {"available": True, "percent": batt_pct, "power_plugged": plugged}},
            },
            "processes": {
                "ok": True,
                "ts": ts,
                "data": {
                    "top_by_cpu": [{"pid": 11, "name": "burn", "cpu_percent": cpu, "rss_bytes": 50_000_000}],
                    "top_by_rss": [{"pid": 11, "name": "burn", "cpu_percent": cpu, "rss_bytes": 50_000_000}],
                },
            },
        },
    }


def test_step0_disk_postmortem_attribution_snapshots_and_suggestions() -> None:
    total = 460 * 1024**3
    used = 400 * 1024**3
    free = 14 * 1024**3
    snaps = [
        {
            "ts": 1000.0,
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
                                "used_bytes": used,
                                "free_bytes": free,
                            },
                            {
                                "mountpoint": "/System/Volumes/VM",
                                "primary": False,
                                "role": "swap",
                                "used_bytes": 4 * 1024**3,
                            },
                        ]
                    },
                }
            },
        },
        {
            "ts": 1030.0,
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
                                "used_bytes": used,
                                "free_bytes": free + 5 * 1024**2,
                            },
                            {
                                "mountpoint": "/System/Volumes/VM",
                                "primary": False,
                                "role": "swap",
                                "used_bytes": 4 * 1024**3,
                            },
                        ]
                    },
                }
            },
        },
    ]
    sc = {
        "scan_duration_ms": 4200,
        "entries": [
            {"path": "/Users/dev/Downloads", "size_bytes": 100 * 1024**3, "classification": "review manually", "status": "ok"},
            {"path": "/Users/dev/.npm", "size_bytes": 4 * 1024**3, "classification": "cache: generally safe to clear", "status": "ok"},
            {"path": "/Users/dev/Library/Caches", "size_bytes": None, "classification": "cache: generally safe to clear", "status": "timeout"},
        ],
        "timemachine_snapshots": {
            "count": 3,
            "os_update_count": 3,
            "tm_count": 0,
            "classification": "system-managed, do not delete",
            "status": "ok",
        },
    }
    inc = {
        "id": "d1",
        "rule": "disk_low",
        "opened_at": 1002.0,
        "first_seen_at": 1000.0,
        "captured_at": 1030.0,
        "severity": "critical",
        "status": "captured",
        "title": "Disk low",
        "occurrences": 1,
        "eval_count": 5,
    }
    md = generate_postmortem(inc, snaps, space_consumers=sc)
    assert "scanned paths account for 104.0GB of 400.0GB used (26.0%)" in md
    assert "296.0GB not attributed to scanned paths" in md
    assert "Timed-out paths:" in md
    assert "3 macOS OS update snapshot(s) (system-managed, do not delete)" in md
    assert "essentially unchanged" in md
    assert "npm cache clean --force" in md


def test_swap_thrash_rule_resets_and_sleep_gap() -> None:
    rule = SwapThrashRule(warning_bps=1000.0, critical_bps=5000.0, open_consecutive=2)
    st: dict[str, Any] = {}
    assert rule.evaluate(_snap(100.0, sout=1000), st) is None  # first sample
    ev1 = rule.evaluate(_snap(105.0, sout=11000), st)  # 2000 B/s -> warning
    assert ev1 is not None and ev1.triggered and ev1.severity == "warning"
    # Sleep gap skipped
    assert rule.evaluate(_snap(110.0, sout=100000, sleep_gap=True), st) is None
    # Counter reset skipped
    assert rule.evaluate(_snap(115.0, sout=500), st) is None


def test_cpu_sustained_and_battery_low_rules() -> None:
    cpu_rule = CpuSustainedRule(
        warning_pct=90.0, warning_duration_seconds=60.0, critical_pct=98.0, critical_duration_seconds=120.0
    )
    st: dict[str, Any] = {}
    assert not cpu_rule.evaluate(_snap(100.0, cpu=95.0), st).triggered  # type: ignore[union-attr]
    ev_w = cpu_rule.evaluate(_snap(165.0, cpu=95.0), st)
    assert ev_w is not None and ev_w.triggered and ev_w.severity == "warning"

    batt_rule = BatteryLowRule(warning_pct=15.0, critical_pct=7.0)
    bst: dict[str, Any] = {}
    # Plugged in -> must NOT trigger even at 5%
    ev_plug = batt_rule.evaluate(_snap(100.0, batt_pct=5.0, plugged=True), bst)
    assert ev_plug is not None and not ev_plug.triggered
    # Unplugged 10% -> warning; 5% -> critical
    ev_bw = batt_rule.evaluate(_snap(105.0, batt_pct=10.0, plugged=False), bst)
    ev_bc = batt_rule.evaluate(_snap(110.0, batt_pct=5.0, plugged=False), bst)
    assert ev_bw is not None and ev_bw.triggered and ev_bw.severity == "warning"
    assert ev_bc is not None and ev_bc.triggered and ev_bc.severity == "critical"


@pytest.mark.parametrize(
    ("gw_ok", "up_ok", "dns_ok", "expected_layer"),
    [
        (False, False, False, "local network (Wi-Fi/router)"),
        (True, False, False, "ISP/upstream"),
        (True, True, False, "DNS"),
    ],
)
def test_network_down_layered_diagnosis(
    gw_ok: bool, up_ok: bool, dns_ok: bool, expected_layer: str
) -> None:
    engine = RuleEngine(rules=[NetworkDownRule(open_consecutive=3)], open_consecutive=3)
    sigs = []
    for i in range(3):
        sigs.extend(
            engine.evaluate_snapshot(
                _snap(100.0 + i * 30, gw_ok=gw_ok, up_ok=up_ok, dns_ok=dns_ok)
            )
        )
    assert len(sigs) == 1
    assert sigs[0].evaluation.key == expected_layer


def test_collector_down_ignores_available_false() -> None:
    rule = CollectorDownRule(consecutive_ticks=5)
    st: dict[str, Any] = {}
    for i in range(6):
        snap = {
            "ts": 100.0 + i,
            "results": {
                "docker": {"ok": True, "ts": 100.0 + i, "data": {"available": False}},
                "ports": {"ok": False, "ts": 100.0 + i, "error": "lsof failed"},
            },
        }
        ev = rule.evaluate(snap, st)
    assert ev is not None
    assert ev.triggered is True
    assert ev.key == "ports"


def test_baseline_engine_warmup_fallback_mad_floor_and_boundaries(tmp_path: Path) -> None:
    tz = datetime.UTC
    # 2026-12-07 is Monday (weekday); 2026-12-06 is Sunday (weekend)
    mon_14 = datetime.datetime(2026, 12, 7, 14, 15, tzinfo=tz).timestamp()
    sun_23 = datetime.datetime(2026, 12, 6, 23, 59, tzinfo=tz).timestamp()
    assert bucket_for_ts(mon_14, tz=tz) == "weekday-14"
    assert bucket_for_ts(sun_23, tz=tz) == "weekend-23"

    eng = BaselineEngine(
        min_samples_bucket=60, min_samples_global=120, mad_floor=2.0 if False else 0, tz=tz  # type: ignore[call-arg]
    ) if False else BaselineEngine(min_samples_bucket=60, min_samples_global=120, tz=tz)

    # Warm-up: < 120 global -> warming_up
    for i in range(10):
        eng.ingest_snapshot(_snap(mon_14 + i * 30, cpu=15.0))
    eng.flush_pending_units()
    assert eng.score_value("cpu_percent_total", 90.0, mon_14)["status"] == "warming_up"

    # Populate 120 units across other hours -> falls back to global
    for i in range(120):
        t = datetime.datetime(2026, 12, 7, 9, 0, tzinfo=tz).timestamp() + i * 30
        eng.ingest_snapshot(_snap(t, cpu=15.0))  # flat 15% -> tests MAD floor!
    eng.flush_pending_units()
    scored = eng.score_value("cpu_percent_total", 90.0, mon_14)
    assert scored["status"] == "ready"
    assert scored["bucket_used"] == "global"
    assert scored["scale"] == 2.0  # MAD floor prevents div-by-zero
    assert scored["would_alert"] is True

    # Populate >= 60 in weekday-14 -> uses exact bucket
    for i in range(65):
        eng.ingest_snapshot(_snap(mon_14 + i * 30, cpu=20.0))
    eng.flush_pending_units()
    scored2 = eng.score_value("cpu_percent_total", 90.0, mon_14)
    assert scored2["bucket_used"] == "weekday-14"

    # Persistence round-trip
    with SentinelStore(tmp_path / "b.db") as store:
        saved = eng.save_to_store(store)
        assert saved >= 2
        eng2 = BaselineEngine(min_samples_bucket=60, min_samples_global=120, tz=tz)
        assert eng2.load_from_store(store) == saved
        assert eng2.score_value("cpu_percent_total", 90.0, mon_14)["bucket_used"] == "weekday-14"


def test_baseline_step_change_slow_drift_contamination_and_fpr() -> None:
    rng = np.random.default_rng(42)
    tz = datetime.UTC
    t0 = datetime.datetime(2026, 12, 7, 14, 0, tzinfo=tz).timestamp()

    eng = BaselineEngine(
        unit_seconds=30,
        eval_interval_seconds=10,
        min_samples_bucket=30,
        min_samples_global=60,
        z_threshold=3.5,
        consecutive_samples=3,
        resolve_consecutive=6,
        contamination_pause_max_seconds=21600,
        tz=tz,
    )

    # Seed 100 baseline units (50 min) with stationary Gaussian CPU ~ N(18, 3^2)
    for i in range(100):
        val = float(np.clip(rng.normal(18.0, 3.0), 0.0, 100.0))
        eng._ingest_unit("cpu_percent_total", t0 + i * 30, val)

    # 1. Step-change detection latency (jump to 75% at t_step)
    t_step = t0 + 100 * 30
    snaps: list[dict[str, Any]] = []
    detected_at: float | None = None
    for sec in range(0, 60, 5):
        ts = t_step + sec
        s = _snap(ts, cpu=75.0)
        snaps.append(s)
        eng.ingest_snapshot(s)
        sigs = eng.evaluate_rolling(snaps, ts)
        if sigs and sigs[0].action == "open_or_update" and detected_at is None:
            detected_at = ts
            break
    assert detected_at is not None
    latency_s = detected_at - t_step
    assert latency_s <= 45.0

    # 2. Contamination protection: while active, 75% is paused up to 6h, then learned
    assert eng._eval_states["cpu_percent_total"].active is True
    n_before = eng._buckets[("cpu_percent_total", "global")].n
    eng._ingest_unit("cpu_percent_total", t_step + 120, 75.0)
    assert eng._buckets[("cpu_percent_total", "global")].n == n_before  # paused!
    # Past 6h cap (21600s) -> ingestion resumes
    eng._ingest_unit("cpu_percent_total", t_step + 22000, 75.0)
    assert eng._buckets[("cpu_percent_total", "global")].n == n_before + 1

    # 3. False-positive rate over simulated 24h (Gaussian + heavy-tailed t(df=3))
    eng_fp = BaselineEngine(
        unit_seconds=30,
        eval_interval_seconds=10,
        min_samples_bucket=60,
        min_samples_global=120,
        z_threshold=3.5,
        consecutive_samples=3,
        tz=tz,
    )
    for i in range(200):
        eng_fp._ingest_unit("cpu_percent_total", t0 + i * 30, float(np.clip(rng.normal(20.0, 4.0), 0, 100)))
    # Simulate 24h = 8640 eval ticks (every 10s) with heavy-tailed noise
    fp_alerts = 0
    win: list[dict[str, Any]] = []
    t_sim = t0 + 200 * 30
    for step in range(2880):  # 2880 * 30s = 24h
        noise = float(np.clip(20.0 + rng.standard_t(df=3) * 3.5, 0.0, 100.0))
        ts = t_sim + step * 30
        s = _snap(ts, cpu=noise)
        win = [s]
        eng_fp.ingest_snapshot(s)
        for sig in eng_fp.evaluate_rolling(win, ts):
            if sig.action == "open_or_update":
                fp_alerts += 1
    assert fp_alerts <= 1  # < 1 false positive per 24h


def test_pandas_backfill_matches_streaming(tmp_path: Path) -> None:
    tz = datetime.UTC
    t0 = datetime.datetime(2026, 12, 7, 14, 0, tzinfo=tz).timestamp()
    eng_stream = BaselineEngine(unit_seconds=30, tz=tz)
    db_path = tmp_path / "bf.db"

    with SentinelStore(db_path) as store:
        rows = []
        for i in range(120):  # 60 minutes at 30s spacing
            ts = t0 + i * 30
            val = 20.0 + (i % 5)
            eng_stream.ingest_snapshot(_snap(ts, cpu=val))
            rows.append((ts, "cpu.total_percent", "{}", val))
        eng_stream.flush_pending_units()
        store.insert_metrics(rows)

        eng_bf = BaselineEngine(unit_seconds=30, tz=tz)
        units = eng_bf.backfill_from_db(store)
        assert units == 120

        m_s, mad_s, n_s = eng_stream._buckets[("cpu_percent_total", "global")].ensure_stats(t0, 0)
        m_b, mad_b, n_b = eng_bf._buckets[("cpu_percent_total", "global")].ensure_stats(t0, 0)
        assert n_s == n_b
        assert m_s == pytest.approx(m_b, abs=0.5)
        assert mad_s == pytest.approx(mad_b, abs=0.5)


def test_golden_postmortems_for_new_rules() -> None:
    snaps = [_snap(1000.0, cpu=85.0, gw_ok=False, up_ok=False, dns_ok=False)]
    for rule, details in (
        (
            "baseline_anomaly",
            {"metric": "cpu_percent_total", "value": 85.0, "median": 18.0, "mad": 4.0, "z_score": 16.8, "bucket_used": "weekday-14", "n": 120},
        ),
        ("network_down", {"layer": "local network (Wi-Fi/router)"}),
        ("swap_thrash", {"rate_bps": 40_000_000.0, "pressure_level": "warn"}),
    ):
        inc = {
            "id": f"id-{rule}",
            "rule": rule,
            "dedupe_key": rule,
            "opened_at": 1005.0,
            "first_seen_at": 1000.0,
            "captured_at": 1035.0,
            "severity": "warning",
            "status": "captured",
            "title": f"Test {rule}",
            "trigger": {"details": details},
        }
        md = generate_postmortem(inc, snaps)
        assert "## Likely cause" in md
        if rule == "baseline_anomaly":
            assert "weekday-14" in md and "z=`16.8`" in md
        elif rule == "network_down":
            assert "## Network layer diagnosis" in md
        elif rule == "swap_thrash":
            assert "## Swap & RSS growers" in md


def test_cli_rules_and_baseline_commands(tmp_path: Path) -> None:
    cfg_file = tmp_path / "sentinel.yaml"
    cfg_file.write_text(f"data_dir: {tmp_path}\n", encoding="utf-8")
    cfg = SentinelConfig(data_dir=str(tmp_path))
    assert len(build_rules(cfg)) == 8

    with SentinelStore(tmp_path / "sentinel.db") as store:
        t0 = time.time() - 600
        store.insert_metrics([(t0 + i * 30, "cpu.total_percent", "{}", 20.0 + i % 3) for i in range(15)])

    assert runner.invoke(app, ["rules", "list", "--config", str(cfg_file)]).exit_code == 0
    rb_res = runner.invoke(app, ["baseline", "rebuild", "--from-db", "--config", str(cfg_file)])
    assert rb_res.exit_code == 0 and "Rebuilt baselines" in rb_res.stdout
    assert runner.invoke(app, ["baseline", "status", "--config", str(cfg_file)]).exit_code == 0
    assert (
        runner.invoke(
            app, ["baseline", "show", "cpu_percent_total", "--bucket", "global", "--config", str(cfg_file)]
        ).exit_code
        == 0
    )
    assert runner.invoke(app, ["baseline", "explain", "--config", str(cfg_file)]).exit_code == 0
