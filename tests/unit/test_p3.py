"""Unit tests for Milestone P3: migration, rules, hysteresis, incidents, bundles, postmortems, replay."""

from __future__ import annotations

import gzip
import os
import sqlite3
import time
import zipfile
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from sentinel.cli import app
from sentinel.detect.engine import RuleEngine
from sentinel.detect.rules import DiskLowRule, MemoryPressureRule
from sentinel.incidents.bundle import enforce_bundle_retention, write_incident_bundle
from sentinel.incidents.manager import IncidentManager, create_manual_incident
from sentinel.incidents.postmortem import generate_postmortem
from sentinel.store.db import SCHEMA_VERSION, SentinelStore, enforce_data_permissions
from sentinel.store.ring_buffer import RingBuffer
from sentinel.store.writer import StorageWriter

runner = CliRunner()


def _make_snapshot(
    ts: float,
    free_pct: float = 20.0,
    pressure: str = "normal",
    cmdline: str = "python app.py",
    rss: int = 10_000_000,
    journal_lines: list[str] | None = None,
) -> dict[str, Any]:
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
            },
            "cpu_mem": {
                "ok": True,
                "data": {
                    "cpu_percent_total": 15.0,
                    "pressure_level": pressure,
                    "ram": {"percent": 80.0, "available_bytes": 1_500_000_000},
                    "swap": {"percent": 20.0, "swapins_bytes": int(ts * 100), "swapouts_bytes": int(ts * 200)},
                },
            },
            "processes": {
                "ok": True,
                "data": {
                    "top_by_cpu": [
                        {
                            "pid": 123,
                            "name": "worker",
                            "cmdline": cmdline,
                            "cpu_percent": 12.5,
                            "rss_bytes": rss,
                        }
                    ],
                    "top_by_rss": [],
                },
            },
            "journal_tail": {
                "ok": True,
                "data": {"available": True, "lines": journal_lines or []},
            },
        },
    }


def test_enforce_data_permissions_tightens_loose_modes(tmp_path: Path) -> None:
    data_dir = tmp_path / "Sentinel"
    sub = data_dir / "incidents"
    sub.mkdir(parents=True)
    f = data_dir / "sentinel.db"
    f.write_text("x", encoding="utf-8")
    os.chmod(data_dir, 0o755)
    os.chmod(sub, 0o755)
    os.chmod(f, 0o644)

    enforce_data_permissions(data_dir)
    assert (data_dir.stat().st_mode & 0o777) == 0o700
    assert (sub.stat().st_mode & 0o777) == 0o700
    assert (f.stat().st_mode & 0o777) == 0o600


def test_schema_migration_from_p2_db(tmp_path: Path) -> None:
    db_path = tmp_path / "p2.db"
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at REAL NOT NULL);
        INSERT INTO schema_version (version, applied_at) VALUES (1, 1700000000.0);
        CREATE TABLE incidents (
            id TEXT PRIMARY KEY,
            opened_at REAL NOT NULL,
            resolved_at REAL,
            severity TEXT NOT NULL,
            status TEXT NOT NULL,
            title TEXT NOT NULL,
            trigger TEXT NOT NULL,
            bundle_path TEXT
        );
        INSERT INTO incidents VALUES ('old1', 1700000000.0, NULL, 'warning', 'open', 'old', '{}', NULL);
        """
    )
    conn.commit()
    conn.close()

    with SentinelStore(db_path) as store:
        assert store.get_schema_version() == SCHEMA_VERSION
        # Idempotent second migrate
        store.migrate()
        cols = {r["name"] for r in store.conn.execute("PRAGMA table_info(incidents)").fetchall()}
        assert {"rule", "dedupe_key", "occurrences", "peak_value", "manual"}.issubset(cols)
        old = store.get_incident("old1")
        assert old is not None and old["title"] == "old"


def test_rule_hysteresis_no_flapping() -> None:
    engine = RuleEngine(
        rules=[DiskLowRule(warning_free_pct=10.0, critical_free_pct=5.0), MemoryPressureRule()],
        open_consecutive=3,
        resolve_consecutive=4,
    )
    # Noisy series: T, T, F -> must NOT open
    assert engine.evaluate_snapshot(_make_snapshot(1.0, free_pct=4.0)) == []
    assert engine.evaluate_snapshot(_make_snapshot(2.0, free_pct=4.0)) == []
    assert engine.evaluate_snapshot(_make_snapshot(3.0, free_pct=20.0)) == []

    # 3 consecutive triggers -> opens
    assert engine.evaluate_snapshot(_make_snapshot(4.0, free_pct=4.0)) == []
    assert engine.evaluate_snapshot(_make_snapshot(5.0, free_pct=4.0)) == []
    sigs = engine.evaluate_snapshot(_make_snapshot(6.0, free_pct=4.0))
    assert len(sigs) == 1 and sigs[0].action == "open_or_update"
    assert sigs[0].evaluation.severity == "critical"

    # 3 normal samples (< 4) -> must NOT resolve
    for i in range(3):
        assert engine.evaluate_snapshot(_make_snapshot(7.0 + i, free_pct=20.0)) == []
    # 4th consecutive normal -> resolves
    res_sigs = engine.evaluate_snapshot(_make_snapshot(10.0, free_pct=20.0))
    assert len(res_sigs) == 1 and res_sigs[0].action == "resolve"


def test_incident_manager_dedupe_escalation_and_nonblocking_capture(tmp_path: Path) -> None:
    db_path = tmp_path / "inc.db"
    writer = StorageWriter(db_path, flush_interval_seconds=0.05, batch_size=5)
    writer.start()
    mgr = IncidentManager(
        data_dir=tmp_path,
        writer=writer,
        cooldown_seconds=1800,
        capture_window_seconds=30,
    )
    engine = RuleEngine(rules=[DiskLowRule()], open_consecutive=1, resolve_consecutive=1)
    rb = RingBuffer(window_seconds=300, max_entries=50)

    try:
        # Open warning
        s1 = _make_snapshot(1000.0, free_pct=8.0)
        rb.append(s1)
        sig1 = engine.evaluate_snapshot(s1)[0]
        inc1 = mgr.process_signal(sig1, now_wall=1000.0, now_mono=10.0)
        assert inc1 is not None and inc1["severity"] == "warning"

        # Before 30s capture window -> no bundle yet
        assert mgr.tick_captures(15.0, 1005.0, rb, {"collectors": {}}, 5.0) == []

        # Escalate to critical within cooldown -> same incident ID, occurrences=2
        s2 = _make_snapshot(1010.0, free_pct=3.0)
        rb.append(s2)
        sig2 = engine.evaluate_snapshot(s2)[0]
        inc2 = mgr.process_signal(sig2, now_wall=1010.0, now_mono=20.0)
        assert inc2 is not None and inc2["id"] == inc1["id"]
        assert inc2["severity"] == "critical"
        assert inc2["occurrences"] == 1
        assert inc2["eval_count"] == 2

        # After 30s (mono >= 40.0) -> bundle captured non-blockingly
        written = mgr.tick_captures(41.0, 1031.0, rb, {"collectors": {}}, 31.0, wait_for_scans=True)
        assert len(written) == 1
        assert (written[0] / "postmortem.md").exists()
        assert inc2["status"] == "captured"

        # Resolve -> regenerates postmortem
        s3 = _make_snapshot(1050.0, free_pct=25.0)
        sig3 = engine.evaluate_snapshot(s3)[0]
        inc3 = mgr.process_signal(sig3, now_wall=1050.0, now_mono=60.0)
        assert inc3 is not None and inc3["status"] == "resolved"
        assert "Time to resolve" in (written[0] / "postmortem.md").read_text(encoding="utf-8")
    finally:
        writer.stop(timeout=2.0)


def test_bundle_redaction_atomic_size_cap_and_retention(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Plant secrets in cmdline and journal_tail
    secret_snaps = [
        _make_snapshot(
            1000.0 + i,
            free_pct=3.0,
            cmdline="app --password=SuperSecret99 TOKEN=TokSecret88",
            journal_lines=["Authorization: Bearer BearerSecret77 failed"],
        )
        for i in range(10)
    ]
    inc = {
        "id": "sec12345",
        "rule": "disk_low",
        "dedupe_key": "/System/Volumes/Data",
        "opened_at": 1000.0,
        "captured_at": 1005.0,
        "resolved_at": None,
        "occurrences": 1,
        "peak_value": 3.0,
        "severity": "critical",
        "status": "captured",
        "title": "Disk low",
        "trigger": {"rule": "disk_low"},
        "manual": False,
    }

    bdir = write_incident_bundle(
        data_dir=tmp_path,
        incident=inc,
        snapshots=secret_snaps,
        trigger_data={"rule": "disk_low", "secret_arg": "TOKEN=TokSecret88"},
        collector_status=[],
        recent_events=[],
        max_bundle_bytes=1500,  # Force snapshot dropping to test size cap
    )
    assert (bdir / "snapshots.json.gz").exists()
    assert (bdir / "trigger.json").exists()
    assert (bdir / "context.json").exists()
    assert (bdir / "postmortem.md").exists()
    assert (bdir / "logs" / "journal_tail.log").exists()

    # Permissions check
    assert (bdir.stat().st_mode & 0o777) == 0o700
    assert ((bdir / "postmortem.md").stat().st_mode & 0o777) == 0o600

    # Verify secrets do NOT appear anywhere in bundle
    for fp in bdir.rglob("*"):
        if not fp.is_file():
            continue
        if fp.suffix == ".gz":
            with gzip.open(fp, "rb") as gz:
                text = gz.read().decode("utf-8")
        else:
            text = fp.read_text(encoding="utf-8")
        for secret in ("SuperSecret99", "TokSecret88", "BearerSecret77"):
            assert secret not in text

    # Test export zip redaction
    cfg_file = tmp_path / "sentinel.yaml"
    cfg_file.write_text(f"data_dir: {tmp_path}\n", encoding="utf-8")
    inc["bundle_path"] = str(bdir)
    with SentinelStore(tmp_path / "sentinel.db") as store:
        store.upsert_incident(inc)

    zip_out = tmp_path / "export.zip"
    res = runner.invoke(
        app, ["export", "sec12345", "--output", str(zip_out), "--config", str(cfg_file)]
    )
    assert res.exit_code == 0
    with zipfile.ZipFile(zip_out, "r") as zf:
        for name in zf.namelist():
            content = zf.read(name).decode("utf-8")
            for secret in ("SuperSecret99", "TokSecret88", "BearerSecret77"):
                assert secret not in content

    # Retention: must NEVER delete unresolved bundle even if old
    with SentinelStore(tmp_path / "sentinel.db") as store:
        deleted = enforce_bundle_retention(
            tmp_path, store, max_age_days=1, now_ts=1000.0 + 40 * 86400
        )
        assert deleted == []
        assert bdir.exists()

        # Once resolved, old bundle is deleted
        inc["status"] = "resolved"
        inc["resolved_at"] = 1010.0
        store.upsert_incident(inc)
        deleted2 = enforce_bundle_retention(
            tmp_path, store, max_age_days=1, now_ts=1000.0 + 40 * 86400
        )
        assert bdir.name in deleted2
        assert not bdir.exists()


def test_postmortems_for_disk_memory_and_manual(tmp_path: Path) -> None:
    snaps = [
        _make_snapshot(1000.0, free_pct=4.5, pressure="critical", rss=10_000_000),
        _make_snapshot(1030.0, free_pct=4.2, pressure="critical", rss=50_000_000),
    ]
    for rule, extra in (
        ("disk_low", {"peak_value": 4.2}),
        ("memory_pressure", {"peak_value": 2.0}),
        ("manual", {"manual": True}),
    ):
        inc = {
            "id": f"id-{rule}",
            "rule": rule,
            "opened_at": 1000.0,
            "captured_at": 1030.0,
            "resolved_at": 1060.0,
            "resolved_reason": "test",
            "occurrences": 2,
            "severity": "critical",
            "status": "resolved",
            "title": f"Test {rule}",
            "trigger": {"message": f"Trigger {rule}"},
            **extra,
        }
        md = generate_postmortem(inc, snaps)
        for section in (
            "## Summary",
            "## Timeline",
            "## Likely cause",
            "## Actions taken",
            "## Outcome",
            "## Follow-ups",
        ):
            assert section in md
        if rule == "disk_low":
            assert "## Space consumers" in md
            assert "## Top offenders" not in md
        elif rule == "memory_pressure":
            assert "## Top offenders (no baseline yet)" in md
            assert "## Space consumers" not in md

    # Manual incident creation via helper
    with SentinelStore(tmp_path / "m.db") as store:
        m_inc = create_manual_incident(store, tmp_path, "Manual test", "warning", snapshots=snaps)
        assert m_inc["manual"] is True
        assert Path(m_inc["bundle_path"]).exists()


def test_replay_cli_output(tmp_path: Path) -> None:
    cfg_file = tmp_path / "sentinel.yaml"
    cfg_file.write_text(f"data_dir: {tmp_path}\n", encoding="utf-8")

    target_ts = time.time()
    t_str = time.strftime("%H:%M", time.localtime(target_ts))
    d_str = time.strftime("%Y-%m-%d", time.localtime(target_ts))

    with SentinelStore(tmp_path / "sentinel.db") as store:
        store.insert_metrics(
            [
                (target_ts, "cpu.total_percent", "{}", 25.0),
                (target_ts, "ram.percent", "{}", 82.0),
                (target_ts, "swap.percent", "{}", 50.0),
                (target_ts, "disk.percent", "{}", 95.0),
            ]
        )

    res = runner.invoke(
        app, ["replay", "--at", t_str, "--date", d_str, "--window", "5m", "--config", str(cfg_file)]
    )
    assert res.exit_code == 0
    assert "Sentinel Replay:" in res.stdout
    assert "25.0%" in res.stdout
