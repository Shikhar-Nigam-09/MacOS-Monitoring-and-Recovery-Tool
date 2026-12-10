#!/usr/bin/env python3
"""Seed an isolated demo data directory & config for Sentinel screenshots and walkthroughs."""

from __future__ import annotations

import argparse
import json
import math
import shutil
import time
from pathlib import Path

from sentinel.config import SentinelConfig
from sentinel.incidents.bundle import write_incident_bundle
from sentinel.store.db import SentinelStore


def seed_demo(base_dir: Path, *, port: int = 8777) -> dict[str, str]:
    """Populate an isolated Sentinel demo environment and return paths/commands."""
    if base_dir.exists():
        shutil.rmtree(base_dir)
    data_dir = base_dir / "data"
    log_dir = base_dir / "logs"
    data_dir.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)

    repo_root = Path(__file__).resolve().parents[1]
    cfg_path = base_dir / "sentinel.demo.yaml"
    cfg_path.write_text(
        "\n".join(
            [
                f"data_dir: {data_dir}",
                f"log_dir: {log_dir}",
                "api:",
                "  enabled: true",
                "  host: 127.0.0.1",
                f"  port: {port}",
                "healing:",
                "  enabled: true",
                f"  runbooks_dir: {repo_root / 'config' / 'runbooks'}",
                "services:",
                f"  services_dir: {repo_root / 'config' / 'services'}",
                "",
            ]
        ),
        encoding="utf-8",
    )

    cfg = SentinelConfig.model_validate(
        {
            "data_dir": str(data_dir),
            "log_dir": str(log_dir),
            "api": {"enabled": True, "host": "127.0.0.1", "port": port},
            "healing": {"enabled": True, "runbooks_dir": str(repo_root / "config" / "runbooks")},
            "services": {"services_dir": str(repo_root / "config" / "services")},
        }
    )

    now = time.time()
    db_path = data_dir / "sentinel.db"
    with SentinelStore(db_path) as store:
        # 1. 30 minutes of realistic time-series metrics (every 15s = 120 points)
        metrics_rows: list[tuple[float, str, str, float]] = []
        disk_label = json.dumps({"mount": "/System/Volumes/Data"})
        for i in range(120):
            ts = now - (120 - i) * 15
            spike = 42.0 if 80 <= i <= 95 else 0.0
            cpu = round(14.0 + 5.0 * math.sin(i / 6.0) + spike, 2)
            mem = round(64.0 + 4.0 * math.cos(i / 10.0) + (12.0 if i >= 90 else 0.0), 2)
            swap_out = float(32_000_000 if 85 <= i <= 92 else 120_000)
            disk_used = 78.4 + (0.4 if i < 60 else -4.2)
            dns_ms = round(8.5 + 2.0 * abs(math.sin(i / 5.0)), 2)
            metrics_rows.extend(
                [
                    (ts, "cpu_percent_total", "{}", cpu),
                    (ts, "mem_percent", "{}", mem),
                    (ts, "swap_out_rate_bps", "{}", swap_out),
                    (ts, "disk_used_percent", disk_label, round(disk_used, 2)),
                    (ts, "net_dns_ms", "{}", dns_ms),
                    (ts, "sentinel_daemon_cpu_percent", "{}", 0.94),
                    (ts, "sentinel_daemon_rss_bytes", "{}", 31_200_000.0),
                ]
            )
        store.insert_metrics(metrics_rows)

        # 2. Top process samples
        procs = [
            (4120, "python3", 46.2, 620_000_000, 8, 42),
            (3810, "WindowServer", 18.4, 480_000_000, 14, 180),
            (5102, "node", 11.7, 390_000_000, 11, 64),
            (2901, "postgres", 4.1, 210_000_000, 6, 38),
            (6190, "sentinel", 0.9, 31_200_000, 5, 24),
        ]
        store.conn.executemany(
            "INSERT INTO process_samples (ts, pid, name, cpu, rss, threads, fds) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            [(now - 5, p[0], p[1], p[2], p[3], p[4], p[5]) for p in procs],
        )

        # 3. Services
        for name, project, state, restarts, pid in [
            ("db", "demo", "running", 0, 2901),
            ("backend", "demo", "running", 1, 4120),
            ("redis", "local-dev", "running", 0, 2955),
        ]:
            store.upsert_service(
                {
                    "name": name,
                    "project": project,
                    "state": state,
                    "last_health_ts": now - 5,
                    "restarts": restarts,
                    "pid": pid,
                    "managed": project == "demo",
                    "updated_at": now - 5,
                }
            )

        # 4. Collector status & baselines
        collector_rows: list[dict[str, object]] = []
        for cname in (
            "cpu_mem",
            "processes",
            "disk",
            "ports",
            "net_probe",
            "battery_temp",
            "services",
        ):
            store.conn.execute(
                "INSERT OR REPLACE INTO collector_status (name, last_ok_ts, consecutive_failures, last_error) "
                "VALUES (?, ?, 0, NULL)",
                (cname, now - 5),
            )
            collector_rows.append({"name": cname, "last_ok_ts": now - 5, "consecutive_failures": 0})

        store.save_baselines(
            [
                ("cpu_percent_total", "global", 15.2, 3.4, 1200, now, b"[]"),
                ("net_dns_ms", "global", 8.9, 1.6, 950, now, b"[]"),
            ]
        )

        # 5. Incidents + bundles
        demo_incidents = [
            {
                "id": "inc-demo-mem-01",
                "rule": "memory_pressure",
                "dedupe_key": "memory_pressure",
                "severity": "warning",
                "status": "open",
                "title": "macOS memory pressure warning (free 14%)",
                "opened_at": now - 420,
                "resolved_at": None,
                "reason": None,
                "detail": {
                    "pressure_level": "warn",
                    "free_percent": 14,
                    "top_rss_process": "python3",
                },
            },
            {
                "id": "inc-demo-disk-02",
                "rule": "disk_low",
                "dedupe_key": "disk_low:/System/Volumes/Data",
                "severity": "warning",
                "status": "resolved",
                "title": "Low disk space on /System/Volumes/Data (89.2% used)",
                "opened_at": now - 1600,
                "resolved_at": now - 900,
                "reason": "Cleared DerivedData & npm cache",
                "detail": {"mountpoint": "/System/Volumes/Data", "used_percent": 89.2},
            },
            {
                "id": "inc-demo-svc-03",
                "rule": "service_down",
                "dedupe_key": "service_down:backend",
                "severity": "critical",
                "status": "resolved",
                "title": "Service backend failed health check (HTTP 503)",
                "opened_at": now - 2400,
                "resolved_at": now - 2280,
                "reason": "Restarted after backoff",
                "detail": {"service": "backend", "project": "demo", "restarts": 1},
            },
        ]

        snaps = [
            {
                "ts": now - 15,
                "collectors": {
                    "cpu_mem": {
                        "ok": True,
                        "data": {"cpu_percent_total": 18.5, "mem_percent": 68.2},
                    },
                    "disk": {
                        "ok": True,
                        "data": {"mounts": [{"mountpoint": "/", "used_percent": 74.2}]},
                    },
                },
            }
        ]
        for item in demo_incidents:
            incident_dict = {
                "id": item["id"],
                "rule": item["rule"],
                "severity": item["severity"],
                "status": item["status"],
                "title": item["title"],
                "opened_at": item["opened_at"],
                "resolved_at": item["resolved_at"],
            }
            bdir = write_incident_bundle(
                data_dir=data_dir,
                incident=incident_dict,
                snapshots=snaps,
                trigger_data={"rule": item["rule"], "detail": item["detail"]},
                collector_status=collector_rows,
                recent_events=[],
                config=cfg,
                uptime_seconds=3600.0,
            )
            store.conn.execute(
                """
                INSERT OR REPLACE INTO incidents (
                    id, rule, dedupe_key, first_seen_at, opened_at, captured_at, resolved_at,
                    last_seen_at, occurrences, eval_count, peak_value, severity, status,
                    title, trigger, resolved_reason, manual, bundle_path
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 3, 89.2, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    item["id"],
                    item["rule"],
                    item["dedupe_key"],
                    item["opened_at"],
                    item["opened_at"],
                    item["opened_at"],
                    item["resolved_at"],
                    now - 10,
                    item["severity"],
                    item["status"],
                    item["title"],
                    json.dumps(item["detail"]),
                    item["reason"],
                    str(bdir),
                ),
            )

        store.insert_action(
            {
                "id": "act-demo-01",
                "ts": now - 400,
                "incident_id": "inc-demo-mem-01",
                "plan_id": "plan-demo-01",
                "step": 1,
                "runbook": "memory-hog",
                "action": "renice_process",
                "mode": "shadow",
                "status": "shadow_planned",
                "duration_ms": 4,
                "verified": True,
                "detail": "Shadow plan: renice pid=4120 (python3) +10",
            }
        )
        store.conn.commit()

    return {
        "base_dir": str(base_dir),
        "config": str(cfg_path),
        "db_path": str(db_path),
        "dashboard_cmd": f"sentinel --config {cfg_path} api serve",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Seed an isolated Sentinel demo environment.")
    parser.add_argument("--dir", default="/tmp/sentinel-demo", help="Isolated demo directory.")
    parser.add_argument("--port", type=int, default=8777, help="Demo API port.")
    args = parser.parse_args()

    info = seed_demo(Path(args.dir).resolve(), port=args.port)
    print("Seeded isolated Sentinel demo:")
    for k, v in info.items():
        print(f"  {k}: {v}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
