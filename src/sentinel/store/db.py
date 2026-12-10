"""SQLite WAL storage, schema migrations, collector persistence, and retention."""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from sentinel.collectors.base import CollectorResult

SCHEMA_VERSION = 6
_SCHEMA_PATH = Path(__file__).with_name("schema.sql")


def enforce_data_permissions(data_dir: Path) -> None:
    """Ensure data_dir and subdirs are 0700 and data/bundle files are 0600."""
    if not data_dir.exists():
        return
    with contextlib.suppress(OSError):
        if (data_dir.stat().st_mode & 0o777) != 0o700:
            os.chmod(data_dir, 0o700)
    for root, dirs, files in os.walk(data_dir):
        root_p = Path(root)
        for d in dirs:
            dp = root_p / d
            with contextlib.suppress(OSError):
                if (dp.stat().st_mode & 0o777) != 0o700:
                    os.chmod(dp, 0o700)
        for f in files:
            fp = root_p / f
            with contextlib.suppress(OSError):
                if (fp.stat().st_mode & 0o777) != 0o600:
                    os.chmod(fp, 0o600)


def _extract_metrics(result: CollectorResult) -> list[tuple[float, str, str, float]]:
    """Extract (ts, name, labels_json, value) rows from a successful CollectorResult."""
    if not result.ok:
        return []

    rows: list[tuple[float, str, str, float]] = []
    ts = result.ts
    data = result.data

    def add(metric_name: str, value: float | int | bool | None, labels: dict[str, Any] | None = None) -> None:
        if value is None:
            return
        num = float(int(value) if isinstance(value, bool) else value)
        rows.append((ts, metric_name, json.dumps(labels or {}, sort_keys=True), num))

    if result.name == "cpu_mem":
        add("cpu.total_percent", data.get("cpu_percent_total"))
        for idx, val in enumerate(data.get("cpu_percent_per_core") or []):
            add("cpu.core_percent", val, {"core": idx})
        load = data.get("load_avg") or {}
        add("cpu.load_1m", load.get("1m"))
        add("cpu.load_5m", load.get("5m"))
        add("cpu.load_15m", load.get("15m"))
        ram = data.get("ram") or {}
        add("ram.percent", ram.get("percent"))
        add("ram.used_bytes", ram.get("used_bytes"))
        add("ram.available_bytes", ram.get("available_bytes"))
        swap = data.get("swap") or {}
        add("swap.percent", swap.get("percent"))
        add("swap.used_bytes", swap.get("used_bytes"))
        add("swap.swapins_bytes", swap.get("swapins_bytes"))
        add("swap.swapouts_bytes", swap.get("swapouts_bytes"))
        add("swap.pageins_bytes", swap.get("pageins_bytes"))
        add("swap.pageouts_bytes", swap.get("pageouts_bytes"))

    elif result.name == "processes":
        add("processes.total_count", data.get("total_processes"))

    elif result.name == "disk":
        for mount in data.get("mounts") or []:
            lbl = {
                "mount": mount.get("mountpoint", ""),
                "device": mount.get("device", ""),
                "primary": bool(mount.get("primary")),
            }
            add("disk.percent", mount.get("percent"), lbl)
            add("disk.used_bytes", mount.get("used_bytes"), lbl)
            add("disk.free_bytes", mount.get("free_bytes"), lbl)
        io = data.get("io_counters") or {}
        add("disk.io.read_bytes", io.get("read_bytes"))
        add("disk.io.write_bytes", io.get("write_bytes"))

    elif result.name == "network_probe":
        for leg in ("gateway", "upstream"):
            seg = data.get(leg) or {}
            add(f"net.{leg}.reachable", seg.get("reachable"))
            add(f"net.{leg}.loss_percent", seg.get("loss_percent"))
            add(f"net.{leg}.avg_rtt_ms", seg.get("avg_rtt_ms"))
        dns = data.get("dns") or {}
        add("net.dns.ok", dns.get("ok"))
        add("net.dns.duration_ms", dns.get("duration_ms"))

    elif result.name == "ports":
        listening = data.get("listening") or []
        add("ports.listening_count", len(listening))

    elif result.name == "docker":
        avail = data.get("available")
        add("docker.available", avail)
        containers = data.get("containers") or []
        add("docker.container_count", len(containers))
        for container in containers:
            lbl = {"container": container.get("name", ""), "state": container.get("state", "")}
            add("docker.container.cpu_percent", container.get("cpu_percent"), lbl)
            add("docker.container.mem_percent", container.get("mem_percent"), lbl)

    elif result.name == "battery_temp":
        batt = data.get("battery") or {}
        if batt.get("available"):
            add("battery.percent", batt.get("percent"))
            add("battery.power_plugged", batt.get("power_plugged"))

    return rows


def _extract_process_samples(
    result: CollectorResult,
) -> list[tuple[float, int, str, float, int, int, int | None]]:
    """Extract deduplicated process_samples rows from a processes CollectorResult."""
    if not result.ok or result.name != "processes":
        return []

    by_pid: dict[int, dict[str, Any]] = {}
    for bucket in ("top_by_cpu", "top_by_rss"):
        for proc in result.data.get(bucket) or []:
            pid = proc.get("pid")
            if pid is not None and pid not in by_pid:
                by_pid[int(pid)] = proc

    rows: list[tuple[float, int, str, float, int, int, int | None]] = []
    for pid, proc in by_pid.items():
        rows.append(
            (
                result.ts,
                pid,
                str(proc.get("name") or f"pid-{pid}"),
                float(proc.get("cpu_percent") or 0.0),
                int(proc.get("rss_bytes") or 0),
                int(proc.get("threads") or 0),
                int(proc["open_fds"]) if proc.get("open_fds") is not None else None,
            )
        )
    return rows


class SentinelStore:
    """SQLite WAL store for Sentinel metrics, processes, events, and status."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(self.db_path.parent, 0o700)

        is_new = not self.db_path.exists()
        self.conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA synchronous=NORMAL;")
        self.conn.execute("PRAGMA foreign_keys=ON;")
        if is_new:
            with contextlib.suppress(OSError):
                os.chmod(self.db_path, 0o600)
        self.migrate()
        enforce_data_permissions(self.db_path.parent)

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self.conn.close()

    def __enter__(self) -> SentinelStore:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def get_schema_version(self) -> int:
        """Return the current applied schema version (0 if uninitialized)."""
        cur = self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='schema_version'"
        )
        if cur.fetchone() is None:
            return 0
        row = self.conn.execute("SELECT MAX(version) AS v FROM schema_version").fetchone()
        return int(row["v"]) if row is not None and row["v"] is not None else 0

    def migrate(self) -> None:
        """Apply base schema and any pending migrations idempotently."""
        current = self.get_schema_version()
        if current >= SCHEMA_VERSION:
            return

        if current == 0:
            schema_sql = _SCHEMA_PATH.read_text(encoding="utf-8")
            with self.conn:
                self.conn.executescript(schema_sql)
                self.conn.execute(
                    "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
                    (SCHEMA_VERSION, time.time()),
                )
            return

        if current < 3:
            existing_cols = {
                str(r["name"])
                for r in self.conn.execute("PRAGMA table_info(incidents)").fetchall()
            }
            add_cols: list[tuple[str, str]] = [
                ("rule", "TEXT NOT NULL DEFAULT ''"),
                ("dedupe_key", "TEXT NOT NULL DEFAULT ''"),
                ("first_seen_at", "REAL"),
                ("captured_at", "REAL"),
                ("last_seen_at", "REAL NOT NULL DEFAULT 0"),
                ("occurrences", "INTEGER NOT NULL DEFAULT 1"),
                ("eval_count", "INTEGER NOT NULL DEFAULT 1"),
                ("peak_value", "REAL"),
                ("resolved_reason", "TEXT"),
                ("manual", "INTEGER NOT NULL DEFAULT 0"),
            ]
            with self.conn:
                for col_name, col_def in add_cols:
                    if col_name not in existing_cols:
                        self.conn.execute(
                            f"ALTER TABLE incidents ADD COLUMN {col_name} {col_def}"
                        )
                self.conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents (status)"
                )
                self.conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_incidents_rule_dedupe "
                    "ON incidents (rule, dedupe_key, status)"
                )
                self.conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_incidents_opened_at ON incidents (opened_at)"
                )
                self.conn.execute(
                    "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
                    (3, time.time()),
                )

        if current < 4:
            with self.conn:
                self.conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS baselines (
                        metric TEXT NOT NULL,
                        bucket TEXT NOT NULL,
                        median REAL NOT NULL,
                        mad REAL NOT NULL,
                        n INTEGER NOT NULL,
                        updated_at REAL NOT NULL,
                        values_blob BLOB,
                        PRIMARY KEY (metric, bucket)
                    )
                    """
                )
                b_cols = {
                    str(r["name"])
                    for r in self.conn.execute("PRAGMA table_info(baselines)").fetchall()
                }
                if "values_blob" not in b_cols:
                    self.conn.execute("ALTER TABLE baselines ADD COLUMN values_blob BLOB")
                self.conn.execute(
                    "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
                    (4, time.time()),
                )

        if current < 5:
            with self.conn:
                self.conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS actions (
                        id TEXT PRIMARY KEY,
                        ts REAL NOT NULL,
                        incident_id TEXT,
                        plan_id TEXT NOT NULL DEFAULT '',
                        step INTEGER NOT NULL DEFAULT 0,
                        runbook TEXT NOT NULL,
                        action TEXT NOT NULL,
                        mode TEXT NOT NULL,
                        status TEXT NOT NULL,
                        duration_ms INTEGER NOT NULL DEFAULT 0,
                        verified INTEGER,
                        detail TEXT NOT NULL
                    )
                    """
                )
            a_cols = {
                str(r["name"])
                for r in self.conn.execute("PRAGMA table_info(actions)").fetchall()
            }
            add_action_cols: list[tuple[str, str]] = [
                ("plan_id", "TEXT NOT NULL DEFAULT ''"),
                ("step", "INTEGER NOT NULL DEFAULT 0"),
                ("duration_ms", "INTEGER NOT NULL DEFAULT 0"),
                ("verified", "INTEGER"),
            ]
            with self.conn:
                for col_name, col_def in add_action_cols:
                    if col_name not in a_cols:
                        self.conn.execute(
                            f"ALTER TABLE actions ADD COLUMN {col_name} {col_def}"
                        )
                self.conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_actions_ts ON actions (ts)"
                )
                self.conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_actions_incident_id ON actions (incident_id)"
                )
                self.conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_actions_runbook_ts ON actions (runbook, ts)"
                )
                self.conn.execute(
                    "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
                    (5, time.time()),
                )

        if current < 6:
            with self.conn:
                self.conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS services (
                        name TEXT PRIMARY KEY,
                        project TEXT NOT NULL,
                        state TEXT NOT NULL,
                        last_health_ts REAL,
                        restarts INTEGER NOT NULL DEFAULT 0,
                        last_error TEXT,
                        pid INTEGER,
                        create_time REAL,
                        managed INTEGER NOT NULL DEFAULT 1,
                        last_exit_code INTEGER,
                        last_restart_ts REAL,
                        updated_at REAL
                    )
                    """
                )
            s_cols = {
                str(r["name"])
                for r in self.conn.execute("PRAGMA table_info(services)").fetchall()
            }
            add_service_cols: list[tuple[str, str]] = [
                ("pid", "INTEGER"),
                ("create_time", "REAL"),
                ("managed", "INTEGER NOT NULL DEFAULT 1"),
                ("last_exit_code", "INTEGER"),
                ("last_restart_ts", "REAL"),
                ("updated_at", "REAL"),
            ]
            with self.conn:
                for col_name, col_def in add_service_cols:
                    if col_name not in s_cols:
                        self.conn.execute(
                            f"ALTER TABLE services ADD COLUMN {col_name} {col_def}"
                        )
                self.conn.execute(
                    "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
                    (SCHEMA_VERSION, time.time()),
                )

    def upsert_service(self, row: dict[str, Any]) -> None:
        """Insert or update a managed/watched service state row."""
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO services (
                    name, project, state, last_health_ts, restarts, last_error,
                    pid, create_time, managed, last_exit_code, last_restart_ts, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    project=excluded.project,
                    state=excluded.state,
                    last_health_ts=excluded.last_health_ts,
                    restarts=excluded.restarts,
                    last_error=excluded.last_error,
                    pid=excluded.pid,
                    create_time=excluded.create_time,
                    managed=excluded.managed,
                    last_exit_code=excluded.last_exit_code,
                    last_restart_ts=excluded.last_restart_ts,
                    updated_at=excluded.updated_at
                """,
                (
                    str(row["name"]),
                    str(row["project"]),
                    str(row["state"]),
                    row.get("last_health_ts"),
                    int(row.get("restarts") or 0),
                    row.get("last_error"),
                    row.get("pid"),
                    row.get("create_time"),
                    1 if row.get("managed", True) else 0,
                    row.get("last_exit_code"),
                    row.get("last_restart_ts"),
                    row.get("updated_at") if row.get("updated_at") is not None else time.time(),
                ),
            )

    def get_service(self, name: str) -> dict[str, Any] | None:
        """Fetch a single service row by name."""
        r = self.conn.execute(
            "SELECT name, project, state, last_health_ts, restarts, last_error, "
            "pid, create_time, managed, last_exit_code, last_restart_ts, updated_at "
            "FROM services WHERE name = ?",
            (name,),
        ).fetchone()
        return dict(r) if r is not None else None

    def list_services(self, project: str | None = None) -> list[dict[str, Any]]:
        """List all service rows, optionally filtered by project."""
        if project:
            rows = self.conn.execute(
                "SELECT name, project, state, last_health_ts, restarts, last_error, "
                "pid, create_time, managed, last_exit_code, last_restart_ts, updated_at "
                "FROM services WHERE project = ? ORDER BY name ASC",
                (project,),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT name, project, state, last_health_ts, restarts, last_error, "
                "pid, create_time, managed, last_exit_code, last_restart_ts, updated_at "
                "FROM services ORDER BY project ASC, name ASC"
            ).fetchall()
        return [dict(r) for r in rows]

    def insert_action(self, action_row: dict[str, Any]) -> None:
        """Insert an audit row into the actions table."""
        detail_val = action_row.get("detail")
        detail_json = (
            detail_val if isinstance(detail_val, str) else json.dumps(detail_val or {})
        )
        verified_raw = action_row.get("verified")
        verified_val = None if verified_raw is None else (1 if verified_raw else 0)
        with self.conn:
            self.conn.execute(
                """
                INSERT OR REPLACE INTO actions (
                    id, ts, incident_id, plan_id, step, runbook, action,
                    mode, status, duration_ms, verified, detail
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(action_row["id"]),
                    float(action_row["ts"]),
                    action_row.get("incident_id"),
                    str(action_row.get("plan_id") or ""),
                    int(action_row.get("step") or 0),
                    str(action_row["runbook"]),
                    str(action_row["action"]),
                    str(action_row["mode"]),
                    str(action_row["status"]),
                    int(action_row.get("duration_ms") or 0),
                    verified_val,
                    detail_json,
                ),
            )

    def fetch_actions(
        self,
        incident_id: str | None = None,
        runbook: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Fetch recent action audit rows, optionally filtered by incident_id or runbook."""
        clauses: list[str] = []
        params: list[Any] = []
        if incident_id:
            clauses.append("incident_id = ?")
            params.append(incident_id)
        if runbook:
            clauses.append("runbook = ?")
            params.append(runbook)
        where = f"WHERE {' AND '.join(clauses)} " if clauses else ""
        params.append(max(1, limit))
        rows = self.conn.execute(
            f"SELECT id, ts, incident_id, plan_id, step, runbook, action, mode, status, "
            f"duration_ms, verified, detail FROM actions {where}ORDER BY ts DESC, step ASC LIMIT ?",
            tuple(params),
        ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            try:
                d["detail"] = json.loads(d["detail"]) if d.get("detail") else {}
            except json.JSONDecodeError:
                d["detail"] = {"raw": d.get("detail")}
            out.append(d)
        return out

    def count_recent_runbook_runs(self, runbook: str, since_ts: float) -> int:
        """Count distinct executed/attempted real runbook plans since since_ts."""
        row = self.conn.execute(
            "SELECT COUNT(DISTINCT plan_id) AS cnt FROM actions "
            "WHERE runbook = ? AND ts >= ? AND mode = 'auto' "
            "AND status IN ('executed', 'failed', 'verify_failed')",
            (runbook, since_ts),
        ).fetchone()
        return int(row["cnt"]) if row is not None else 0

    def last_runbook_run_ts(self, runbook: str) -> float | None:
        """Return timestamp of the most recent non-skipped real runbook execution."""
        row = self.conn.execute(
            "SELECT MAX(ts) AS max_ts FROM actions "
            "WHERE runbook = ? AND mode = 'auto' "
            "AND status IN ('executed', 'failed', 'verify_failed')",
            (runbook,),
        ).fetchone()
        if row is not None and row["max_ts"] is not None:
            return float(row["max_ts"])
        return None

    def count_recent_verify_failures(self, runbook: str, since_ts: float) -> int:
        """Count distinct plans where verification failed for a runbook since since_ts."""
        row = self.conn.execute(
            "SELECT COUNT(DISTINCT plan_id) AS cnt FROM actions "
            "WHERE runbook = ? AND ts >= ? AND status = 'verify_failed'",
            (runbook, since_ts),
        ).fetchone()
        return int(row["cnt"]) if row is not None else 0

    def persist_results(self, results: Iterable[CollectorResult]) -> None:
        """Persist a batch of CollectorResults in a single transaction."""
        metric_rows: list[tuple[float, str, str, float]] = []
        proc_rows: list[tuple[float, int, str, float, int, int, int | None]] = []
        event_rows: list[tuple[float, str, str, str, str]] = []
        status_updates: list[CollectorResult] = []

        for res in results:
            status_updates.append(res)
            if res.ok:
                metric_rows.extend(_extract_metrics(res))
                proc_rows.extend(_extract_process_samples(res))
            else:
                event_rows.append(
                    (
                        res.ts,
                        f"collector.{res.name}",
                        "warning",
                        res.error or f"Collector '{res.name}' failed",
                        json.dumps({"duration_ms": res.duration_ms}),
                    )
                )

        with self.conn:
            if metric_rows:
                self.conn.executemany(
                    "INSERT INTO metrics (ts, name, labels, value) VALUES (?, ?, ?, ?)",
                    metric_rows,
                )
            if proc_rows:
                self.conn.executemany(
                    "INSERT INTO process_samples (ts, pid, name, cpu, rss, threads, fds) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    proc_rows,
                )
            if event_rows:
                self.conn.executemany(
                    "INSERT INTO events (ts, source, level, message, data) VALUES (?, ?, ?, ?, ?)",
                    event_rows,
                )
            for res in status_updates:
                if res.ok:
                    self.conn.execute(
                        """
                        INSERT INTO collector_status (name, last_ok_ts, consecutive_failures, last_error)
                        VALUES (?, ?, 0, NULL)
                        ON CONFLICT(name) DO UPDATE SET
                            last_ok_ts = excluded.last_ok_ts,
                            consecutive_failures = 0,
                            last_error = NULL
                        """,
                        (res.name, res.ts),
                    )
                else:
                    self.conn.execute(
                        """
                        INSERT INTO collector_status (name, last_ok_ts, consecutive_failures, last_error)
                        VALUES (?, NULL, 1, ?)
                        ON CONFLICT(name) DO UPDATE SET
                            consecutive_failures = collector_status.consecutive_failures + 1,
                            last_error = excluded.last_error
                        """,
                        (res.name, res.error),
                    )

    def prune_raw_samples(self, raw_days: int, now_ts: float | None = None) -> dict[str, int]:
        """Delete raw metrics, process_samples, and events older than raw_days."""
        cutoff = (now_ts if now_ts is not None else time.time()) - (raw_days * 86400)
        with self.conn:
            m_cur = self.conn.execute("DELETE FROM metrics WHERE ts < ?", (cutoff,))
            p_cur = self.conn.execute("DELETE FROM process_samples WHERE ts < ?", (cutoff,))
            e_cur = self.conn.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
        return {
            "metrics": m_cur.rowcount,
            "process_samples": p_cur.rowcount,
            "events": e_cur.rowcount,
        }

    def enforce_max_db_size(
        self, max_db_mb: float, chunk_rows: int = 5000
    ) -> dict[str, Any]:
        """Emergency-prune oldest raw samples if DB+WAL exceeds max_db_mb."""
        max_bytes = int(max_db_mb * 1024 * 1024)
        initial_bytes = self.get_db_size_bytes()
        if initial_bytes <= max_bytes:
            return {"pruned": False, "initial_bytes": initial_bytes, "final_bytes": initial_bytes}

        deleted_metrics = 0
        deleted_procs = 0
        for _ in range(20):
            if self.get_db_size_bytes() <= max_bytes:
                break
            with self.conn:
                m_cur = self.conn.execute(
                    "DELETE FROM metrics WHERE id IN "
                    "(SELECT id FROM metrics ORDER BY ts ASC, id ASC LIMIT ?)",
                    (chunk_rows,),
                )
                p_cur = self.conn.execute(
                    "DELETE FROM process_samples WHERE id IN "
                    "(SELECT id FROM process_samples ORDER BY ts ASC, id ASC LIMIT ?)",
                    (chunk_rows,),
                )
                deleted_metrics += max(0, m_cur.rowcount)
                deleted_procs += max(0, p_cur.rowcount)
            self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            if m_cur.rowcount == 0 and p_cur.rowcount == 0:
                break
            if self.get_db_size_bytes() > max_bytes:
                self.conn.execute("VACUUM;")

        final_bytes = self.get_db_size_bytes()
        self.insert_event(
            time.time(),
            "storage",
            "warning",
            f"DB+WAL size ({initial_bytes / (1024*1024):.1f}MB) exceeded max_db_mb "
            f"({max_db_mb}MB); pruned {deleted_metrics} metrics and {deleted_procs} process_samples",
            {
                "initial_bytes": initial_bytes,
                "final_bytes": final_bytes,
                "deleted_metrics": deleted_metrics,
                "deleted_process_samples": deleted_procs,
            },
        )
        return {
            "pruned": True,
            "initial_bytes": initial_bytes,
            "final_bytes": final_bytes,
            "deleted_metrics": deleted_metrics,
            "deleted_process_samples": deleted_procs,
        }

    def fetch_self_health_history(
        self, hours: float = 24.0, now_ts: float | None = None
    ) -> dict[str, Any]:
        """Summarize sentinel_* self-health metrics and daemon events over the last N hours."""
        now = now_ts if now_ts is not None else time.time()
        since = now - (max(0.1, hours) * 3600.0)
        names = (
            "sentinel_daemon_rss_bytes",
            "sentinel_daemon_cpu_percent",
            "sentinel_loop_lag_ms",
            "sentinel_db_size_bytes",
        )
        placeholders = ",".join("?" for _ in names)
        rows = self.conn.execute(
            f"SELECT ts, name, value FROM metrics WHERE ts >= ? AND name IN ({placeholders}) ORDER BY ts ASC",
            (since, *names),
        ).fetchall()

        by_name: dict[str, list[tuple[float, float]]] = {n: [] for n in names}
        for r in rows:
            by_name[str(r["name"])].append((float(r["ts"]), float(r["value"])))

        restarts = self.conn.execute(
            "SELECT COUNT(*) FROM events WHERE ts >= ? AND source = 'daemon' "
            "AND message LIKE 'Sentinel daemon started%'",
            (since,),
        ).fetchone()[0]
        sleep_gaps = self.conn.execute(
            "SELECT COUNT(*) FROM events WHERE ts >= ? AND source = 'scheduler' "
            "AND message LIKE 'system gap detected%'",
            (since,),
        ).fetchone()[0]

        def _stats(pts: list[tuple[float, float]]) -> dict[str, float | int]:
            if not pts:
                return {"count": 0, "min": 0.0, "avg": 0.0, "max": 0.0, "delta": 0.0, "last": 0.0}
            vals = [v for _, v in pts]
            return {
                "count": len(vals),
                "min": round(min(vals), 2),
                "avg": round(sum(vals) / len(vals), 2),
                "max": round(max(vals), 2),
                "delta": round(vals[-1] - vals[0], 2),
                "last": round(vals[-1], 2),
            }

        return {
            "hours": hours,
            "rss_bytes": _stats(by_name["sentinel_daemon_rss_bytes"]),
            "cpu_percent": _stats(by_name["sentinel_daemon_cpu_percent"]),
            "loop_lag_ms": _stats(by_name["sentinel_loop_lag_ms"]),
            "db_size_bytes": _stats(by_name["sentinel_db_size_bytes"]),
            "restart_count": int(restarts),
            "sleep_gaps": int(sleep_gaps),
        }

    def fetch_task_profile(
        self, hours: float = 24.0, now_ts: float | None = None
    ) -> list[dict[str, Any]]:
        """Aggregate sentinel_task_* metrics sorted by total CPU time descending."""
        now = now_ts if now_ts is not None else time.time()
        since = now - (max(0.1, hours) * 3600.0)
        names = (
            "sentinel_task_ms",
            "sentinel_task_cpu_ms",
            "sentinel_task_count",
            "sentinel_task_max_ms",
        )
        placeholders = ",".join("?" for _ in names)
        rows = self.conn.execute(
            f"SELECT name, labels, value FROM metrics WHERE ts >= ? AND name IN ({placeholders})",
            (since, *names),
        ).fetchall()

        agg: dict[str, dict[str, float]] = {}
        for r in rows:
            try:
                task = str(json.loads(str(r["labels"] or "{}")).get("task") or "unknown")
            except json.JSONDecodeError:
                task = "unknown"
            entry = agg.setdefault(
                task, {"wall_ms": 0.0, "cpu_ms": 0.0, "count": 0.0, "max_ms": 0.0}
            )
            mname = str(r["name"])
            val = float(r["value"])
            if mname == "sentinel_task_ms":
                entry["wall_ms"] += val
            elif mname == "sentinel_task_cpu_ms":
                entry["cpu_ms"] += val
            elif mname == "sentinel_task_count":
                entry["count"] += val
            elif mname == "sentinel_task_max_ms":
                entry["max_ms"] = max(entry["max_ms"], val)

        result: list[dict[str, Any]] = []
        for task, vals in agg.items():
            cnt = int(vals["count"])
            mean_ms = (vals["wall_ms"] / cnt) if cnt > 0 else 0.0
            result.append(
                {
                    "task": task,
                    "count": cnt,
                    "total_cpu_ms": round(vals["cpu_ms"], 2),
                    "total_wall_ms": round(vals["wall_ms"], 2),
                    "mean_ms": round(mean_ms, 2),
                    "max_ms": round(vals["max_ms"], 2),
                }
            )
        result.sort(key=lambda x: x["total_cpu_ms"], reverse=True)
        return result

    def insert_metrics(self, rows: list[tuple[float, str, str, float]]) -> None:
        """Insert raw (ts, name, labels_json, value) metric rows in a single transaction."""
        if not rows:
            return
        with self.conn:
            self.conn.executemany(
                "INSERT INTO metrics (ts, name, labels, value) VALUES (?, ?, ?, ?)",
                rows,
            )

    def insert_event(
        self,
        ts: float,
        source: str,
        level: str,
        message: str,
        data: dict[str, Any] | None = None,
    ) -> None:
        """Insert a single event row."""
        with self.conn:
            self.conn.execute(
                "INSERT INTO events (ts, source, level, message, data) VALUES (?, ?, ?, ?, ?)",
                (ts, source, level, message, json.dumps(data or {}, sort_keys=True)),
            )

    def fetch_collector_status(self) -> list[dict[str, Any]]:
        """Return all rows from collector_status."""
        rows = self.conn.execute(
            "SELECT name, last_ok_ts, consecutive_failures, last_error "
            "FROM collector_status ORDER BY name"
        ).fetchall()
        return [dict(r) for r in rows]

    def fetch_latest_metrics(self, names: list[str] | None = None) -> dict[str, dict[str, Any]]:
        """Return the most recent value for each requested (or all) metric names."""
        if names:
            placeholders = ",".join("?" for _ in names)
            query = (
                f"SELECT m.name, m.ts, m.labels, m.value FROM metrics m "
                f"INNER JOIN (SELECT name, MAX(id) AS max_id FROM metrics "
                f"WHERE name IN ({placeholders}) GROUP BY name) latest "
                f"ON m.id = latest.max_id"
            )
            rows = self.conn.execute(query, tuple(names)).fetchall()
        else:
            query = (
                "SELECT m.name, m.ts, m.labels, m.value FROM metrics m "
                "INNER JOIN (SELECT name, MAX(id) AS max_id FROM metrics GROUP BY name) latest "
                "ON m.id = latest.max_id"
            )
            rows = self.conn.execute(query).fetchall()
        return {str(r["name"]): dict(r) for r in rows}

    def fetch_latest_processes(self, limit: int = 10) -> list[dict[str, Any]]:
        """Return the most recent batch of process_samples ordered by CPU% desc."""
        ts_row = self.conn.execute("SELECT MAX(ts) AS max_ts FROM process_samples").fetchone()
        if ts_row is None or ts_row["max_ts"] is None:
            return []
        rows = self.conn.execute(
            "SELECT pid, name, cpu, rss, threads, fds FROM process_samples "
            "WHERE ts = ? ORDER BY cpu DESC LIMIT ?",
            (ts_row["max_ts"], limit),
        ).fetchall()
        return [dict(r) for r in rows]

    def fetch_table_counts(self) -> dict[str, int]:
        """Return row counts for all core tables."""
        tables = (
            "metrics",
            "process_samples",
            "events",
            "incidents",
            "actions",
            "services",
            "baselines",
            "collector_status",
        )
        counts: dict[str, int] = {}
        for tbl in tables:
            row = self.conn.execute(f"SELECT COUNT(*) AS cnt FROM {tbl}").fetchone()
            counts[tbl] = int(row["cnt"]) if row is not None else 0
        return counts

    def get_db_size_bytes(self) -> int:
        """Return total size of the SQLite DB file and its WAL/SHM sidecars."""
        total = 0
        for suffix in ("", "-wal", "-shm"):
            p = Path(f"{self.db_path}{suffix}")
            if p.exists():
                total += p.stat().st_size
        return total

    def upsert_incident(self, incident: dict[str, Any]) -> None:
        """Insert or update an incident row."""
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO incidents (
                    id, rule, dedupe_key, first_seen_at, opened_at, captured_at, resolved_at,
                    last_seen_at, occurrences, eval_count, peak_value, severity, status,
                    title, trigger, resolved_reason, manual, bundle_path
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    first_seen_at = COALESCE(excluded.first_seen_at, incidents.first_seen_at),
                    captured_at = excluded.captured_at,
                    resolved_at = excluded.resolved_at,
                    last_seen_at = excluded.last_seen_at,
                    occurrences = excluded.occurrences,
                    eval_count = excluded.eval_count,
                    peak_value = excluded.peak_value,
                    severity = excluded.severity,
                    status = excluded.status,
                    title = excluded.title,
                    trigger = excluded.trigger,
                    resolved_reason = excluded.resolved_reason,
                    bundle_path = excluded.bundle_path
                """,
                (
                    incident["id"],
                    incident.get("rule", ""),
                    incident.get("dedupe_key", ""),
                    incident.get("first_seen_at", incident["opened_at"]),
                    incident["opened_at"],
                    incident.get("captured_at"),
                    incident.get("resolved_at"),
                    incident.get("last_seen_at", incident["opened_at"]),
                    int(incident.get("occurrences", 1)),
                    int(incident.get("eval_count", 1)),
                    incident.get("peak_value"),
                    incident["severity"],
                    incident["status"],
                    incident["title"],
                    json.dumps(incident.get("trigger", {}), sort_keys=True)
                    if not isinstance(incident.get("trigger"), str)
                    else incident["trigger"],
                    incident.get("resolved_reason"),
                    1 if incident.get("manual") else 0,
                    incident.get("bundle_path"),
                ),
            )

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        """Fetch a single incident by ID."""
        row = self.conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        return dict(row) if row is not None else None

    def list_incidents(self, status: str = "open", limit: int = 50) -> list[dict[str, Any]]:
        """List incidents filtered by status ('open' means open/captured, 'all' returns all)."""
        if status == "open":
            rows = self.conn.execute(
                "SELECT * FROM incidents WHERE status IN ('open', 'captured') "
                "ORDER BY opened_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        elif status == "all":
            rows = self.conn.execute(
                "SELECT * FROM incidents ORDER BY opened_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM incidents WHERE status = ? ORDER BY opened_at DESC LIMIT ?",
                (status, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def find_recent_incident(
        self, rule: str, dedupe_key: str, cooldown_since_ts: float
    ) -> dict[str, Any] | None:
        """Find an active incident or one within cooldown for (rule, dedupe_key)."""
        row = self.conn.execute(
            """
            SELECT * FROM incidents
            WHERE rule = ? AND dedupe_key = ?
              AND (status IN ('open', 'captured') OR last_seen_at >= ?)
            ORDER BY opened_at DESC LIMIT 1
            """,
            (rule, dedupe_key, cooldown_since_ts),
        ).fetchone()
        return dict(row) if row is not None else None

    def load_unresolved_incidents(self) -> list[dict[str, Any]]:
        """Return all currently open or captured incidents."""
        rows = self.conn.execute(
            "SELECT * FROM incidents WHERE status IN ('open', 'captured') ORDER BY opened_at DESC"
        ).fetchall()
        return [dict(r) for r in rows]

    def save_baselines(self, rows: list[tuple[str, str, float, float, int, float, bytes]]) -> None:
        """Upsert baseline bucket rows into SQLite."""
        if not rows:
            return
        with self.conn:
            self.conn.executemany(
                """
                INSERT INTO baselines (metric, bucket, median, mad, n, updated_at, values_blob)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(metric, bucket) DO UPDATE SET
                    median = excluded.median,
                    mad = excluded.mad,
                    n = excluded.n,
                    updated_at = excluded.updated_at,
                    values_blob = excluded.values_blob
                """,
                rows,
            )

    def load_baselines(self) -> list[dict[str, Any]]:
        """Load all persisted baseline buckets."""
        rows = self.conn.execute(
            "SELECT metric, bucket, median, mad, n, updated_at, values_blob FROM baselines"
        ).fetchall()
        return [dict(r) for r in rows]

    def fetch_metrics_window(self, start_ts: float, end_ts: float) -> list[dict[str, Any]]:
        """Fetch raw metrics in [start_ts, end_ts] ordered by timestamp."""
        rows = self.conn.execute(
            "SELECT ts, name, labels, value FROM metrics WHERE ts >= ? AND ts <= ? ORDER BY ts ASC",
            (start_ts, end_ts),
        ).fetchall()
        return [dict(r) for r in rows]

    def fetch_processes_window(self, start_ts: float, end_ts: float) -> list[dict[str, Any]]:
        """Fetch process_samples in [start_ts, end_ts] ordered by timestamp."""
        rows = self.conn.execute(
            "SELECT ts, pid, name, cpu, rss FROM process_samples "
            "WHERE ts >= ? AND ts <= ? ORDER BY ts ASC",
            (start_ts, end_ts),
        ).fetchall()
        return [dict(r) for r in rows]

    def fetch_events_window(
        self, start_ts: float, end_ts: float, limit: int = 50
    ) -> list[dict[str, Any]]:
        """Fetch events in [start_ts, end_ts] ordered by timestamp."""
        rows = self.conn.execute(
            "SELECT ts, source, level, message, data FROM events "
            "WHERE ts >= ? AND ts <= ? ORDER BY ts DESC LIMIT ?",
            (start_ts, end_ts, limit),
        ).fetchall()
        return [dict(r) for r in rows]
