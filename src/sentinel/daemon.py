"""Sentinel background daemon with pidfile locking, signal handling, and self-health."""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import logging
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import IO, Any

import psutil

from sentinel.api.queue import DaemonCommandQueue
from sentinel.api.server import LocalApiServer
from sentinel.collectors.base import Collector
from sentinel.collectors.registry import build_collectors
from sentinel.collectors.services import ServicesCollector
from sentinel.config import ConfigError, SentinelConfig, load_config, resolve_config_path
from sentinel.detect.baseline import BaselineEngine
from sentinel.detect.engine import RuleEngine
from sentinel.detect.rules import build_rules
from sentinel.heal.executor import RunbookExecutor
from sentinel.heal.runbook import RunbookRegistry
from sentinel.heal.safety import set_healing_paused
from sentinel.incidents.manager import IncidentManager
from sentinel.profiler import TaskProfiler
from sentinel.scheduler import CollectorScheduler
from sentinel.services.manager import ServiceManager, ServiceManagerError, tail_log_lines
from sentinel.store.db import SentinelStore, enforce_data_permissions
from sentinel.store.ring_buffer import RingBuffer
from sentinel.store.writer import StorageWriter


class DaemonAlreadyRunningError(RuntimeError):
    """Raised when a Sentinel daemon instance already holds the pidfile lock."""


class _JsonLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": round(record.created, 3),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, separators=(",", ":"))


def configure_logging(log_dir: Path, log_level: str = "INFO") -> logging.Logger:
    """Configure rotating JSON file logging for the Sentinel daemon."""
    log_dir.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(log_dir, 0o700)

    logger = logging.getLogger("sentinel")
    logger.setLevel(getattr(logging, log_level.upper(), logging.INFO))
    logger.propagate = False

    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()

    file_handler = RotatingFileHandler(
        log_dir / "sentinel.log",
        maxBytes=5_000_000,
        backupCount=5,
        encoding="utf-8",
    )
    file_handler.setFormatter(_JsonLogFormatter())
    logger.addHandler(file_handler)
    return logger


def is_pid_alive(pid: int) -> bool:
    """Return True if a process with the given PID exists."""
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def read_live_pid(pidfile: Path) -> int | None:
    """Return the PID of a running daemon, cleaning up a stale pidfile if dead."""
    if not pidfile.exists():
        return None
    try:
        raw = pidfile.read_text(encoding="utf-8").strip()
        pid = int(raw)
    except (OSError, ValueError):
        pidfile.unlink(missing_ok=True)
        return None

    if is_pid_alive(pid):
        return pid

    # Stale pidfile: verify lock is not held before removing
    try:
        with pidfile.open("r+", encoding="utf-8") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        pidfile.unlink(missing_ok=True)
    except OSError:
        return pid
    return None


class PidFileLock:
    """Single-instance pidfile enforced with fcntl.flock."""

    def __init__(self, pidfile: Path) -> None:
        self.pidfile = pidfile
        self._fh: IO[str] | None = None

    def acquire(self) -> None:
        """Acquire exclusive non-blocking flock and write current PID."""
        self.pidfile.parent.mkdir(parents=True, exist_ok=True)
        fh = self.pidfile.open("a+", encoding="utf-8")
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            fh.seek(0)
            existing = fh.read().strip()
            fh.close()
            raise DaemonAlreadyRunningError(
                f"Sentinel daemon already running (pid={existing or 'unknown'})"
            ) from exc

        fh.seek(0)
        fh.truncate()
        fh.write(f"{os.getpid()}\n")
        fh.flush()
        with contextlib.suppress(OSError):
            os.chmod(self.pidfile, 0o600)
        self._fh = fh

    def release(self) -> None:
        """Unlock and remove the pidfile."""
        if self._fh is not None:
            with contextlib.suppress(OSError):
                fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                self._fh.close()
            self._fh = None
        self.pidfile.unlink(missing_ok=True)


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".status-", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, separators=(",", ":"))
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _db_total_size_bytes(db_path: Path) -> int:
    total = 0
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db_path}{suffix}")
        if p.exists():
            total += p.stat().st_size
    return total


class SentinelDaemon:
    """Main background daemon coordinating scheduler, ring buffer, writer, and self-health."""

    def __init__(
        self,
        config: SentinelConfig,
        config_path: Path | None = None,
        collectors_override: list[Collector] | None = None,
    ) -> None:
        self.config = config
        self.config_path = config_path
        self.collectors_override = collectors_override

        self.data_dir = config.resolved_data_dir
        self.db_path = self.data_dir / "sentinel.db"
        self.pidfile_path = self.data_dir / "sentinel.pid"
        self.buffer_path = self.data_dir / "buffer.snapshot.json.gz"
        self.status_path = self.data_dir / "daemon.status.json"

        self.logger = configure_logging(config.resolved_log_dir, config.log_level)
        self.profiler = TaskProfiler()
        self.pid_lock = PidFileLock(self.pidfile_path)
        self.ring_buffer = RingBuffer(
            window_seconds=config.ring_buffer.window_seconds,
            max_entries=config.ring_buffer.max_entries,
        )
        self.writer = StorageWriter(
            db_path=self.db_path,
            flush_interval_seconds=config.daemon.writer_flush_seconds,
            batch_size=config.daemon.writer_batch_size,
            profiler=self.profiler,
        )
        collectors = (
            collectors_override
            if collectors_override is not None
            else build_collectors(config)
        )
        self.incident_manager = IncidentManager(
            data_dir=self.data_dir,
            writer=self.writer,
            config=config,
            cooldown_seconds=config.incidents.cooldown_seconds,
            capture_window_seconds=config.incidents.capture_window_seconds,
            max_bundle_mb=config.incidents.max_bundle_mb,
        )
        self.service_manager = ServiceManager(
            config=config,
            db_path=self.db_path,
            writer=self.writer,
            incident_callback=self.incident_manager.open_service_down_incident,
        )
        if collectors_override is None:
            svc_c_cfg = config.collectors.get("services")
            if svc_c_cfg is None or svc_c_cfg.enabled:
                collectors.append(
                    ServicesCollector(
                        self.service_manager,
                        interval_seconds=(
                            svc_c_cfg.interval_seconds
                            if svc_c_cfg is not None
                            else config.services.check_interval_seconds
                        ),
                    )
                )
        self.scheduler = CollectorScheduler(
            collectors=collectors,
            writer=self.writer,
            ring_buffer=self.ring_buffer,
            tick_interval_seconds=config.daemon.tick_interval_seconds,
            worker_pool_size=config.daemon.worker_pool_size,
            backoff_base_seconds=config.daemon.backoff_base_seconds,
            backoff_max_seconds=config.daemon.backoff_max_seconds,
            profiler=self.profiler,
        )
        self.rule_engine = RuleEngine(
            rules=build_rules(config),
            open_consecutive=config.detection.open_consecutive,
            resolve_consecutive=config.detection.resolve_consecutive,
        )
        b_cfg = config.detection.baselines
        self.baseline_engine = BaselineEngine(
            unit_seconds=b_cfg.unit_seconds,
            eval_interval_seconds=b_cfg.eval_interval_seconds,
            min_samples_bucket=b_cfg.min_samples_bucket,
            min_samples_global=b_cfg.min_samples_global,
            z_threshold=b_cfg.z_threshold,
            consecutive_samples=b_cfg.consecutive_samples,
            resolve_consecutive=b_cfg.resolve_consecutive,
            max_bucket_values=b_cfg.max_bucket_values,
            recompute_interval_seconds=b_cfg.recompute_interval_seconds,
            contamination_pause_max_seconds=b_cfg.contamination_pause_max_seconds,
        )
        self.runbook_registry = RunbookRegistry(
            Path(config.healing.runbooks_dir).expanduser(),
            mode_overrides=config.healing.runbook_modes,
        )
        self.healer = RunbookExecutor(
            config=config,
            registry=self.runbook_registry,
            db_path=self.db_path,
            writer=self.writer,
        )
        self._triggered_runbooks: set[tuple[str, str]] = set()
        self._heal_futures: list[tuple[str, Any]] = []
        self.cmd_queue = DaemonCommandQueue()
        self.api_server = LocalApiServer(
            config=config,
            db_path=self.db_path,
            cmd_queue=self.cmd_queue,
            profiler=self.profiler,
        )

        self._stop_event = threading.Event()
        self._reload_event = threading.Event()
        self._proc = psutil.Process(os.getpid())
        self._proc.cpu_percent(interval=None)
        self._last_self_health: dict[str, Any] | None = None
        self.started_at = time.time()

    def request_stop(self) -> None:
        """Signal the daemon loop to shut down gracefully."""
        self._stop_event.set()

    def request_reload(self) -> None:
        """Signal the daemon loop to reload configuration."""
        self._reload_event.set()

    def _install_signal_handlers(self) -> None:
        if threading.current_thread() is not threading.main_thread():
            return

        def _handle_stop(_signum: int, _frame: Any) -> None:
            self.request_stop()

        def _handle_reload(_signum: int, _frame: Any) -> None:
            self.request_reload()

        signal.signal(signal.SIGTERM, _handle_stop)
        signal.signal(signal.SIGINT, _handle_stop)
        if hasattr(signal, "SIGHUP"):
            signal.signal(signal.SIGHUP, _handle_reload)

    def _process_api_commands(self, now_wall: float) -> None:
        """Drain queued commands from the local FastAPI thread on the daemon loop."""
        for item in self.cmd_queue.drain():
            try:
                c = item.cmd
                p = item.payload
                if c == "incident_ack":
                    with SentinelStore(self.db_path) as st:
                        inc = st.get_incident(str(p["id"]))
                        if inc is None:
                            item.error = "Incident not found"
                            item.status_code = 404
                        else:
                            inc["status"] = "acknowledged"
                            st.upsert_incident(inc)
                            item.result = {"ok": True, "id": inc["id"], "status": "acknowledged"}
                elif c == "incident_resolve":
                    with SentinelStore(self.db_path) as st:
                        inc = st.get_incident(str(p["id"]))
                        if inc is None:
                            item.error = "Incident not found"
                            item.status_code = 404
                        else:
                            inc["status"] = "resolved"
                            inc["resolved_at"] = now_wall
                            inc["resolved_reason"] = "Resolved via API"
                            st.upsert_incident(inc)
                            item.result = {"ok": True, "id": inc["id"], "status": "resolved"}
                elif c == "service_start":
                    rt = self.service_manager.start_service(str(p["name"]), force=True)
                    item.result = {"ok": True, "name": rt.spec.name, "state": rt.state, "pid": rt.pid}
                elif c == "service_stop":
                    rt = self.service_manager.stop_service(str(p["name"]), force=True)
                    item.result = {"ok": True, "name": rt.spec.name, "state": rt.state}
                elif c == "service_restart":
                    rt = self.service_manager.restart_service(str(p["name"]), force=True)
                    item.result = {"ok": True, "name": rt.spec.name, "state": rt.state, "pid": rt.pid}
                elif c == "service_logs":
                    svc_rt = self.service_manager.get_runtime(str(p["name"]))
                    if svc_rt is None:
                        item.error = f"Unknown service: {p['name']}"
                        item.status_code = 404
                    else:
                        lp = self.service_manager.log_path_for(svc_rt.spec)
                        item.result = {
                            "name": svc_rt.spec.name,
                            "log_file": str(lp),
                            "lines": tail_log_lines(lp, lines=int(p.get("tail", 50))),
                        }
                elif c == "project_up":
                    started = self.service_manager.up_project(str(p["name"]))
                    item.result = {"ok": True, "project": p["name"], "started": started}
                elif c == "project_down":
                    stopped = self.service_manager.down_project(str(p["name"]))
                    item.result = {"ok": True, "project": p["name"], "stopped": stopped}
                elif c == "runbooks_list":
                    item.result = {
                        "runbooks": [
                            {
                                "name": s.name,
                                "mode": s.mode,
                                "description": s.description,
                                "trigger": s.trigger.model_dump(),
                            }
                            for s in self.runbook_registry.list_all()
                        ]
                    }
                elif c == "runbook_plan":
                    spec = self.runbook_registry.get(str(p["name"]))
                    if spec is None:
                        item.error = "Runbook not found"
                        item.status_code = 404
                    else:
                        ctx = {"trigger": {"port": p["port"]}} if p.get("port") else {}
                        plans = self.healer.plan_runbook(spec, context=ctx)
                        item.result = {
                            "runbook": spec.name,
                            "mode": spec.mode,
                            "steps": [
                                {"action": pl.action, "status": pl.status, "summary": pl.summary}
                                for pl in plans
                            ],
                        }
                elif c == "runbook_run":
                    spec = self.runbook_registry.get(str(p["name"]))
                    if spec is None:
                        item.error = "Runbook not found"
                        item.status_code = 404
                    else:
                        ctx = {"trigger": {"port": p["port"]}} if p.get("port") else {}
                        do_exec = bool(p.get("execute", False))
                        rep = self.healer.run_sync(
                            spec,
                            execute=do_exec,
                            mode_override="auto" if do_exec else "shadow",
                            context=ctx,
                        )
                        item.result = {
                            "plan_id": rep.plan_id,
                            "runbook": rep.runbook,
                            "mode": rep.mode,
                            "executed": rep.executed,
                            "verified": rep.verified,
                            "skipped_reason": rep.skipped_reason,
                            "results": [
                                {"action": r.action, "status": r.status, "summary": r.summary}
                                for r in rep.results
                            ],
                        }
                elif c == "heal_pause":
                    set_healing_paused(self.config, True)
                    item.result = {"ok": True, "paused": True}
                elif c == "heal_resume":
                    set_healing_paused(self.config, False)
                    item.result = {"ok": True, "paused": False}
                else:
                    item.error = f"Unknown command: {c}"
                    item.status_code = 400
            except ServiceManagerError as exc:
                item.error = str(exc)
                item.status_code = 400 if "Unknown" not in str(exc) else 404
            except Exception as exc:  # noqa: BLE001
                item.error = str(exc)
                item.status_code = 500
            finally:
                item.done.set()

    def handle_reload(self) -> bool:
        """Reload configuration from config_path; keep last good config on validation error."""
        if self.config_path is None:
            return False
        try:
            new_cfg = load_config(self.config_path)
        except ConfigError as exc:
            msg = f"Config reload rejected; keeping previous config: {exc}"
            self.logger.warning(msg)
            self.writer.enqueue_event(time.time(), "daemon", "warning", msg)
            return False

        self.config = new_cfg
        self.healer.config = new_cfg
        rb_ok, rb_errors = self.runbook_registry.reload(
            mode_overrides=new_cfg.healing.runbook_modes
        )
        if not rb_ok:
            rb_msg = f"Runbook reload rejected; keeping previous runbooks: {'; '.join(rb_errors)}"
            self.logger.warning(rb_msg)
            self.writer.enqueue_event(time.time(), "daemon", "warning", rb_msg)
        if self.collectors_override is None:
            self.scheduler.reconfigure(
                build_collectors(new_cfg),
                tick_interval_seconds=new_cfg.daemon.tick_interval_seconds,
            )
            self.rule_engine = RuleEngine(
                rules=build_rules(new_cfg),
                open_consecutive=new_cfg.detection.open_consecutive,
                resolve_consecutive=new_cfg.detection.resolve_consecutive,
            )
        self.logger.info("Configuration reloaded successfully")
        self.writer.enqueue_event(time.time(), "daemon", "info", "Configuration reloaded")
        return True

    def _record_self_health(self, now_wall: float) -> None:
        sched_status = self.scheduler.get_status()
        rss_bytes = int(self._proc.memory_info().rss)
        cpu_pct = round(float(self._proc.cpu_percent(interval=None)), 2)
        self._last_self_health = {
            "ts": now_wall,
            "cpu_percent": cpu_pct,
            "rss_bytes": rss_bytes,
            "top_tasks": self.profiler.snapshot_summary(limit=10),
        }
        db_bytes = _db_total_size_bytes(self.db_path)
        queue_depth = self.writer.queue_depth
        buf_size = self.ring_buffer.size

        rows = [
            (now_wall, "sentinel_loop_lag_ms", "{}", float(sched_status["last_loop_lag_ms"])),
            (now_wall, "sentinel_queue_depth", "{}", float(queue_depth)),
            (now_wall, "sentinel_skipped_ticks", "{}", float(sched_status["total_skipped_ticks"])),
            (
                now_wall,
                "sentinel_collector_failures",
                "{}",
                float(sched_status["total_consecutive_failures"]),
            ),
            (now_wall, "sentinel_daemon_rss_bytes", "{}", float(rss_bytes)),
            (now_wall, "sentinel_daemon_cpu_percent", "{}", float(cpu_pct)),
            (now_wall, "sentinel_db_size_bytes", "{}", float(db_bytes)),
            (now_wall, "sentinel_ring_buffer_entries", "{}", float(buf_size)),
        ]
        self.writer.enqueue_metrics(rows)

        if (
            self.config.retention.max_db_mb > 0
            and db_bytes > int(self.config.retention.max_db_mb * 1024 * 1024)
        ):
            self.writer.enqueue_prune(
                self.config.retention.raw_days,
                max_db_mb=self.config.retention.max_db_mb,
            )

        status_payload = {
            "pid": os.getpid(),
            "started_at": self.started_at,
            "updated_at": now_wall,
            "uptime_seconds": round(now_wall - self.started_at, 1),
            "daemon_rss_bytes": rss_bytes,
            "daemon_cpu_percent": cpu_pct,
            "db_size_bytes": db_bytes,
            "queue_depth": queue_depth,
            "ring_buffer": {
                "size": buf_size,
                "oldest": self.ring_buffer.oldest,
                "newest": self.ring_buffer.newest,
                "window_seconds": self.ring_buffer.window_seconds,
            },
            "baselines": self.baseline_engine.get_status_summary(now_ts=now_wall),
            "scheduler": sched_status,
        }
        _atomic_write_json(self.status_path, status_payload)

    def run(self, max_ticks: int | None = None) -> None:
        """Start the daemon loop and block until stopped (or max_ticks reached)."""
        enforce_data_permissions(self.data_dir)
        self.pid_lock.acquire()
        self._install_signal_handlers()
        self.started_at = time.time()

        restored = self.ring_buffer.restore_from_file(self.buffer_path, max_age_seconds=300.0)
        self.writer.start()
        self.api_server.start()
        if self.db_path.exists():
            with SentinelStore(self.db_path) as init_store:
                reattached = self.incident_manager.reattach_unresolved(
                    init_store,
                    rule_engine=self.rule_engine,
                    now_wall=self.started_at,
                    now_mono=time.monotonic(),
                )
                if self.config.detection.baselines.enabled:
                    loaded_b = self.baseline_engine.load_from_store(init_store)
                    if loaded_b == 0:
                        self.baseline_engine.backfill_from_db(init_store)
        else:
            reattached = []
        self.logger.info(
            f"Sentinel daemon started (pid={os.getpid()}, "
            f"restored_snapshots={restored}, reattached={len(reattached)})"
        )
        self.writer.enqueue_event(
            self.started_at,
            "daemon",
            "info",
            f"Sentinel daemon started (pid={os.getpid()})",
            {"restored_snapshots": restored},
        )

        last_flush_mono = time.monotonic()
        last_profile_mono = time.monotonic()
        last_health_mono = 0.0
        last_prune_mono = time.monotonic()
        ticks = 0

        try:
            while not self._stop_event.is_set():
                if self._reload_event.is_set():
                    self._reload_event.clear()
                    self.handle_reload()

                self.scheduler.step()
                ticks += 1

                now_mono = time.monotonic()
                now_wall = time.time()
                self._process_api_commands(now_wall)

                latest_snaps = self.ring_buffer.window(0.0)
                if latest_snaps:
                    snap = latest_snaps[-1]
                    eval_snap = (
                        {**snap, "sentinel_self": self._last_self_health}
                        if self._last_self_health is not None
                        else snap
                    )
                    with self.profiler.measure("rules.evaluate"):
                        sigs = self.rule_engine.evaluate_snapshot(eval_snap)
                    for sig in sigs:
                        inc = self.incident_manager.process_signal(
                            sig, now_wall=now_wall, now_mono=now_mono
                        )
                        if inc is not None and sig.action == "open_or_update":
                            for rb_spec in self.runbook_registry.matching_for_rule(
                                sig.evaluation.rule,
                                sig.evaluation.severity,
                                sig.evaluation.details,
                            ):
                                trig_pair = (str(inc["id"]), rb_spec.name)
                                if trig_pair in self._triggered_runbooks:
                                    continue
                                self._triggered_runbooks.add(trig_pair)
                                trig_ctx = {
                                    "rule": sig.evaluation.rule,
                                    "key": sig.evaluation.key,
                                    "severity": sig.evaluation.severity,
                                    "value": sig.evaluation.value,
                                    **(sig.evaluation.details or {}),
                                }
                                fut = self.healer.submit_async(
                                    rb_spec,
                                    incident_id=str(inc["id"]),
                                    context={"trigger": trig_ctx, "snapshot": snap},
                                )
                                if fut is not None:
                                    if rb_spec.mode == "auto":
                                        self.incident_manager.mark_healing(str(inc["id"]))
                                    self._heal_futures.append((str(inc["id"]), fut))
                    if self.config.detection.baselines.enabled:
                        with self.profiler.measure("baseline.ingest"):
                            self.baseline_engine.ingest_snapshot(snap)
                        win_snaps = self.ring_buffer.window(
                            self.config.detection.baselines.unit_seconds + 5
                        )
                        with self.profiler.measure("baseline.evaluate"):
                            b_sigs = self.baseline_engine.evaluate_rolling(win_snaps, now_wall)
                        for sig in b_sigs:
                            self.incident_manager.process_signal(
                                sig, now_wall=now_wall, now_mono=now_mono
                            )

                self.incident_manager.tick_captures(
                    now_mono=now_mono,
                    now_wall=now_wall,
                    ring_buffer=self.ring_buffer,
                    scheduler_status=self.scheduler.get_status(),
                    uptime_seconds=now_wall - self.started_at,
                )

                if self._heal_futures:
                    still_pending: list[tuple[str, Any]] = []
                    for h_inc_id, h_fut in self._heal_futures:
                        if h_fut.done():
                            self.writer.flush_now(timeout=1.0)
                            if self.db_path.exists():
                                with SentinelStore(self.db_path) as h_store:
                                    self.incident_manager.regenerate_postmortem(
                                        h_inc_id, store=h_store
                                    )
                        else:
                            still_pending.append((h_inc_id, h_fut))
                    self._heal_futures = still_pending

                if (
                    now_mono - last_health_mono
                ) >= self.config.daemon.self_health_interval_seconds:
                    with self.profiler.measure("daemon.self_health"):
                        self._record_self_health(now_wall)
                    last_health_mono = now_mono

                if (now_mono - last_flush_mono) >= self.config.ring_buffer.flush_interval_seconds:
                    self.ring_buffer.flush_to_file(
                        self.buffer_path, now_ts=now_wall, profiler=self.profiler, redact=False
                    )
                    last_flush_mono = now_mono

                if (now_mono - last_profile_mono) >= 60.0:
                    prof_rows = self.profiler.flush_metric_rows(now_wall)
                    if prof_rows:
                        self.writer.enqueue_metrics(prof_rows)
                    last_profile_mono = now_mono

                if (now_mono - last_prune_mono) >= 3600.0:
                    self.writer.enqueue_prune(
                        self.config.retention.raw_days,
                        max_db_mb=self.config.retention.max_db_mb,
                    )
                    last_prune_mono = now_mono

                if max_ticks is not None and ticks >= max_ticks:
                    break

                self._stop_event.wait(timeout=self.config.daemon.tick_interval_seconds)
        finally:
            self.logger.info("Sentinel daemon shutting down")
            self.scheduler.shutdown(wait_seconds=3.0)
            self.incident_manager.tick_captures(
                now_mono=time.monotonic(),
                now_wall=time.time(),
                ring_buffer=self.ring_buffer,
                scheduler_status=self.scheduler.get_status(),
                uptime_seconds=time.time() - self.started_at,
                wait_for_scans=True,
                finalize_early=True,
            )
            self.api_server.stop(timeout=3.0)
            self.incident_manager.shutdown()
            self.healer.shutdown()
            with contextlib.suppress(OSError):
                self.ring_buffer.flush_to_file(self.buffer_path, redact=False)
            prof_rows = self.profiler.flush_metric_rows(time.time())
            if prof_rows:
                self.writer.enqueue_metrics(prof_rows)
            self.writer.enqueue_event(time.time(), "daemon", "info", "Sentinel daemon stopped")
            self.writer.stop(timeout=5.0)
            if self.config.detection.baselines.enabled and self.db_path.exists():
                with SentinelStore(self.db_path) as end_store:
                    self.baseline_engine.save_to_store(end_store)
            self.status_path.unlink(missing_ok=True)
            self.pid_lock.release()


def start_daemon_detached(config_path: Path | None = None) -> int:
    """Spawn the Sentinel daemon in a detached session and wait for its pidfile."""
    resolved_cfg = resolve_config_path(config_path)
    cfg = load_config(resolved_cfg)
    pidfile = cfg.resolved_data_dir / "sentinel.pid"

    existing = read_live_pid(pidfile)
    if existing is not None:
        raise DaemonAlreadyRunningError(f"Sentinel daemon already running (pid={existing})")

    log_dir = cfg.resolved_log_dir
    log_dir.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(log_dir, 0o700)
    stdout_log = log_dir / "sentinel.stdout.log"

    cmd = [sys.executable, "-m", "sentinel.daemon", "--config", str(resolved_cfg)]
    with stdout_log.open("a", encoding="utf-8") as log_fh:
        proc = subprocess.Popen(
            cmd,
            stdout=log_fh,
            stderr=log_fh,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        live = read_live_pid(pidfile)
        if live is not None:
            return live
        if proc.poll() is not None:
            raise RuntimeError(
                f"Daemon exited immediately with code {proc.returncode}. Check {stdout_log}"
            )
        time.sleep(0.1)

    return proc.pid


def stop_daemon(data_dir: Path, grace_seconds: float = 5.0) -> tuple[bool, str]:
    """Stop a running Sentinel daemon via SIGTERM, falling back to SIGKILL after grace."""
    pidfile = data_dir / "sentinel.pid"
    pid = read_live_pid(pidfile)
    if pid is None:
        return False, "Sentinel daemon is not running."

    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        pidfile.unlink(missing_ok=True)
        return False, "Sentinel daemon is not running (cleaned stale pidfile)."

    deadline = time.monotonic() + max(0.5, grace_seconds)
    while time.monotonic() < deadline:
        if not is_pid_alive(pid):
            pidfile.unlink(missing_ok=True)
            return True, f"Sentinel daemon (pid {pid}) stopped."
        time.sleep(0.1)

    with contextlib.suppress(ProcessLookupError):
        os.kill(pid, signal.SIGKILL)
    time.sleep(0.1)
    pidfile.unlink(missing_ok=True)
    return True, f"Sentinel daemon (pid {pid}) did not exit within {grace_seconds}s; sent SIGKILL."


def _main() -> None:
    parser = argparse.ArgumentParser(description="Sentinel daemon process")
    parser.add_argument("--config", type=Path, default=None, help="Path to sentinel.yaml")
    args = parser.parse_args()
    cfg = load_config(args.config)
    daemon = SentinelDaemon(config=cfg, config_path=resolve_config_path(args.config))
    daemon.run()


if __name__ == "__main__":
    _main()
