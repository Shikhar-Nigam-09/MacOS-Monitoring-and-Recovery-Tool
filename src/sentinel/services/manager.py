"""Service manager: lifecycle, detached process tracking, re-adoption, backoff restarts, logs."""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import psutil

from sentinel.config import SentinelConfig
from sentinel.heal.safety import is_healing_paused
from sentinel.services.graph import subgraph_for, topological_start_order, topological_stop_order
from sentinel.services.health import HealthResult, run_health_check
from sentinel.services.schema import ProjectSpec, ServiceSpec, load_services_dir
from sentinel.store.db import SentinelStore
from sentinel.store.writer import StorageWriter


class ServiceManagerError(RuntimeError):
    """Raised on service start/stop/lookup failures."""


@dataclass
class ServiceRuntime:
    """In-memory runtime tracking for a single service."""

    spec: ServiceSpec
    state: str = "stopped"  # stopped | starting | running | unhealthy | restarting | failed | down
    pid: int | None = None
    create_time: float | None = None
    restarts: int = 0
    last_health_ts: float | None = None
    last_error: str | None = None
    last_exit_code: int | None = None
    last_restart_ts: float | None = None
    cpu_percent: float = 0.0
    rss_bytes: int = 0
    restart_timeline: list[dict[str, Any]] = field(default_factory=list)
    proc_handle: subprocess.Popen[bytes] | None = None


def rotate_log_if_needed(log_path: Path, max_bytes: int, backups: int = 3) -> None:
    """Rotate log_path -> .1 -> .2 ... when size >= max_bytes."""
    if not log_path.exists():
        return
    try:
        if log_path.stat().st_size < max_bytes:
            return
    except OSError:
        return
    for idx in range(backups, 0, -1):
        src = log_path if idx == 1 else Path(f"{log_path}.{idx - 1}")
        dst = Path(f"{log_path}.{idx}")
        if src.exists():
            with contextlib.suppress(OSError):
                os.replace(src, dst)


def tail_log_lines(log_path: Path, lines: int = 50) -> list[str]:
    """Read up to the last `lines` lines from a service log file."""
    if not log_path.exists():
        return []
    try:
        content = log_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    all_lines = content.splitlines()
    return all_lines[-max(1, lines) :]


def _measure_process_tree(pid: int) -> tuple[float, int]:
    """Return (cpu_percent, rss_bytes) summed across pid and its children."""
    try:
        root = psutil.Process(pid)
        procs = [root, *root.children(recursive=True)]
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return 0.0, 0
    cpu_total = 0.0
    rss_total = 0
    for p in procs:
        try:
            cpu_total += float(p.cpu_percent(interval=None))
            rss_total += int(p.memory_info().rss)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return round(cpu_total, 2), rss_total


class ServiceManager:
    """Manages project services, health checks, detached restarts, and incident emission."""

    def __init__(
        self,
        config: SentinelConfig,
        db_path: Path,
        writer: StorageWriter | None = None,
        incident_callback: Any | None = None,
    ) -> None:
        self.config = config
        self.db_path = db_path
        self.writer = writer
        self.incident_callback = incident_callback
        self._lock = threading.RLock()
        self.projects: dict[str, ProjectSpec] = {}
        self.load_errors: list[str] = []
        self._runtimes: dict[str, ServiceRuntime] = {}
        self._incident_emitted: set[str] = set()
        self.reload_projects()
        self.re_adopt_from_store()

    def reload_projects(self) -> tuple[bool, list[str]]:
        """Load all *.yaml project definitions from config.services.services_dir."""
        services_dir = Path(self.config.services.services_dir).expanduser()
        loaded, errors = load_services_dir(services_dir)
        with self._lock:
            self.load_errors = errors
            if errors and self.projects:
                return False, errors
            self.projects = loaded
            new_runtimes: dict[str, ServiceRuntime] = {}
            for proj in loaded.values():
                for svc in proj.services:
                    if svc.name in self._runtimes:
                        rt = self._runtimes[svc.name]
                        rt.spec = svc
                        new_runtimes[svc.name] = rt
                    else:
                        new_runtimes[svc.name] = ServiceRuntime(
                            spec=svc,
                            state="stopped" if svc.managed else "unknown",
                        )
            self._runtimes = new_runtimes
        return len(errors) == 0, errors

    def log_path_for(self, svc: ServiceSpec) -> Path:
        """Return resolved log_file Path for a service."""
        if svc.log_file:
            return Path(svc.log_file).expanduser()
        return self.config.resolved_log_dir / "services" / svc.project / f"{svc.name}.log"

    def _persist_runtime(self, rt: ServiceRuntime) -> None:
        row = {
            "name": rt.spec.name,
            "project": rt.spec.project,
            "state": rt.state,
            "last_health_ts": rt.last_health_ts,
            "restarts": rt.restarts,
            "last_error": rt.last_error,
            "pid": rt.pid,
            "create_time": rt.create_time,
            "managed": rt.spec.managed,
            "last_exit_code": rt.last_exit_code,
            "last_restart_ts": rt.last_restart_ts,
            "updated_at": time.time(),
        }
        with SentinelStore(self.db_path) as store:
            store.upsert_service(row)

    def _record_action(
        self,
        service_name: str,
        action: str,
        status: str,
        summary: str,
        duration_ms: int = 0,
        verified: bool | None = None,
        incident_id: str | None = None,
    ) -> None:
        row = {
            "id": uuid.uuid4().hex[:12],
            "ts": time.time(),
            "incident_id": incident_id,
            "plan_id": uuid.uuid4().hex[:10],
            "step": 1,
            "runbook": "service-manager",
            "action": action,
            "mode": "auto",
            "status": status,
            "duration_ms": duration_ms,
            "verified": verified,
            "detail": {"service": service_name, "summary": summary},
        }
        if self.writer is not None:
            self.writer.enqueue_action(row)
        else:
            with SentinelStore(self.db_path) as store:
                store.insert_action(row)

    def _verify_tracked_pid(self, pid: int, create_time: float | None) -> bool:
        try:
            p = psutil.Process(pid)
            if p.status() == psutil.STATUS_ZOMBIE:
                return False
            return not (create_time is not None and abs(float(p.create_time()) - create_time) > 1.0)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return False

    def re_adopt_from_store(self) -> list[str]:
        """Re-adopt detached service processes recorded in SQLite across daemon restarts."""
        if not self.db_path.exists():
            return []
        adopted: list[str] = []
        with SentinelStore(self.db_path) as store:
            rows = store.list_services()
        with self._lock:
            for row in rows:
                name = str(row["name"])
                rt = self._runtimes.get(name)
                if rt is None:
                    continue
                rt.restarts = int(row.get("restarts") or 0)
                rt.last_health_ts = row.get("last_health_ts")
                rt.last_error = row.get("last_error")
                rt.last_exit_code = row.get("last_exit_code")
                rt.last_restart_ts = row.get("last_restart_ts")
                pid = row.get("pid")
                ct = row.get("create_time")
                if pid is not None and self._verify_tracked_pid(int(pid), float(ct) if ct else None):
                    rt.pid = int(pid)
                    rt.create_time = float(ct) if ct else None
                    rt.state = str(row.get("state") or "running")
                    adopted.append(name)
                else:
                    rt.pid = None
                    rt.create_time = None
                    prev_state = str(row.get("state") or "stopped")
                    rt.state = "unhealthy" if (rt.spec.managed and prev_state == "running") else (
                        "stopped" if rt.spec.managed else prev_state
                    )
                self._persist_runtime(rt)
        return adopted

    def get_runtime(self, name: str) -> ServiceRuntime | None:
        with self._lock:
            return self._runtimes.get(name)

    def list_runtimes(self, project: str | None = None) -> list[ServiceRuntime]:
        with self._lock:
            rts = list(self._runtimes.values())
            if project:
                rts = [r for r in rts if r.spec.project == project]
            return sorted(rts, key=lambda r: (r.spec.project, r.spec.name))

    def start_service(self, name: str, *, force: bool = False, reset_restarts: bool = True) -> ServiceRuntime:
        """Start a service (detached) and wait for health up to startup_grace_seconds."""
        with self._lock:
            rt = self._runtimes.get(name)
            if rt is None:
                raise ServiceManagerError(f"Unknown service: {name}")
            svc = rt.spec

            if not svc.managed and not force:
                hr = run_health_check(svc.health, tracked_pid=rt.pid)
                rt.last_health_ts = time.time()
                rt.state = "running" if hr.ok else "down"
                rt.last_error = hr.error
                self._persist_runtime(rt)
                return rt

            if not svc.start:
                raise ServiceManagerError(f"Service '{name}' has no start command configured")

            # If already running and healthy, return immediately
            if rt.pid is not None and self._verify_tracked_pid(rt.pid, rt.create_time):
                hr = run_health_check(svc.health, tracked_pid=rt.pid)
                if hr.ok:
                    rt.state = "running"
                    rt.last_health_ts = time.time()
                    rt.last_error = None
                    self._persist_runtime(rt)
                    return rt

            if reset_restarts:
                rt.restarts = 0
                rt.restart_timeline.clear()
                self._incident_emitted.discard(name)

            log_path = self.log_path_for(svc)
            log_path.parent.mkdir(parents=True, exist_ok=True)
            max_bytes = int(self.config.services.max_log_mb * 1024 * 1024)
            rotate_log_if_needed(log_path, max_bytes, backups=self.config.services.log_backups)

            env = os.environ.copy()
            env.update(svc.env)
            cwd = str(Path(svc.cwd).expanduser()) if svc.cwd else None

            fh = log_path.open("ab")
            try:
                proc = subprocess.Popen(
                    svc.start,
                    cwd=cwd,
                    env=env,
                    stdout=fh,
                    stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL,
                    start_new_session=True,
                    shell=False,
                )
            finally:
                fh.close()
            with contextlib.suppress(OSError):
                os.chmod(log_path, 0o600)

            rt.proc_handle = proc
            rt.pid = proc.pid
            try:
                rt.create_time = float(psutil.Process(proc.pid).create_time())
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                rt.create_time = time.time()
            rt.state = "starting"
            rt.last_exit_code = None
            self._persist_runtime(rt)

        # Wait for health check outside lock so poll_all doesn't deadlock
        deadline = time.monotonic() + float(svc.startup_grace_seconds)
        last_hr = HealthResult(False, 0, "starting")
        while time.monotonic() < deadline:
            rc = proc.poll()
            if rc is not None:
                with self._lock:
                    rt.last_exit_code = rc
                    rt.pid = None
                    rt.create_time = None
                    rt.state = "unhealthy"
                    rt.last_error = f"Process exited with code {rc} during startup"
                    self._persist_runtime(rt)
                raise ServiceManagerError(rt.last_error)

            last_hr = run_health_check(
                svc.health,
                tracked_pid=proc.pid,
                cwd=Path(svc.cwd).expanduser() if svc.cwd else None,
            )
            if last_hr.ok:
                with self._lock:
                    rt.state = "running"
                    rt.last_health_ts = time.time()
                    rt.last_error = None
                    self._persist_runtime(rt)
                return rt
            time.sleep(0.15)

        with self._lock:
            rt.state = "unhealthy"
            rt.last_health_ts = time.time()
            rt.last_error = last_hr.error or f"Timed out waiting for health ({svc.startup_grace_seconds}s)"
            self._persist_runtime(rt)
        raise ServiceManagerError(f"Service '{name}' failed health check: {rt.last_error}")

    def stop_service(self, name: str, grace_seconds: float = 5.0, *, force: bool = False) -> ServiceRuntime:
        """Stop a Sentinel-tracked service by signaling only its process group."""
        with self._lock:
            rt = self._runtimes.get(name)
            if rt is None:
                raise ServiceManagerError(f"Unknown service: {name}")
            svc = rt.spec

            if not svc.managed and not force:
                raise ServiceManagerError(f"Service '{name}' is watch-only (managed=false)")

            if svc.stop:
                cwd = str(Path(svc.cwd).expanduser()) if svc.cwd else None
                subprocess.run(svc.stop, cwd=cwd, capture_output=True, text=True, timeout=10, check=False, shell=False)

            if rt.pid is not None and self._verify_tracked_pid(rt.pid, rt.create_time):
                pid = rt.pid
                try:
                    pgid = os.getpgid(pid)
                    os.killpg(pgid, signal.SIGTERM)
                except (ProcessLookupError, PermissionError, OSError):
                    pgid = None

                deadline = time.monotonic() + grace_seconds
                while time.monotonic() < deadline:
                    if rt.proc_handle is not None:
                        rc = rt.proc_handle.poll()
                        if rc is not None:
                            rt.last_exit_code = rc
                            break
                    if not self._verify_tracked_pid(pid, rt.create_time):
                        break
                    time.sleep(0.05)

                if self._verify_tracked_pid(pid, rt.create_time) and pgid is not None:
                    with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                        os.killpg(pgid, signal.SIGKILL)
                        time.sleep(0.05)
                    if rt.proc_handle is not None:
                        with contextlib.suppress(Exception):
                            rt.last_exit_code = rt.proc_handle.wait(timeout=1.0)

            rt.pid = None
            rt.create_time = None
            rt.proc_handle = None
            rt.state = "stopped"
            rt.last_error = None
            rt.cpu_percent = 0.0
            rt.rss_bytes = 0
            self._persist_runtime(rt)
            return rt

    def restart_service(self, name: str, *, force: bool = True) -> ServiceRuntime:
        """Stop then start a service."""
        rt = self.get_runtime(name)
        if rt is None:
            raise ServiceManagerError(f"Unknown service: {name}")
        if rt.spec.managed or force:
            with contextlib.suppress(ServiceManagerError):
                self.stop_service(name, force=force)
        return self.start_service(name, force=force, reset_restarts=True)

    def up_project(self, project: str, only: str | None = None) -> list[str]:
        """Start all (or --only + deps) services in a project in topological order."""
        proj = self.projects.get(project)
        if proj is None:
            raise ServiceManagerError(f"Unknown project: {project}")
        order = subgraph_for(proj.services, only) if only else topological_start_order(proj.services)
        started: list[str] = []
        for svc in order:
            self.start_service(svc.name, force=False)
            started.append(svc.name)
        return started

    def down_project(self, project: str) -> list[str]:
        """Stop all managed services in a project in reverse dependency order."""
        proj = self.projects.get(project)
        if proj is None:
            raise ServiceManagerError(f"Unknown project: {project}")
        order = topological_stop_order(proj.services)
        stopped: list[str] = []
        for svc in order:
            if svc.managed:
                self.stop_service(svc.name)
                stopped.append(svc.name)
        return stopped

    def poll_all(self) -> dict[str, Any]:
        """Health-check all services, collect CPU/RSS, and drive backoff restarts."""
        now_wall = time.time()
        max_bytes = int(self.config.services.max_log_mb * 1024 * 1024)
        snapshot_entries: list[dict[str, Any]] = []
        metric_rows: list[tuple[float, str, str, float]] = []

        with self._lock:
            rts = list(self._runtimes.values())

        for rt in rts:
            svc = rt.spec
            log_path = self.log_path_for(svc)
            rotate_log_if_needed(log_path, max_bytes, backups=self.config.services.log_backups)

            # Check tracked process exit (or adopt if CLI started it while daemon was running)
            if rt.pid is None and svc.managed and self.db_path.exists():
                with SentinelStore(self.db_path) as st:
                    db_row = st.get_service(svc.name)
                if (
                    db_row is not None
                    and db_row.get("pid") is not None
                    and self._verify_tracked_pid(
                        int(db_row["pid"]),
                        float(db_row["create_time"]) if db_row.get("create_time") else None,
                    )
                ):
                    rt.pid = int(db_row["pid"])
                    rt.create_time = (
                        float(db_row["create_time"]) if db_row.get("create_time") else None
                    )
                    rt.state = str(db_row.get("state") or "running")

            proc_alive = True
            if rt.pid is not None:
                if rt.proc_handle is not None:
                    rc = rt.proc_handle.poll()
                    if rc is not None:
                        rt.last_exit_code = rc
                        rt.pid = None
                        rt.create_time = None
                        proc_alive = False
                elif not self._verify_tracked_pid(rt.pid, rt.create_time):
                    rt.pid = None
                    rt.create_time = None
                    proc_alive = False

            if rt.pid is not None and proc_alive:
                cpu_p, rss_b = _measure_process_tree(rt.pid)
                rt.cpu_percent = cpu_p
                rt.rss_bytes = rss_b
            else:
                rt.cpu_percent = 0.0
                rt.rss_bytes = 0

            cwd = Path(svc.cwd).expanduser() if svc.cwd else None
            hr = run_health_check(svc.health, tracked_pid=rt.pid, cwd=cwd)
            rt.last_health_ts = now_wall

            if not svc.managed:
                rt.state = "running" if hr.ok else "down"
                rt.last_error = hr.error
                self._persist_runtime(rt)
            elif rt.state in ("stopped", "failed", "starting"):
                self._persist_runtime(rt)
            elif hr.ok and (rt.pid is None or proc_alive):
                rt.state = "running"
                rt.last_error = None
                self._persist_runtime(rt)
            else:
                # Unhealthy or crashed managed service
                err_msg = hr.error or (
                    f"Process exited with code {rt.last_exit_code}"
                    if rt.last_exit_code is not None
                    else "Health check failed"
                )
                rt.last_error = err_msg
                can_restart = (
                    svc.restart.policy != "never"
                    and not is_healing_paused(self.config)
                )
                if not can_restart:
                    rt.state = "unhealthy"
                    self._persist_runtime(rt)
                elif rt.restarts >= svc.restart.max_retries:
                    rt.state = "failed"
                    self._persist_runtime(rt)
                    if svc.name not in self._incident_emitted:
                        self._incident_emitted.add(svc.name)
                        self._emit_failed_incident(rt, now_wall)
                else:
                    backoffs = svc.restart.backoff_seconds or [2.0, 5.0, 15.0]
                    delay = float(backoffs[min(rt.restarts, len(backoffs) - 1)])
                    if rt.last_restart_ts is None or (now_wall - rt.last_restart_ts) >= delay:
                        rt.restarts += 1
                        rt.last_restart_ts = now_wall
                        rt.state = "restarting"
                        rt.restart_timeline.append(
                            {"ts": now_wall, "attempt": rt.restarts, "reason": err_msg}
                        )
                        self._persist_runtime(rt)
                        t0 = time.monotonic()
                        try:
                            with contextlib.suppress(ServiceManagerError):
                                self.stop_service(svc.name)
                            self.start_service(svc.name, reset_restarts=False)
                            dur_ms = int((time.monotonic() - t0) * 1000)
                            self._record_action(
                                svc.name,
                                "restart_service",
                                "executed",
                                f"Restarted '{svc.name}' (attempt {rt.restarts}/{svc.restart.max_retries})",
                                duration_ms=dur_ms,
                                verified=True,
                            )
                        except ServiceManagerError as exc:
                            dur_ms = int((time.monotonic() - t0) * 1000)
                            self._record_action(
                                svc.name,
                                "restart_service",
                                "failed",
                                f"Restart attempt {rt.restarts}/{svc.restart.max_retries} failed: {exc}",
                                duration_ms=dur_ms,
                                verified=False,
                            )
                            if rt.restarts >= svc.restart.max_retries:
                                rt.state = "failed"
                                self._persist_runtime(rt)
                                if svc.name not in self._incident_emitted:
                                    self._incident_emitted.add(svc.name)
                                    self._emit_failed_incident(rt, time.time())
                    else:
                        rt.state = "restarting"
                        self._persist_runtime(rt)

            lbl = f'{{"service":"{svc.name}","project":"{svc.project}"}}'
            metric_rows.append((now_wall, "service_up", lbl, 1.0 if hr.ok else 0.0))
            metric_rows.append((now_wall, "service_cpu_percent", lbl, float(rt.cpu_percent)))
            metric_rows.append((now_wall, "service_rss_bytes", lbl, float(rt.rss_bytes)))
            snapshot_entries.append(
                {
                    "name": svc.name,
                    "project": svc.project,
                    "managed": svc.managed,
                    "state": rt.state,
                    "pid": rt.pid,
                    "restarts": rt.restarts,
                    "healthy": hr.ok,
                    "latency_ms": hr.latency_ms,
                    "cpu_percent": rt.cpu_percent,
                    "rss_bytes": rt.rss_bytes,
                    "last_error": rt.last_error,
                }
            )

        if metric_rows and self.writer is not None:
            self.writer.enqueue_metrics(metric_rows)
        elif metric_rows:
            with SentinelStore(self.db_path) as store:
                store.insert_metrics(metric_rows)

        return {"services": snapshot_entries}

    def _emit_failed_incident(self, rt: ServiceRuntime, now_wall: float) -> None:
        svc = rt.spec
        log_path = self.log_path_for(svc)
        log_tail = tail_log_lines(log_path, lines=50)
        details = {
            "service": svc.name,
            "project": svc.project,
            "restarts": rt.restarts,
            "max_retries": svc.restart.max_retries,
            "last_error": rt.last_error,
            "last_exit_code": rt.last_exit_code,
            "restart_timeline": list(rt.restart_timeline),
            "log_file": str(log_path),
            "log_tail": log_tail,
        }
        if self.incident_callback is not None:
            self.incident_callback(svc.name, f"Service '{svc.name}' failed after {rt.restarts} retries", details, now_wall)
            return

        inc_id = uuid.uuid4().hex[:8]
        inc: dict[str, Any] = {
            "id": inc_id,
            "rule": "service_down",
            "dedupe_key": svc.name,
            "first_seen_at": now_wall,
            "opened_at": now_wall,
            "captured_at": now_wall,
            "resolved_at": None,
            "last_seen_at": now_wall,
            "occurrences": 1,
            "eval_count": 1,
            "peak_value": float(rt.restarts),
            "severity": "critical",
            "status": "open",
            "title": f"Service '{svc.name}' failed after {rt.restarts} retries",
            "trigger": {"rule": "service_down", "key": svc.name, "details": details},
            "resolved_reason": None,
            "manual": False,
            "bundle_path": None,
        }
        if self.writer is not None:
            self.writer.enqueue_incident(inc)
            self.writer.enqueue_event(
                now_wall,
                "services",
                "critical",
                inc["title"],
                {"incident_id": inc_id, "service": svc.name},
            )
        else:
            with SentinelStore(self.db_path) as store:
                store.upsert_incident(inc)
                store.insert_event(
                    now_wall,
                    "services",
                    "critical",
                    inc["title"],
                    {"incident_id": inc_id, "service": svc.name},
                )
