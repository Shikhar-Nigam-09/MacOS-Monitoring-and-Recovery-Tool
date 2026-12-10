"""Health check probes (tcp, http, process, command) for managed/watched services."""

from __future__ import annotations

import socket
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

import psutil

from sentinel.services.schema import HealthCheckSpec


@dataclass
class HealthResult:
    """Outcome of a single service health probe."""

    ok: bool
    latency_ms: int
    error: str | None = None


def run_health_check(
    spec: HealthCheckSpec,
    tracked_pid: int | None = None,
    cwd: Path | None = None,
) -> HealthResult:
    """Execute a health check synchronously without shell=True."""
    t0 = time.monotonic()
    timeout = float(spec.timeout)

    if spec.type == "tcp":
        assert spec.port is not None
        try:
            with socket.create_connection((spec.host, spec.port), timeout=timeout):
                return HealthResult(True, int((time.monotonic() - t0) * 1000))
        except OSError as exc:
            return HealthResult(
                False,
                int((time.monotonic() - t0) * 1000),
                f"tcp {spec.host}:{spec.port} failed: {exc}",
            )

    if spec.type == "http":
        assert spec.url is not None
        req = urllib.request.Request(spec.url, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                code = int(resp.status)
                if code == spec.expect_status:
                    return HealthResult(True, int((time.monotonic() - t0) * 1000))
                return HealthResult(
                    False,
                    int((time.monotonic() - t0) * 1000),
                    f"http {spec.url} returned status {code} (expected {spec.expect_status})",
                )
        except urllib.error.HTTPError as exc:
            if exc.code == spec.expect_status:
                return HealthResult(True, int((time.monotonic() - t0) * 1000))
            return HealthResult(
                False,
                int((time.monotonic() - t0) * 1000),
                f"http {spec.url} returned status {exc.code} (expected {spec.expect_status})",
            )
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            return HealthResult(
                False,
                int((time.monotonic() - t0) * 1000),
                f"http {spec.url} failed: {exc}",
            )

    if spec.type == "process":
        if spec.pidfile:
            pf = Path(spec.pidfile).expanduser()
            if not pf.exists():
                return HealthResult(False, int((time.monotonic() - t0) * 1000), f"pidfile missing: {pf}")
            try:
                pid_val = int(pf.read_text(encoding="utf-8").strip())
                p = psutil.Process(pid_val)
                if p.status() != psutil.STATUS_ZOMBIE:
                    return HealthResult(True, int((time.monotonic() - t0) * 1000))
            except (ValueError, OSError, psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess) as exc:
                return HealthResult(False, int((time.monotonic() - t0) * 1000), f"pidfile process down: {exc}")

        if tracked_pid is not None:
            try:
                p = psutil.Process(tracked_pid)
                if p.status() != psutil.STATUS_ZOMBIE:
                    return HealthResult(True, int((time.monotonic() - t0) * 1000))
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                pass

        if spec.name:
            target_low = spec.name.lower()
            for proc in psutil.process_iter(["name"]):
                try:
                    pname = (proc.info.get("name") or "").lower()
                    if pname == target_low:
                        return HealthResult(True, int((time.monotonic() - t0) * 1000))
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
            return HealthResult(
                False,
                int((time.monotonic() - t0) * 1000),
                f"process '{spec.name}' not found",
            )
        return HealthResult(False, int((time.monotonic() - t0) * 1000), "process not running")

    if spec.type == "command":
        assert isinstance(spec.command, list)
        try:
            proc_res = subprocess.run(
                spec.command,
                capture_output=True,
                text=True,
                timeout=timeout,
                cwd=str(cwd) if cwd else None,
                check=False,
                shell=False,
            )
            if proc_res.returncode == 0:
                return HealthResult(True, int((time.monotonic() - t0) * 1000))
            err = proc_res.stderr.strip() or proc_res.stdout.strip() or f"exit {proc_res.returncode}"
            return HealthResult(
                False,
                int((time.monotonic() - t0) * 1000),
                f"command health check failed ({proc_res.returncode}): {err[:300]}",
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            return HealthResult(
                False,
                int((time.monotonic() - t0) * 1000),
                f"command health check error: {exc}",
            )

    return HealthResult(False, int((time.monotonic() - t0) * 1000), f"Unknown health type: {spec.type}")
