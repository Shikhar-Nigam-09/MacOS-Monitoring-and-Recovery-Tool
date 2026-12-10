"""Safety rails for self-healing: protected processes, rate limits, circuit breaker, kill switch."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psutil

from sentinel.config import SentinelConfig
from sentinel.store.db import SentinelStore


def kill_switch_path(data_dir: Path) -> Path:
    """Return path to the persistent global healing pause flag file."""
    return data_dir / "healing.paused"


def is_healing_paused(config: SentinelConfig) -> bool:
    """Return True if global healing is disabled in config or paused via CLI."""
    if not config.healing.enabled:
        return True
    return kill_switch_path(config.resolved_data_dir).exists()


def set_healing_paused(config: SentinelConfig, paused: bool) -> None:
    """Persist global healing pause/resume state in data_dir."""
    p = kill_switch_path(config.resolved_data_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    if paused:
        p.write_text(f"paused_at={time.time()}\n", encoding="utf-8")
    else:
        p.unlink(missing_ok=True)


def is_protected_process(
    pid: int | None,
    name: str | None,
    config: SentinelConfig,
) -> tuple[bool, str | None]:
    """Return (True, reason) if a process is protected and must never be touched."""
    if pid is not None:
        if pid <= 1:
            return True, f"PID {pid} is protected (system/init)"
        if pid == os.getpid():
            return True, f"PID {pid} is the Sentinel process itself"

    norm_name = (name or "").strip().lower()
    if norm_name:
        protected_lower = {p.strip().lower() for p in config.healing.protected_processes}
        if norm_name in protected_lower:
            return True, f"Process '{name}' is in protected_processes"
        # Also protect if name starts with a protected prefix like 'sentinel' or 'antigravity'
        for p in protected_lower:
            if p and (norm_name == p or norm_name.startswith(f"{p} ")):
                return True, f"Process '{name}' matches protected entry '{p}'"
    return False, None


def is_terminable_process(name: str | None, config: SentinelConfig) -> bool:
    """Return True iff the process name is explicitly listed in healing.terminable_processes."""
    norm = (name or "").strip().lower()
    if not norm:
        return False
    allowed = {p.strip().lower() for p in config.healing.terminable_processes if p.strip()}
    return norm in allowed


@dataclass
class TargetProcessInfo:
    """Snapshot of a target process used for PID-reuse protection."""

    pid: int
    name: str
    create_time: float
    rss_bytes: int = 0
    nice: int = 0


def inspect_process(pid: int) -> TargetProcessInfo | None:
    """Inspect a live process via psutil, returning None if it does not exist."""
    try:
        proc = psutil.Process(pid)
        with proc.oneshot():
            return TargetProcessInfo(
                pid=pid,
                name=proc.name(),
                create_time=float(proc.create_time()),
                rss_bytes=int(proc.memory_info().rss),
                nice=int(proc.nice()),
            )
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return None


def verify_pid_identity(
    pid: int,
    expected_name: str,
    expected_create_time: float | None,
) -> tuple[bool, str]:
    """Re-verify PID still belongs to the exact planned process (PID reuse protection)."""
    info = inspect_process(pid)
    if info is None:
        return False, f"Process PID {pid} no longer exists"
    if info.name.lower() != expected_name.lower():
        return (
            False,
            f"PID {pid} reuse detected: expected '{expected_name}', found '{info.name}'",
        )
    if expected_create_time is not None and abs(info.create_time - expected_create_time) > 1.0:
        return (
            False,
            f"PID {pid} reuse detected: create_time changed "
            f"({expected_create_time:.2f} -> {info.create_time:.2f})",
        )
    return True, "ok"


def check_rate_limits(
    store: SentinelStore,
    runbook_name: str,
    cooldown_seconds: int,
    max_per_hour: int,
    now_ts: float | None = None,
) -> tuple[bool, str | None]:
    """Check cooldown and max_per_hour limits for a runbook."""
    now = now_ts if now_ts is not None else time.time()
    if cooldown_seconds > 0:
        last_ts = store.last_runbook_run_ts(runbook_name)
        if last_ts is not None and (now - last_ts) < cooldown_seconds:
            rem = int(cooldown_seconds - (now - last_ts))
            return False, f"Cooldown active for '{runbook_name}' ({rem}s remaining)"
    recent_runs = store.count_recent_runbook_runs(runbook_name, now - 3600.0)
    if recent_runs >= max_per_hour:
        return (
            False,
            f"Rate limit exceeded for '{runbook_name}': {recent_runs}/{max_per_hour} runs in last hour",
        )
    return True, None


def should_trip_circuit_breaker(
    store: SentinelStore,
    runbook_name: str,
    now_ts: float | None = None,
    threshold: int = 2,
) -> tuple[bool, int]:
    """Return (True, count) if verification failures within 1 hour reach threshold."""
    now = now_ts if now_ts is not None else time.time()
    failures = store.count_recent_verify_failures(runbook_name, now - 3600.0)
    return failures >= threshold, failures


def check_privilege_error(stderr_or_msg: str) -> bool:
    """Detect permission/sudo errors so Sentinel reports out-of-scope rather than escalating."""
    low = (stderr_or_msg or "").lower()
    return any(
        marker in low
        for marker in (
            "operation not permitted",
            "permission denied",
            "requires root",
            "must be root",
            "sudo",
        )
    )


def build_safety_summary(config: SentinelConfig) -> dict[str, Any]:
    """Return current global healing safety status."""
    return {
        "config_enabled": config.healing.enabled,
        "paused": is_healing_paused(config),
        "terminable_processes": list(config.healing.terminable_processes),
        "protected_processes_count": len(config.healing.protected_processes),
        "allowed_cache_roots": list(config.healing.allowed_cache_roots),
    }
