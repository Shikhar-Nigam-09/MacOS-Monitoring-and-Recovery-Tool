"""Allowlisted self-healing actions with side-effect-free plan() and safe execute()."""

from __future__ import annotations

import contextlib
import os
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import psutil

from sentinel.config import SentinelConfig
from sentinel.heal.runbook import (
    RunbookValidationError,
    validate_path_in_roots,
    validate_pid_value,
    validate_port_value,
)
from sentinel.heal.safety import (
    TargetProcessInfo,
    check_privilege_error,
    inspect_process,
    is_protected_process,
    is_terminable_process,
    verify_pid_identity,
)


@dataclass
class ActionPlan:
    """Side-effect-free description of what an action step would do."""

    action: str
    params: dict[str, Any]
    summary: str
    will_execute: bool = True
    status: str = "planned"  # planned | recommend_only | refused | skipped
    reason: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class ActionResult:
    """Outcome of planning or executing a single action step."""

    action: str
    status: str  # executed | skipped | refused | failed | dry_run | shadow | recommend_only
    summary: str
    duration_ms: int = 0
    bytes_freed: int = 0
    details: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


def _run_cmd(
    argv: list[str],
    timeout_seconds: int = 30,
) -> subprocess.CompletedProcess[str]:
    """Run a fixed argv list without shell=True."""
    return subprocess.run(
        argv,
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
        shell=False,
    )


def _dir_size_no_symlinks(path: Path) -> int:
    """Compute size of a file or directory without following symlinks."""
    if path.is_symlink():
        return 0
    if path.is_file():
        try:
            return path.stat().st_size
        except OSError:
            return 0
    total = 0
    if path.is_dir():
        try:
            for root, dirs, files in os.walk(path, followlinks=False):
                rp = Path(root)
                # Prune symlinked subdirs
                dirs[:] = [d for d in dirs if not (rp / d).is_symlink()]
                for f in files:
                    fp = rp / f
                    if not fp.is_symlink():
                        with contextlib.suppress(OSError):
                            total += fp.stat().st_size
        except OSError:
            pass
    return total


def find_port_owner(port: int, timeout_seconds: int = 5) -> TargetProcessInfo | None:
    """Find the process listening on a local TCP port via lsof (no sudo)."""
    lsof_bin = shutil.which("lsof")
    if not lsof_bin:
        return None
    proc = _run_cmd(
        [lsof_bin, "-nP", f"-iTCP:{port}", "-sTCP:LISTEN", "-F", "pcn"],
        timeout_seconds=timeout_seconds,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    pid: int | None = None
    for line in proc.stdout.splitlines():
        if line.startswith("p") and line[1:].isdigit():
            pid = int(line[1:])
            break
    if pid is None:
        return None
    return inspect_process(pid)


def find_top_rss_non_protected(config: SentinelConfig) -> TargetProcessInfo | None:
    """Find the highest-RSS live process that is not on the protected list."""
    best: TargetProcessInfo | None = None
    for proc in psutil.process_iter(["pid", "name", "create_time", "memory_info"]):
        try:
            info = proc.info
            pid = int(info["pid"])
            name = str(info.get("name") or "")
            prot, _ = is_protected_process(pid, name, config)
            if prot:
                continue
            mem = info.get("memory_info")
            rss = int(mem.rss) if mem is not None else 0
            ct = float(info.get("create_time") or 0.0)
            if best is None or rss > best.rss_bytes:
                best = TargetProcessInfo(pid=pid, name=name, create_time=ct, rss_bytes=rss)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return best


def _resolve_target_process(
    params: dict[str, Any],
    config: SentinelConfig,
    context: dict[str, Any],
) -> tuple[TargetProcessInfo | None, str | None]:
    """Resolve target process from explicit pid, port_owner, or top_rss."""
    target = params.get("target")
    if "pid" in params and params["pid"] not in (None, "", "port_owner", "top_rss", "target"):
        pid = validate_pid_value(params["pid"])
        info = inspect_process(pid)
        if info is None:
            return None, f"Target PID {pid} not found"
        return info, None

    if target == "port_owner" or "port" in params:
        raw_port = params.get("port") or (context.get("trigger") or {}).get("port")
        if raw_port is None:
            return None, "No port specified for port_owner lookup"
        port = validate_port_value(raw_port)
        info = find_port_owner(port)
        if info is None:
            return None, f"No listening process found on port {port}"
        return info, None

    if target == "top_rss":
        # Allow context override for deterministic testing
        trig_pid = (context.get("trigger") or {}).get("pid")
        if trig_pid is not None:
            pid = validate_pid_value(trig_pid)
            info = inspect_process(pid)
            if info is None:
                return None, f"Target PID {pid} not found"
            return info, None
        info = find_top_rss_non_protected(config)
        if info is None:
            return None, "No non-protected process found"
        return info, None

    return None, "No target pid or selector specified"


def _allowed_cache_roots(config: SentinelConfig) -> list[Path]:
    return [Path(r).expanduser().resolve() for r in config.healing.allowed_cache_roots]


def _plan_clear_cache_dir(
    params: dict[str, Any],
    config: SentinelConfig,
) -> ActionPlan:
    raw_path = str(params.get("path") or params.get("dir") or "")
    roots = _allowed_cache_roots(config)
    try:
        target_dir = validate_path_in_roots(raw_path, roots)
    except RunbookValidationError as exc:
        return ActionPlan(
            action="clear_cache_dir",
            params=params,
            summary=f"Refused clear_cache_dir({raw_path}): {exc}",
            will_execute=False,
            status="refused",
            reason=str(exc),
        )

    if target_dir.is_symlink():
        return ActionPlan(
            action="clear_cache_dir",
            params=params,
            summary=f"Refused clear_cache_dir({target_dir}): target is a symlink",
            will_execute=False,
            status="refused",
            reason="Symlinks are never followed",
        )

    if not target_dir.exists() or not target_dir.is_dir():
        return ActionPlan(
            action="clear_cache_dir",
            params=params,
            summary=f"Skip clear_cache_dir({target_dir}): directory does not exist",
            will_execute=False,
            status="skipped",
            reason="Directory does not exist",
            details={"root": str(target_dir), "entries": [], "total_bytes": 0},
        )

    min_age_days = int(params.get("min_age_days", 0))
    max_bytes = int(params.get("max_bytes", config.healing.max_cache_delete_bytes_per_run))
    cutoff_ts = time.time() - (min_age_days * 86400) if min_age_days > 0 else None

    entries: list[dict[str, Any]] = []
    total_bytes = 0
    for child in sorted(target_dir.iterdir(), key=lambda p: p.name):
        if child.is_symlink():
            continue
        try:
            st = child.lstat()
        except OSError:
            continue
        if cutoff_ts is not None and st.st_mtime > cutoff_ts:
            continue
        sz = _dir_size_no_symlinks(child)
        if entries and (total_bytes + sz) > max_bytes:
            continue
        if not entries and sz > max_bytes:
            continue
        entries.append({"path": str(child), "name": child.name, "size_bytes": sz})
        total_bytes += sz

    if not entries:
        return ActionPlan(
            action="clear_cache_dir",
            params=params,
            summary=f"No eligible entries to clear in {target_dir} (min_age_days={min_age_days})",
            will_execute=False,
            status="skipped",
            reason="No eligible entries",
            details={"root": str(target_dir), "entries": [], "total_bytes": 0},
        )

    return ActionPlan(
        action="clear_cache_dir",
        params=params,
        summary=(
            f"Clear {len(entries)} entries in {target_dir} "
            f"({total_bytes / (1024 * 1024):.2f} MB, root preserved)"
        ),
        will_execute=True,
        status="planned",
        details={
            "root": str(target_dir),
            "entries": entries,
            "total_bytes": total_bytes,
            "max_bytes": max_bytes,
            "min_age_days": min_age_days,
        },
    )


def plan_action(
    action_name: str,
    params: dict[str, Any],
    config: SentinelConfig,
    context: dict[str, Any] | None = None,
    confirm_kill: bool = False,
) -> ActionPlan:
    """Create a side-effect-free ActionPlan for an allowlisted action."""
    ctx = context or {}
    only_sev = params.get("only_severity")
    trig_sev = (ctx.get("trigger") or {}).get("severity")
    if only_sev and trig_sev and str(trig_sev).lower() != str(only_sev).lower():
        return ActionPlan(
            action=action_name,
            params=params,
            summary=f"Skip {action_name}: only runs at severity='{only_sev}' (current='{trig_sev}')",
            will_execute=False,
            status="skipped",
            reason=f"Requires severity {only_sev}",
        )

    if action_name == "kill_process":
        raw_pid = params.get("pid")
        if raw_pid not in (None, "", "port_owner", "top_rss", "target"):
            try:
                chk_pid = validate_pid_value(raw_pid)
            except RunbookValidationError as exc:
                return ActionPlan(
                    action=action_name,
                    params=params,
                    summary=f"Refused kill_process: {exc}",
                    will_execute=False,
                    status="refused",
                    reason=str(exc),
                )
            prot, prot_reason = is_protected_process(chk_pid, None, config)
            if prot:
                return ActionPlan(
                    action=action_name,
                    params=params,
                    summary=f"Refused kill_process on pid={chk_pid}: {prot_reason}",
                    will_execute=False,
                    status="refused",
                    reason=prot_reason,
                    details={"pid": chk_pid},
                )
        info, err = _resolve_target_process(params, config, ctx)
        if info is None:
            return ActionPlan(
                action=action_name,
                params=params,
                summary=f"Skip kill_process: {err}",
                will_execute=False,
                status="skipped",
                reason=err,
            )
        port_val = params.get("port") or (ctx.get("trigger") or {}).get("port")
        prot, prot_reason = is_protected_process(info.pid, info.name, config)
        if prot:
            return ActionPlan(
                action=action_name,
                params=params,
                summary=f"Refused kill_process on {info.name} (pid={info.pid}): {prot_reason}",
                will_execute=False,
                status="refused",
                reason=prot_reason,
                details={"pid": info.pid, "name": info.name, "create_time": info.create_time},
            )
        if info.name.lower() == "controlcenter" and port_val in (5000, 7000):
            msg = (
                f"Refused kill_process on ControlCenter (pid={info.pid}, port={port_val}): "
                "macOS ControlCenter holds ports 5000/7000 for AirPlay Receiver; "
                "disable AirPlay Receiver in System Settings instead of killing ControlCenter."
            )
            return ActionPlan(
                action=action_name,
                params=params,
                summary=msg,
                will_execute=False,
                status="refused",
                reason=msg,
                details={"pid": info.pid, "name": info.name, "port": port_val},
            )

        allowlisted = is_terminable_process(info.name, config)
        if not allowlisted and not confirm_kill:
            msg = (
                f"Recommend only: kill_process on '{info.name}' (pid={info.pid}) — "
                "not in healing.terminable_processes allowlist"
            )
            return ActionPlan(
                action=action_name,
                params=params,
                summary=msg,
                will_execute=False,
                status="recommend_only",
                reason="Process not in terminable_processes allowlist",
                details={
                    "pid": info.pid,
                    "name": info.name,
                    "create_time": info.create_time,
                    "rss_bytes": info.rss_bytes,
                },
            )

        grace = float(params.get("grace_seconds", 5.0))
        then_sig = str(params.get("then", "")).upper()
        return ActionPlan(
            action=action_name,
            params=params,
            summary=(
                f"Send SIGTERM to {info.name} (pid={info.pid}), wait {grace:.1f}s"
                + (", then SIGKILL if still alive" if then_sig == "KILL" else "")
            ),
            will_execute=True,
            status="planned",
            details={
                "pid": info.pid,
                "name": info.name,
                "create_time": info.create_time,
                "grace_seconds": grace,
                "then": then_sig,
            },
        )

    if action_name == "renice_process":
        info, err = _resolve_target_process(params, config, ctx)
        if info is None:
            return ActionPlan(
                action=action_name,
                params=params,
                summary=f"Skip renice_process: {err}",
                will_execute=False,
                status="skipped",
                reason=err,
            )
        prot, prot_reason = is_protected_process(info.pid, info.name, config)
        if prot:
            return ActionPlan(
                action=action_name,
                params=params,
                summary=f"Refused renice_process on {info.name} (pid={info.pid}): {prot_reason}",
                will_execute=False,
                status="refused",
                reason=prot_reason,
                details={"pid": info.pid, "name": info.name},
            )
        target_nice = int(params.get("nice", 10))
        if target_nice <= info.nice:
            return ActionPlan(
                action=action_name,
                params=params,
                summary=(
                    f"Skip renice_process on {info.name} (pid={info.pid}): "
                    f"current nice={info.nice} >= target nice={target_nice} (increase only)"
                ),
                will_execute=False,
                status="skipped",
                reason="Cannot decrease niceness",
                details={"pid": info.pid, "name": info.name, "current_nice": info.nice},
            )
        return ActionPlan(
            action=action_name,
            params=params,
            summary=f"Renice {info.name} (pid={info.pid}) from {info.nice} to {target_nice}",
            will_execute=True,
            status="planned",
            details={
                "pid": info.pid,
                "name": info.name,
                "create_time": info.create_time,
                "current_nice": info.nice,
                "target_nice": target_nice,
            },
        )

    if action_name == "restart_launchd_service":
        label = str(params.get("label") or "").strip()
        if not label:
            return ActionPlan(
                action=action_name,
                params=params,
                summary="Skip restart_launchd_service: no label configured",
                will_execute=False,
                status="skipped",
                reason="Missing launchd label",
            )
        return ActionPlan(
            action=action_name,
            params=params,
            summary=f"Run launchctl kickstart -k gui/{os.getuid()}/{label}",
            will_execute=True,
            status="planned",
            details={"label": label, "target": f"gui/{os.getuid()}/{label}"},
        )

    if action_name == "docker_restart":
        container = str(params.get("container") or "").strip()
        docker_bin = shutil.which("docker")
        if not docker_bin:
            return ActionPlan(
                action=action_name,
                params=params,
                summary="Skip docker_restart: docker binary not found",
                will_execute=False,
                status="skipped",
                reason="docker not installed",
            )
        if not container:
            return ActionPlan(
                action=action_name,
                params=params,
                summary="Skip docker_restart: no container specified",
                will_execute=False,
                status="skipped",
                reason="Missing container name",
            )
        return ActionPlan(
            action=action_name,
            params=params,
            summary=f"Restart Docker container '{container}'",
            will_execute=True,
            status="planned",
            details={"container": container, "docker_bin": docker_bin},
        )

    if action_name == "docker_prune":
        docker_bin = shutil.which("docker")
        if not docker_bin:
            return ActionPlan(
                action=action_name,
                params=params,
                summary="Skip docker_prune (dry-run only): docker binary not found",
                will_execute=False,
                status="skipped",
                reason="docker not installed",
            )
        return ActionPlan(
            action=action_name,
            params=params,
            summary="Inspect reclaimable Docker space via `docker system df` (dry-run only; never prunes)",
            will_execute=True,
            status="planned",
            details={"docker_bin": docker_bin, "dry_run_only": True},
        )

    if action_name == "tool_cleanup":
        tool = str(params.get("tool") or "").lower().strip()
        if tool == "npm":
            npm_bin = shutil.which("npm")
            cache_dir = Path("~/.npm").expanduser()
            sz = _dir_size_no_symlinks(cache_dir) if cache_dir.exists() else 0
            if not npm_bin:
                return ActionPlan(
                    action=action_name,
                    params=params,
                    summary="Skip tool_cleanup(npm): npm not found on PATH",
                    will_execute=False,
                    status="skipped",
                    reason="npm not installed",
                    details={"tool": "npm", "cache_bytes": sz},
                )
            return ActionPlan(
                action=action_name,
                params=params,
                summary=f"Run `npm cache clean --force` (current cache: {sz / (1024 * 1024):.2f} MB)",
                will_execute=True,
                status="planned",
                details={"tool": "npm", "bin": npm_bin, "cache_bytes": sz},
            )
        if tool == "brew":
            brew_bin = shutil.which("brew")
            cache_dir = Path("~/Library/Caches/Homebrew").expanduser()
            sz = _dir_size_no_symlinks(cache_dir) if cache_dir.exists() else 0
            if not brew_bin:
                return ActionPlan(
                    action=action_name,
                    params=params,
                    summary="Skip tool_cleanup(brew): brew not found on PATH",
                    will_execute=False,
                    status="skipped",
                    reason="brew not installed",
                    details={"tool": "brew", "cache_bytes": sz},
                )
            return ActionPlan(
                action=action_name,
                params=params,
                summary=f"Run `brew cleanup -s` (current cache: {sz / (1024 * 1024):.2f} MB)",
                will_execute=True,
                status="planned",
                details={"tool": "brew", "bin": brew_bin, "cache_bytes": sz},
            )
        return ActionPlan(
            action=action_name,
            params=params,
            summary=f"Refused tool_cleanup: unsupported tool '{tool}'",
            will_execute=False,
            status="refused",
            reason=f"Unsupported tool '{tool}'",
        )

    if action_name == "clear_cache_dir":
        return _plan_clear_cache_dir(params, config)

    if action_name == "run_script":
        raw_script = str(params.get("script") or "")
        scripts_dir = Path(config.healing.scripts_dir).expanduser().resolve()
        try:
            resolved = validate_path_in_roots(raw_script, [scripts_dir])
        except RunbookValidationError as exc:
            return ActionPlan(
                action=action_name,
                params=params,
                summary=f"Refused run_script({raw_script}): {exc}",
                will_execute=False,
                status="refused",
                reason=str(exc),
            )
        if not resolved.exists() or not resolved.is_file():
            return ActionPlan(
                action=action_name,
                params=params,
                summary=f"Skip run_script({resolved}): script not found",
                will_execute=False,
                status="skipped",
                reason="Script not found",
            )
        args = [str(a) for a in (params.get("args") or [])]
        return ActionPlan(
            action=action_name,
            params=params,
            summary=f"Execute allowlisted script {resolved.name} with args={args}",
            will_execute=True,
            status="planned",
            details={"script": str(resolved), "args": args},
        )

    if action_name == "notify":
        msg = str(params.get("message") or "Runbook notification")
        return ActionPlan(
            action=action_name,
            params=params,
            summary=f"Record notification event: {msg}",
            will_execute=True,
            status="planned",
            details={"message": msg, "level": str(params.get("level", "info"))},
        )

    if action_name == "analysis":
        kind = str(params.get("kind") or "network")
        return ActionPlan(
            action=action_name,
            params=params,
            summary=f"Run read-only '{kind}' diagnostic and attach to incident",
            will_execute=True,
            status="planned",
            details={"kind": kind},
        )

    return ActionPlan(
        action=action_name,
        params=params,
        summary=f"Refused unknown action '{action_name}'",
        will_execute=False,
        status="refused",
        reason="Action not in allowlist",
    )


def execute_action(
    plan: ActionPlan,
    config: SentinelConfig,
    context: dict[str, Any] | None = None,
    timeout_seconds: int | None = None,
) -> ActionResult:
    """Execute a previously planned action safely with no shell=True."""
    t0 = time.monotonic()
    timeout = timeout_seconds or config.healing.step_timeout_seconds
    if not plan.will_execute:
        return ActionResult(
            action=plan.action,
            status=plan.status,
            summary=plan.summary,
            duration_ms=0,
            details=dict(plan.details),
            error=plan.reason,
        )

    try:
        if plan.action == "kill_process":
            pid = int(plan.details["pid"])
            name = str(plan.details["name"])
            create_time = plan.details.get("create_time")
            ok_id, id_reason = verify_pid_identity(pid, name, create_time)
            if not ok_id:
                return ActionResult(
                    action=plan.action,
                    status="refused",
                    summary=f"Aborted kill_process: {id_reason}",
                    duration_ms=int((time.monotonic() - t0) * 1000),
                    details=dict(plan.details),
                    error=id_reason,
                )
            try:
                os.kill(pid, signal.SIGTERM)
            except PermissionError as exc:
                return ActionResult(
                    action=plan.action,
                    status="refused",
                    summary=f"Permission denied signaling PID {pid} (sudo out of scope)",
                    duration_ms=int((time.monotonic() - t0) * 1000),
                    error=str(exc),
                )
            grace = float(plan.details.get("grace_seconds", 5.0))
            deadline = time.monotonic() + min(grace, float(timeout))
            while time.monotonic() < deadline:
                if not psutil.pid_exists(pid):
                    break
                try:
                    p = psutil.Process(pid)
                    if p.status() == psutil.STATUS_ZOMBIE:
                        break
                except psutil.NoSuchProcess:
                    break
                time.sleep(0.05)

            killed_with = "SIGTERM"
            if psutil.pid_exists(pid):
                try:
                    is_zombie = psutil.Process(pid).status() == psutil.STATUS_ZOMBIE
                except psutil.NoSuchProcess:
                    is_zombie = True
                if not is_zombie and plan.details.get("then") == "KILL":
                    ok_id2, id_reason2 = verify_pid_identity(pid, name, create_time)
                    if not ok_id2:
                        return ActionResult(
                            action=plan.action,
                            status="refused",
                            summary=f"Aborted SIGKILL: {id_reason2}",
                            duration_ms=int((time.monotonic() - t0) * 1000),
                            error=id_reason2,
                        )
                    os.kill(pid, signal.SIGKILL)
                    killed_with = "SIGTERM->SIGKILL"
                    time.sleep(0.05)

            return ActionResult(
                action=plan.action,
                status="executed",
                summary=f"Terminated {name} (pid={pid}) via {killed_with}",
                duration_ms=int((time.monotonic() - t0) * 1000),
                details={**plan.details, "signal": killed_with},
            )

        if plan.action == "renice_process":
            pid = int(plan.details["pid"])
            name = str(plan.details["name"])
            create_time = plan.details.get("create_time")
            target_nice = int(plan.details["target_nice"])
            ok_id, id_reason = verify_pid_identity(pid, name, create_time)
            if not ok_id:
                return ActionResult(
                    action=plan.action,
                    status="refused",
                    summary=f"Aborted renice_process: {id_reason}",
                    duration_ms=int((time.monotonic() - t0) * 1000),
                    error=id_reason,
                )
            try:
                p = psutil.Process(pid)
                p.nice(target_nice)
            except psutil.AccessDenied as exc:
                return ActionResult(
                    action=plan.action,
                    status="refused",
                    summary=f"Permission denied renicing PID {pid} (sudo out of scope)",
                    duration_ms=int((time.monotonic() - t0) * 1000),
                    error=str(exc),
                )
            return ActionResult(
                action=plan.action,
                status="executed",
                summary=f"Reniced {name} (pid={pid}) to nice={target_nice}",
                duration_ms=int((time.monotonic() - t0) * 1000),
                details=dict(plan.details),
            )

        if plan.action == "restart_launchd_service":
            target = str(plan.details["target"])
            res = _run_cmd(["launchctl", "kickstart", "-k", target], timeout_seconds=timeout)
            ok = res.returncode == 0
            err = res.stderr.strip() or res.stdout.strip() or None
            if not ok and err and check_privilege_error(err):
                return ActionResult(
                    action=plan.action,
                    status="refused",
                    summary=f"Permission denied restarting {target}: {err}",
                    duration_ms=int((time.monotonic() - t0) * 1000),
                    error=err,
                )
            return ActionResult(
                action=plan.action,
                status="executed" if ok else "failed",
                summary=f"launchctl kickstart -k {target}" if ok else f"launchctl failed: {err}",
                duration_ms=int((time.monotonic() - t0) * 1000),
                details={"target": target, "returncode": res.returncode},
                error=None if ok else err,
            )

        if plan.action == "docker_restart":
            docker_bin = str(plan.details["docker_bin"])
            container = str(plan.details["container"])
            info_res = _run_cmd([docker_bin, "info"], timeout_seconds=min(timeout, 5))
            if info_res.returncode != 0:
                return ActionResult(
                    action=plan.action,
                    status="skipped",
                    summary="Skip docker_restart: Docker daemon is not reachable",
                    duration_ms=int((time.monotonic() - t0) * 1000),
                    error=info_res.stderr.strip() or "docker info failed",
                )
            res = _run_cmd([docker_bin, "restart", container], timeout_seconds=timeout)
            ok = res.returncode == 0
            return ActionResult(
                action=plan.action,
                status="executed" if ok else "failed",
                summary=f"Restarted container {container}" if ok else f"docker restart failed: {res.stderr.strip()}",
                duration_ms=int((time.monotonic() - t0) * 1000),
                error=None if ok else res.stderr.strip(),
            )

        if plan.action == "docker_prune":
            docker_bin = str(plan.details["docker_bin"])
            res = _run_cmd([docker_bin, "system", "df"], timeout_seconds=min(timeout, 10))
            if res.returncode != 0:
                return ActionResult(
                    action=plan.action,
                    status="skipped",
                    summary="Skip docker_prune dry-run: Docker daemon is not reachable",
                    duration_ms=int((time.monotonic() - t0) * 1000),
                    details={"dry_run_only": True},
                    error=res.stderr.strip() or "docker system df failed",
                )
            return ActionResult(
                action=plan.action,
                status="dry_run",
                summary="Docker reclaimable space report (dry-run only; no prune executed)",
                duration_ms=int((time.monotonic() - t0) * 1000),
                details={"dry_run_only": True, "docker_system_df": res.stdout.strip()},
            )

        if plan.action == "tool_cleanup":
            tool = str(plan.details["tool"])
            bin_path = str(plan.details["bin"])
            argv = [bin_path, "cache", "clean", "--force"] if tool == "npm" else [bin_path, "cleanup", "-s"]
            res = _run_cmd(argv, timeout_seconds=timeout)
            ok = res.returncode == 0
            return ActionResult(
                action=plan.action,
                status="executed" if ok else "failed",
                summary=f"Executed {' '.join(argv)}" if ok else f"Failed {' '.join(argv)}: {res.stderr.strip()}",
                duration_ms=int((time.monotonic() - t0) * 1000),
                details={"tool": tool, "stdout": res.stdout.strip()[:1000]},
                error=None if ok else res.stderr.strip(),
            )

        if plan.action == "clear_cache_dir":
            root = Path(plan.details["root"])
            freed = 0
            deleted_count = 0
            for item in plan.details.get("entries", []):
                p = Path(item["path"])
                if p.is_symlink() or root not in p.parents:
                    continue
                if not p.exists():
                    continue
                sz = _dir_size_no_symlinks(p)
                if p.is_dir():
                    shutil.rmtree(p, ignore_errors=False)
                else:
                    p.unlink()
                freed += sz
                deleted_count += 1
            return ActionResult(
                action=plan.action,
                status="executed",
                summary=f"Cleared {deleted_count} entries in {root} ({freed} bytes freed)",
                duration_ms=int((time.monotonic() - t0) * 1000),
                bytes_freed=freed,
                details={"root": str(root), "deleted_count": deleted_count, "bytes_freed": freed},
            )

        if plan.action == "run_script":
            script = str(plan.details["script"])
            args = list(plan.details.get("args", []))
            res = _run_cmd(["bash", script, *args], timeout_seconds=timeout)
            ok = res.returncode == 0
            return ActionResult(
                action=plan.action,
                status="executed" if ok else "failed",
                summary=f"Script {Path(script).name} exited {res.returncode}",
                duration_ms=int((time.monotonic() - t0) * 1000),
                details={"returncode": res.returncode, "stdout": res.stdout.strip()[:1000]},
                error=None if ok else (res.stderr.strip() or f"exit {res.returncode}"),
            )

        if plan.action == "notify":
            return ActionResult(
                action=plan.action,
                status="executed",
                summary=plan.summary,
                duration_ms=int((time.monotonic() - t0) * 1000),
                details=dict(plan.details),
            )

        if plan.action == "analysis":
            snap = (context or {}).get("snapshot") or {}
            net = ((snap.get("results") or {}).get("network_probe") or {}).get("data") or {}
            diag = {
                "kind": plan.details.get("kind", "network"),
                "gateway_ok": net.get("gateway_ok"),
                "dns_ok": net.get("dns_ok"),
                "internet_ok": net.get("internet_ok"),
                "dns_ms": net.get("dns_ms"),
                "ping_ms": net.get("ping_ms"),
            }
            return ActionResult(
                action=plan.action,
                status="executed",
                summary=f"Network diagnosis recorded: {diag}",
                duration_ms=int((time.monotonic() - t0) * 1000),
                details=diag,
            )

    except subprocess.TimeoutExpired as exc:
        return ActionResult(
            action=plan.action,
            status="failed",
            summary=f"Action {plan.action} timed out after {timeout}s",
            duration_ms=int((time.monotonic() - t0) * 1000),
            error=str(exc),
        )
    except Exception as exc:  # noqa: BLE001
        return ActionResult(
            action=plan.action,
            status="failed",
            summary=f"Action {plan.action} failed: {exc}",
            duration_ms=int((time.monotonic() - t0) * 1000),
            error=str(exc),
        )

    return ActionResult(
        action=plan.action,
        status="failed",
        summary=f"Unhandled action {plan.action}",
        duration_ms=int((time.monotonic() - t0) * 1000),
        error="Unhandled action",
    )
