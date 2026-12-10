"""macOS LaunchAgent service management using modern launchctl subcommands."""

from __future__ import annotations

import contextlib
import os
import plistlib
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from sentinel.config import SentinelConfig
from sentinel.daemon import is_pid_alive, read_live_pid


class ServiceError(RuntimeError):
    """Raised when LaunchAgent installation or launchctl control fails."""


def default_launch_agents_dir() -> Path:
    """Return ~/Library/LaunchAgents."""
    return Path.home() / "Library" / "LaunchAgents"


def plist_path_for(label: str, launch_agents_dir: Path | None = None) -> Path:
    """Return full path to the LaunchAgent plist file."""
    base = launch_agents_dir if launch_agents_dir is not None else default_launch_agents_dir()
    return base / f"{label}.plist"


def render_launchd_plist(
    cfg: SentinelConfig,
    config_path: Path,
    python_exe: Path | None = None,
    working_dir: Path | None = None,
) -> bytes:
    """Render a macOS LaunchAgent plist XML document for Sentinel."""
    py = os.path.abspath(str(python_exe)) if python_exe is not None else os.path.abspath(sys.executable)
    resolved_cfg = str(config_path.resolve())
    workdir = str((working_dir or Path.cwd()).resolve())
    log_dir = cfg.resolved_log_dir

    plist_dict: dict[str, Any] = {
        "Label": cfg.service.label,
        "ProgramArguments": [py, "-m", "sentinel.daemon", "--config", resolved_cfg],
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "ThrottleInterval": int(cfg.service.throttle_interval),
        "Nice": int(cfg.service.nice),
        "LowPriorityIO": bool(cfg.service.low_priority_io),
        "WorkingDirectory": workdir,
        "StandardOutPath": str(log_dir / "launchd.stdout.log"),
        "StandardErrorPath": str(log_dir / "launchd.stderr.log"),
        "EnvironmentVariables": {
            "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
            "SENTINEL_CONFIG": resolved_cfg,
        },
    }
    return plistlib.dumps(plist_dict, sort_keys=True)


def _gui_domain() -> str:
    return f"gui/{os.getuid()}"


def _run_launchctl(args: list[str], timeout_s: float = 15.0) -> subprocess.CompletedProcess[str]:
    if shutil.which("launchctl") is None:
        raise ServiceError("launchctl command not found")
    return subprocess.run(
        ["launchctl", *args],
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
        shell=False,
    )


def validate_plist(plist_path: Path) -> None:
    """Validate plist syntax using `plutil -lint` when available."""
    if shutil.which("plutil") is None:
        return
    proc = subprocess.run(
        ["plutil", "-lint", str(plist_path)],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
        shell=False,
    )
    if proc.returncode != 0:
        msg = proc.stderr.strip() or proc.stdout.strip() or "plutil -lint failed"
        raise ServiceError(f"Invalid plist {plist_path}: {msg}")


def is_service_installed(cfg: SentinelConfig, launch_agents_dir: Path | None = None) -> bool:
    """Return True if the LaunchAgent plist file exists."""
    return plist_path_for(cfg.service.label, launch_agents_dir).exists()


def install_service(
    cfg: SentinelConfig,
    config_path: Path,
    dry_run: bool = False,
    launch_agents_dir: Path | None = None,
    python_exe: Path | None = None,
    working_dir: Path | None = None,
    wait_seconds: float = 20.0,
) -> tuple[Path, bytes, int | None]:
    """Render, validate, and bootstrap+kickstart the LaunchAgent service."""
    plist_bytes = render_launchd_plist(
        cfg=cfg,
        config_path=config_path,
        python_exe=python_exe,
        working_dir=working_dir,
    )
    target = plist_path_for(cfg.service.label, launch_agents_dir)
    if dry_run:
        return target, plist_bytes, None

    cfg.resolved_log_dir.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(cfg.resolved_log_dir, 0o700)

    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(plist_bytes)
    with contextlib.suppress(OSError):
        os.chmod(target, 0o644)
    validate_plist(target)

    domain = _gui_domain()
    service_target = f"{domain}/{cfg.service.label}"

    # Bootout any previous registration cleanly before bootstrapping
    _run_launchctl(["bootout", service_target])
    boot_res = _run_launchctl(["bootstrap", domain, str(target)])
    if boot_res.returncode != 0:
        err = boot_res.stderr.strip() or boot_res.stdout.strip()
        raise ServiceError(f"launchctl bootstrap failed: {err}")

    # RunAtLoad=True starts the daemon on bootstrap; only kickstart if not yet running
    pidfile = cfg.resolved_data_dir / "sentinel.pid"
    if read_live_pid(pidfile) is None:
        kick_res = _run_launchctl(["kickstart", service_target])
        if kick_res.returncode != 0:
            err = kick_res.stderr.strip() or kick_res.stdout.strip()
            raise ServiceError(f"launchctl kickstart failed: {err}")

    deadline = time.monotonic() + max(1.0, wait_seconds)
    while time.monotonic() < deadline:
        pid = read_live_pid(pidfile)
        if pid is not None:
            return target, plist_bytes, pid
        time.sleep(0.25)

    return target, plist_bytes, read_live_pid(pidfile)


def uninstall_service(
    cfg: SentinelConfig,
    launch_agents_dir: Path | None = None,
) -> tuple[Path, bool]:
    """Bootout the LaunchAgent and remove its plist while keeping all data/logs."""
    target = plist_path_for(cfg.service.label, launch_agents_dir)
    service_target = f"{_gui_domain()}/{cfg.service.label}"
    _run_launchctl(["bootout", service_target])
    existed = target.exists()
    target.unlink(missing_ok=True)
    return target, existed


def start_installed_service(
    cfg: SentinelConfig,
    launch_agents_dir: Path | None = None,
    wait_seconds: float = 20.0,
) -> int | None:
    """Ensure an installed LaunchAgent is bootstrapped and running via kickstart."""
    target = plist_path_for(cfg.service.label, launch_agents_dir)
    if not target.exists():
        raise ServiceError(f"Service plist not found: {target}")

    domain = _gui_domain()
    service_target = f"{domain}/{cfg.service.label}"
    pr = _run_launchctl(["print", service_target])
    if pr.returncode != 0:
        boot_res = _run_launchctl(["bootstrap", domain, str(target)])
        if boot_res.returncode != 0:
            err = boot_res.stderr.strip() or boot_res.stdout.strip()
            raise ServiceError(f"launchctl bootstrap failed: {err}")

    pidfile = cfg.resolved_data_dir / "sentinel.pid"
    if read_live_pid(pidfile) is None:
        kick_res = _run_launchctl(["kickstart", service_target])
        if kick_res.returncode != 0:
            err = kick_res.stderr.strip() or kick_res.stdout.strip()
            raise ServiceError(f"launchctl kickstart failed: {err}")

    deadline = time.monotonic() + max(1.0, wait_seconds)
    while time.monotonic() < deadline:
        pid = read_live_pid(pidfile)
        if pid is not None:
            return pid
        time.sleep(0.25)
    return read_live_pid(pidfile)


def stop_installed_service(cfg: SentinelConfig, grace_seconds: float = 5.0) -> tuple[bool, str]:
    """Stop an installed LaunchAgent via launchctl bootout so launchd does not respawn it."""
    pidfile = cfg.resolved_data_dir / "sentinel.pid"
    pid = read_live_pid(pidfile)
    service_target = f"{_gui_domain()}/{cfg.service.label}"
    res = _run_launchctl(["bootout", service_target])

    if pid is not None:
        deadline = time.monotonic() + max(0.5, grace_seconds)
        while time.monotonic() < deadline:
            if not is_pid_alive(pid):
                pidfile.unlink(missing_ok=True)
                return True, f"Sentinel service ({cfg.service.label}, pid {pid}) stopped via launchctl bootout."
            time.sleep(0.1)

    if res.returncode == 0 or pid is not None:
        return True, f"Sentinel service ({cfg.service.label}) stopped via launchctl bootout."
    return False, f"Sentinel service ({cfg.service.label}) is not running."


def restart_installed_service(
    cfg: SentinelConfig,
    launch_agents_dir: Path | None = None,
    wait_seconds: float = 20.0,
) -> int | None:
    """Restart the installed LaunchAgent via kickstart -k (or bootout+bootstrap)."""
    service_target = f"{_gui_domain()}/{cfg.service.label}"
    kick_res = _run_launchctl(["kickstart", "-k", service_target], timeout_s=45.0)
    if kick_res.returncode != 0:
        return start_installed_service(cfg, launch_agents_dir=launch_agents_dir, wait_seconds=wait_seconds)
    pidfile = cfg.resolved_data_dir / "sentinel.pid"
    deadline = time.monotonic() + max(1.0, wait_seconds)
    while time.monotonic() < deadline:
        pid = read_live_pid(pidfile)
        if pid is not None:
            return pid
        time.sleep(0.25)
    return read_live_pid(pidfile)


def get_service_status(
    cfg: SentinelConfig,
    launch_agents_dir: Path | None = None,
) -> dict[str, Any]:
    """Return installation status and `launchctl print` output for the LaunchAgent."""
    target = plist_path_for(cfg.service.label, launch_agents_dir)
    installed = target.exists()
    service_target = f"{_gui_domain()}/{cfg.service.label}"
    pr = _run_launchctl(["print", service_target])
    loaded = pr.returncode == 0
    return {
        "label": cfg.service.label,
        "plist_path": str(target),
        "installed": installed,
        "loaded": loaded,
        "launchctl_print": pr.stdout if loaded else (pr.stderr or pr.stdout),
    }
