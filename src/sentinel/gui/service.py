"""macOS LaunchAgent management for the Sentinel menu bar app (com.sentinel.menubar)."""

from __future__ import annotations

import os
import plistlib
import subprocess
import sys
from pathlib import Path
from typing import Any

from sentinel.config import SentinelConfig

MENUBAR_LABEL = "com.sentinel.menubar"


def menubar_plist_path(launch_agents_dir: Path | None = None) -> Path:
    """Return the LaunchAgent plist path for the menu bar app."""
    base = (
        launch_agents_dir
        if launch_agents_dir is not None
        else Path("~/Library/LaunchAgents").expanduser()
    )
    return base / f"{MENUBAR_LABEL}.plist"


def build_menubar_plist(cfg: SentinelConfig, config_path: Path | None = None) -> bytes:
    """Generate a LaunchAgent plist for com.sentinel.menubar (RunAtLoad, KeepAlive on crash)."""
    log_dir = cfg.resolved_log_dir
    program_args = [sys.executable, "-m", "sentinel.gui.menubar"]
    if config_path is not None:
        program_args.extend(["--config", str(config_path.resolve())])

    plist_obj: dict[str, Any] = {
        "Label": MENUBAR_LABEL,
        "ProgramArguments": program_args,
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "ThrottleInterval": 30,
        "WorkingDirectory": str(Path.cwd()),
        "StandardOutPath": str(log_dir / "menubar.stdout.log"),
        "StandardErrorPath": str(log_dir / "menubar.stderr.log"),
    }
    return plistlib.dumps(plist_obj, fmt=plistlib.FMT_XML)


def _gui_domain() -> str:
    return f"gui/{os.getuid()}"


def _run_launchctl(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["launchctl", *args], capture_output=True, text=True, check=False, shell=False)


def install_menubar_service(
    cfg: SentinelConfig,
    config_path: Path | None = None,
    launch_agents_dir: Path | None = None,
) -> Path:
    """Install and bootstrap the com.sentinel.menubar LaunchAgent."""
    cfg.resolved_log_dir.mkdir(parents=True, exist_ok=True)
    target = menubar_plist_path(launch_agents_dir)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(build_menubar_plist(cfg, config_path=config_path))
    os.chmod(target, 0o644)

    domain = _gui_domain()
    service_target = f"{domain}/{MENUBAR_LABEL}"
    _run_launchctl(["bootout", service_target])
    res = _run_launchctl(["bootstrap", domain, str(target)])
    if res.returncode != 0:
        raise RuntimeError(f"launchctl bootstrap failed: {res.stderr.strip() or res.stdout.strip()}")
    _run_launchctl(["kickstart", "-k", service_target])
    return target


def uninstall_menubar_service(launch_agents_dir: Path | None = None) -> tuple[Path, bool]:
    """Bootout and remove the com.sentinel.menubar LaunchAgent."""
    target = menubar_plist_path(launch_agents_dir)
    _run_launchctl(["bootout", f"{_gui_domain()}/{MENUBAR_LABEL}"])
    existed = target.exists()
    if existed:
        target.unlink()
    return target, existed


def get_menubar_service_status(launch_agents_dir: Path | None = None) -> dict[str, Any]:
    """Return install/load status for com.sentinel.menubar."""
    target = menubar_plist_path(launch_agents_dir)
    pr = _run_launchctl(["print", f"{_gui_domain()}/{MENUBAR_LABEL}"])
    return {
        "label": MENUBAR_LABEL,
        "installed": target.exists(),
        "loaded": pr.returncode == 0,
        "plist_path": str(target),
        "launchctl_print": pr.stdout.strip() or pr.stderr.strip(),
    }
