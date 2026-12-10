"""Tests for Milestone P1.2 items: APFS totals, lsof ports, journal_tail, processes warmup, cpu_mem pressure, Bash 3.2."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

from sentinel.collectors.cpu_mem import (
    CpuMemCollector,
    parse_memory_pressure,
    parse_vm_stat_pressure,
    parse_vm_stat_swap,
)
from sentinel.collectors.disk import compute_disk_totals, normalize_mounts, parse_hdiutil_plist
from sentinel.collectors.processes import ProcessesCollector
from sentinel.collectors.shell_runner import run_shell_collector

REPO_ROOT = Path(__file__).resolve().parents[2]
COLLECTORS_DIR = REPO_ROOT / "collectors"
MACOS_FIXTURES = REPO_ROOT / "tests" / "fixtures" / "macos"


def _parse_df_k(text: str) -> list[dict[str, Any]]:
    mounts: list[dict[str, Any]] = []
    for line in text.strip().splitlines()[1:]:
        parts = line.split(None, 5)
        if len(parts) < 6:
            continue
        dev, blocks_k, used_k, avail_k, cap, mp = parts
        mounts.append(
            {
                "device": dev,
                "mountpoint": mp,
                "fstype": "apfs",
                "total_bytes": int(blocks_k) * 1024,
                "used_bytes": int(used_k) * 1024,
                "free_bytes": int(avail_k) * 1024,
                "percent": float(cap.rstrip("%")),
            }
        )
    return mounts


def test_disk_totals_never_exceed_physical_apfs_container() -> None:
    raw_df = (MACOS_FIXTURES / "df_k_apfs.txt").read_text(encoding="utf-8")
    raw_mounts = _parse_df_k(raw_df)
    normalized = normalize_mounts(
        raw_mounts,
        home_path=Path("/System/Volumes/Data/Users/devuser"),
        home_dev=-1,
    )
    totals = compute_disk_totals(normalized)
    physical_disk3_bytes = 482797652 * 1024
    assert totals["container_count"] == 1
    assert totals["total_bytes"] == physical_disk3_bytes
    assert totals["used_bytes"] <= totals["total_bytes"]
    assert totals["free_bytes"] == 14445676 * 1024


def test_ports_sh_with_fake_lsof_on_path(tmp_path: Path) -> None:
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    lsof_script = fake_bin / "lsof"
    fixture = (MACOS_FIXTURES / "lsof_listen.txt").read_text(encoding="utf-8")

    # 1. Success with real sanitized lsof output
    lsof_script.write_text(f"#!/bin/sh\ncat <<'EOF'\n{fixture}EOF\n", encoding="utf-8")
    lsof_script.chmod(0o755)
    env = {"PATH": f"{fake_bin}:{os.environ.get('PATH', '')}"}
    res = run_shell_collector("ports", COLLECTORS_DIR / "ports.sh", env_overrides=env)
    assert res.ok is True
    assert res.data["limited_visibility"] is True
    assert res.data["listening"] == [
        {"port": 51015, "pid": 581, "proc": "rapportd"},
        {"port": 7000, "pid": 651, "proc": "ControlCe"},
    ]

    # 2. Empty (header only)
    lsof_script.write_text("#!/bin/sh\necho 'COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME'\n", encoding="utf-8")
    res_empty = run_shell_collector("ports", COLLECTORS_DIR / "ports.sh", env_overrides=env)
    assert res_empty.ok is True
    assert res_empty.data["listening"] == []

    # 3. Permission denied
    lsof_script.write_text("#!/bin/sh\necho 'lsof: Operation not permitted' >&2\nexit 1\n", encoding="utf-8")
    res_perm = run_shell_collector("ports", COLLECTORS_DIR / "ports.sh", env_overrides=env)
    assert res_perm.ok is False
    assert "Operation not permitted" in (res_perm.error or "")

    # 4. Missing lsof on PATH
    res_missing = run_shell_collector(
        "ports", COLLECTORS_DIR / "ports.sh", env_overrides={"PATH": "/bin"}
    )
    assert res_missing.ok is False
    assert "lsof command not found" in (res_missing.error or "")


def test_processes_daemon_warmup_and_one_shot() -> None:
    daemon_proc = ProcessesCollector(top_n=5, one_shot=False)
    first = daemon_proc.collect()
    assert first.ok is True
    assert first.data["warming_up"] is True
    assert first.data["top_by_cpu"] == []
    assert len(first.data["top_by_rss"]) <= 5

    second = daemon_proc.collect()
    assert second.ok is True
    assert second.data["warming_up"] is False
    assert len(second.data["top_by_cpu"]) <= 5

    one_shot_proc = ProcessesCollector(top_n=5, one_shot=True, warmup_sleep=0.05)
    snap = one_shot_proc.collect()
    assert snap.ok is True
    assert snap.data["warming_up"] is False
    assert len(snap.data["top_by_cpu"]) <= 5


def test_cpu_mem_pressure_and_swap_counters() -> None:
    mp_text = (MACOS_FIXTURES / "memory_pressure.txt").read_text(encoding="utf-8")
    assert parse_memory_pressure(mp_text) == "normal"
    assert parse_memory_pressure("System-wide memory free percentage: 15%") == "warn"
    assert parse_memory_pressure("System-wide memory free percentage: 5%") == "critical"

    vm_text = (MACOS_FIXTURES / "vm_stat.txt").read_text(encoding="utf-8")
    assert parse_vm_stat_pressure(vm_text) == "normal"

    res = CpuMemCollector(sample_interval=0.05).collect()
    assert res.ok is True
    assert "available_bytes" in res.data["ram"]
    assert "pageins_bytes" in res.data["swap"]
    assert "pageouts_bytes" in res.data["swap"]
    assert "swapins_bytes" in res.data["swap"]
    assert "swapouts_bytes" in res.data["swap"]
    assert "pressure_level" in res.data

    swap_io = parse_vm_stat_swap(vm_text)
    assert swap_io is not None
    assert swap_io["swapins_bytes"] == 13112018 * 16384
    assert swap_io["swapouts_bytes"] == 16567910 * 16384


def test_parse_hdiutil_plist_excludes_disk_images() -> None:
    sample_plist = b"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>images</key>
  <array>
    <dict>
      <key>image-path</key><string>/Users/dev/Downloads/App.dmg</string>
      <key>system-entities</key>
      <array>
        <dict>
          <key>dev-entry</key><string>/dev/disk4s2</string>
          <key>mount-point</key><string>/Volumes/AppInstaller</string>
        </dict>
      </array>
    </dict>
  </array>
</dict>
</plist>"""
    devices, mps = parse_hdiutil_plist(sample_plist)
    assert "/dev/disk4s2" in devices
    assert "/Volumes/AppInstaller" in mps


def test_all_bash_collectors_run_under_system_bash() -> None:
    for script in sorted(COLLECTORS_DIR.glob("*.sh")):
        proc = subprocess.run(
            ["/bin/bash", str(script)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            shell=False,
        )
        assert proc.returncode == 0, f"{script.name} failed under /bin/bash: {proc.stderr}"
        parsed = json.loads(proc.stdout)
        assert isinstance(parsed, dict)
