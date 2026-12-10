"""Unit tests using sanitized real macOS command output fixtures."""

from __future__ import annotations

import platform
import re
from pathlib import Path
from typing import Any

import psutil
import pytest

from sentinel.collectors.battery_temp import (
    BatteryTempCollector,
    parse_pmset_batt,
    parse_pmset_therm,
)
from sentinel.collectors.disk import compute_disk_totals, normalize_mounts

MACOS_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "macos"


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


def test_apfs_df_fixture_primary_exclude_swap_and_dedup() -> None:
    raw_df = (MACOS_FIXTURES / "df_k_apfs.txt").read_text(encoding="utf-8")
    raw_mounts = _parse_df_k(raw_df)

    # Simulate $HOME inside /System/Volumes/Data
    normalized = normalize_mounts(
        raw_mounts,
        home_path=Path("/System/Volumes/Data/Users/devuser"),
        home_dev=-1,
    )
    mountpoints = [m["mountpoint"] for m in normalized]

    # Excluded system volumes must be hidden
    for hidden in ("Preboot", "Update", "xarts", "iSCPreboot", "Hardware", "Recovery"):
        assert f"/System/Volumes/{hidden}" not in mountpoints

    # Primary mount is /System/Volumes/Data and appears first
    assert normalized[0]["mountpoint"] == "/System/Volumes/Data"
    assert normalized[0]["primary"] is True
    assert "free_bytes" in normalized[0] and normalized[0]["free_bytes"] > 0

    # /System/Volumes/VM is kept and labeled as swap
    vm_mounts = [m for m in normalized if m["mountpoint"] == "/System/Volumes/VM"]
    assert len(vm_mounts) == 1
    assert vm_mounts[0]["label"] == "swap"
    assert vm_mounts[0]["role"] == "swap"

    # APFS container deduplication: /, /System/Volumes/VM, /System/Volumes/Data share /dev/disk3
    # Note: /dev/disk3s1s1 is a snapshot/root; container key groups disk3s6 & disk3s5 as /dev/disk3
    totals = compute_disk_totals(normalized)
    assert totals["total_bytes"] < sum(m["total_bytes"] for m in normalized)


def test_pmset_batt_and_therm_fixtures() -> None:
    batt_text = (MACOS_FIXTURES / "pmset_batt.txt").read_text(encoding="utf-8")
    batt = parse_pmset_batt(batt_text)
    assert batt["available"] is True
    assert batt["percent"] == 7.0
    assert batt["power_plugged"] is True

    therm_text = (MACOS_FIXTURES / "pmset_therm_err.txt").read_text(encoding="utf-8")
    therm = parse_pmset_therm(therm_text)
    assert therm["available"] is False
    assert "Apple Silicon" in therm["reason"]


def test_battery_temp_collector_apple_silicon_thermal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(platform, "system", lambda: "Darwin")
    monkeypatch.delattr(psutil, "sensors_temperatures", raising=False)
    res = BatteryTempCollector().collect()
    assert res.ok is True
    assert res.data["thermal"]["available"] is False
    assert res.data["thermal"]["reason"] == "not exposed on Apple Silicon without sudo"


def test_lsof_route_memory_pressure_vm_stat_fixtures() -> None:
    lsof_text = (MACOS_FIXTURES / "lsof_listen.txt").read_text(encoding="utf-8")
    ports = re.findall(r"TCP \*:(\d+) \(LISTEN\)", lsof_text)
    assert ports == ["51015", "51015", "7000", "7000"]

    route_text = (MACOS_FIXTURES / "route_default.txt").read_text(encoding="utf-8")
    gw_match = re.search(r"gateway:\s*(\S+)", route_text)
    assert gw_match is not None and gw_match.group(1) == "192.168.1.200"

    mp_text = (MACOS_FIXTURES / "memory_pressure.txt").read_text(encoding="utf-8")
    free_match = re.search(r"System-wide memory free percentage:\s*(\d+)%", mp_text)
    assert free_match is not None and int(free_match.group(1)) == 39

    vm_text = (MACOS_FIXTURES / "vm_stat.txt").read_text(encoding="utf-8")
    page_size = re.search(r"page size of (\d+) bytes", vm_text)
    assert page_size is not None and int(page_size.group(1)) == 16384
