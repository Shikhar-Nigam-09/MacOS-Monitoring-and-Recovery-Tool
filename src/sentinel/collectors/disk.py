"""Disk usage and I/O counters collector with APFS awareness."""

from __future__ import annotations

import os
import platform
import plistlib
import re
import subprocess
import time
from pathlib import Path
from typing import Any

import psutil

from sentinel.collectors.base import Collector, CollectorResult

_PSEUDO_FS_TYPES = frozenset(
    {
        "autofs",
        "binfmt_misc",
        "bpf",
        "cgroup",
        "cgroup2",
        "configfs",
        "debugfs",
        "devfs",
        "devpts",
        "devtmpfs",
        "efivarfs",
        "fdescfs",
        "fusectl",
        "hugetlbfs",
        "mqueue",
        "nullfs",
        "overlay",
        "proc",
        "pstore",
        "rpc_pipefs",
        "securityfs",
        "selinuxfs",
        "squashfs",
        "sysfs",
        "tmpfs",
        "tracefs",
    }
)

DEFAULT_EXCLUDE_VOLUMES: tuple[str, ...] = (
    "Preboot",
    "Update",
    "xarts",
    "iSCPreboot",
    "Hardware",
    "Recovery",
)

_APFS_SLICE_RE = re.compile(r"^(/dev/disk\d+)(?:s\d+)+$")


def _apfs_container_key(device: str, mountpoint: str) -> str:
    """Return the shared APFS container key (e.g. /dev/disk3) or device/mountpoint."""
    match = _APFS_SLICE_RE.match(device)
    if match:
        return match.group(1)
    return device or mountpoint


def parse_hdiutil_plist(plist_bytes: bytes) -> tuple[set[str], set[str]]:
    """Parse `hdiutil info -plist` into (device_entries, mount_points) for mounted disk images."""
    try:
        data = plistlib.loads(plist_bytes)
    except plistlib.InvalidFileException:
        return set(), set()

    devices: set[str] = set()
    mountpoints: set[str] = set()
    for img in data.get("images") or []:
        for entity in img.get("system-entities") or []:
            dev = entity.get("dev-entry")
            mp = entity.get("mount-point")
            if dev:
                devices.add(str(dev))
            if mp:
                mountpoints.add(str(mp))
    return devices, mountpoints


def _darwin_disk_images() -> tuple[set[str], set[str]]:
    """Return mounted disk image devices and mountpoints on macOS."""
    if platform.system() != "Darwin":
        return set(), set()
    try:
        proc = subprocess.run(
            ["hdiutil", "info", "-plist"],
            capture_output=True,
            timeout=2,
            check=False,
            shell=False,
        )
        if proc.returncode != 0 or not proc.stdout:
            return set(), set()
        return parse_hdiutil_plist(proc.stdout)
    except (OSError, subprocess.TimeoutExpired):
        return set(), set()


_DISK_INFO_CACHE: dict[tuple[str, str], tuple[float, str | None, bool]] = {}


def _darwin_disk_info(mountpoint: str, device: str = "") -> tuple[str | None, bool]:
    """Query diskutil info -plist for (container_id, is_virtual) on macOS with 300s cache."""
    if platform.system() != "Darwin":
        return None, False
    now_mono = time.monotonic()
    cache_key = (device, mountpoint)
    cached = _DISK_INFO_CACHE.get(cache_key)
    if cached is not None and (now_mono - cached[0]) < 300.0:
        return cached[1], cached[2]
    try:
        proc = subprocess.run(
            ["diskutil", "info", "-plist", mountpoint],
            capture_output=True,
            timeout=2,
            check=False,
            shell=False,
        )
        if proc.returncode != 0 or not proc.stdout:
            return None, False
        info = plistlib.loads(proc.stdout)
        ref = info.get("APFSContainerReference") or info.get("ParentWholeDisk")
        is_virtual = info.get("VirtualOrPhysical") == "Virtual"
        cid = str(ref) if ref else None
        _DISK_INFO_CACHE[cache_key] = (now_mono, cid, is_virtual)
        return cid, is_virtual
    except (OSError, subprocess.TimeoutExpired, plistlib.InvalidFileException):
        return None, False


def _is_excluded_mount(mountpoint: str, exclude_volumes: set[str]) -> bool:
    """Return True if mountpoint matches a configured excluded system volume."""
    if mountpoint in exclude_volumes:
        return True
    prefix = "/System/Volumes/"
    if mountpoint.startswith(prefix):
        rest = mountpoint[len(prefix) :]
        top_segment = rest.split("/", 1)[0]
        if top_segment in exclude_volumes:
            return True
    return False


def _pick_primary_mountpoint(
    mounts: list[dict[str, Any]],
    home_path: Path | None = None,
    home_dev: int | None = None,
) -> str | None:
    """Determine which mountpoint contains $HOME."""
    if not mounts:
        return None

    target_home = (home_path or Path.home()).resolve()
    if home_dev is None:
        try:
            home_dev = os.stat(target_home).st_dev
        except OSError:
            home_dev = None

    if home_dev is not None:
        dev_matches: list[str] = []
        for m in mounts:
            if m.get("role") == "swap":
                continue
            try:
                if os.stat(m["mountpoint"]).st_dev == home_dev:
                    dev_matches.append(str(m["mountpoint"]))
            except OSError:
                continue
        if dev_matches:
            # On macOS APFS firmlinks, / and /System/Volumes/Data share st_dev;
            # prefer /System/Volumes/Data when it backs $HOME.
            rel_home = str(target_home).lstrip("/")
            for mp in dev_matches:
                if mp != "/" and (Path(mp) / rel_home).exists():
                    return mp
            return dev_matches[0]

    home_str = str(target_home)
    best_mp: str | None = None
    best_len = -1
    for m in mounts:
        if m.get("role") == "swap":
            continue
        mp = str(m["mountpoint"])
        if (home_str == mp or home_str.startswith(mp.rstrip("/") + "/")) and len(mp) > best_len:
            best_mp = mp
            best_len = len(mp)
    return best_mp


def compute_disk_totals(mounts: list[dict[str, Any]]) -> dict[str, int]:
    """Compute deduplicated total/used/free bytes across APFS/physical containers."""
    containers: dict[str, dict[str, int]] = {}
    for m in mounts:
        raw_cid = m.get("container_id")
        key = (
            str(raw_cid)
            if raw_cid
            else _apfs_container_key(str(m.get("device", "")), str(m.get("mountpoint", "")))
        )
        total_b = int(m.get("total_bytes") or 0)
        used_b = int(m.get("used_bytes") or 0)
        free_b = int(m.get("free_bytes") or 0)
        if key not in containers:
            containers[key] = {"total_bytes": total_b, "used_bytes": used_b, "free_bytes": free_b}
        else:
            containers[key]["total_bytes"] = max(containers[key]["total_bytes"], total_b)
            containers[key]["used_bytes"] += used_b
            containers[key]["free_bytes"] = min(containers[key]["free_bytes"], free_b)

    for c in containers.values():
        c["used_bytes"] = min(c["used_bytes"], c["total_bytes"])

    return {
        "total_bytes": sum(c["total_bytes"] for c in containers.values()),
        "used_bytes": sum(c["used_bytes"] for c in containers.values()),
        "free_bytes": sum(c["free_bytes"] for c in containers.values()),
        "container_count": len(containers),
    }


def normalize_mounts(
    raw_mounts: list[dict[str, Any]],
    exclude_volumes: list[str] | None = None,
    home_path: Path | None = None,
    home_dev: int | None = None,
) -> list[dict[str, Any]]:
    """Filter excluded system volumes, label VM swap, mark primary, and sort primary first."""
    excluded = set(DEFAULT_EXCLUDE_VOLUMES if exclude_volumes is None else exclude_volumes)
    kept: list[dict[str, Any]] = []

    for m in raw_mounts:
        mp = str(m["mountpoint"])
        if _is_excluded_mount(mp, excluded):
            continue
        entry = dict(m)
        if mp == "/System/Volumes/VM":
            entry["role"] = "swap"
            entry["label"] = "swap"
        else:
            entry["role"] = "volume"
            entry["label"] = None
        entry["primary"] = False
        kept.append(entry)

    primary_mp = _pick_primary_mountpoint(kept, home_path=home_path, home_dev=home_dev)
    for entry in kept:
        if primary_mp is not None and entry["mountpoint"] == primary_mp:
            entry["primary"] = True
            entry["role"] = "primary"

    kept.sort(key=lambda e: (not e["primary"], e["role"] == "swap", str(e["mountpoint"])))
    return kept


class DiskCollector(Collector):
    """Collect filesystem usage per mount (excluding pseudo/system volumes) and disk I/O."""

    name = "disk"
    default_interval = 30

    def __init__(
        self,
        interval_seconds: int | None = None,
        timeout_seconds: int = 5,
        exclude_volumes: list[str] | None = None,
        include_disk_images: bool = False,
    ) -> None:
        super().__init__(interval_seconds=interval_seconds, timeout_seconds=timeout_seconds)
        self.exclude_volumes = exclude_volumes
        self.include_disk_images = include_disk_images

    def collect(self) -> CollectorResult:
        start = time.monotonic()
        raw_mounts: list[dict[str, Any]] = []
        seen_mounts: set[str] = set()
        img_devices, img_mounts = (
            (set(), set()) if self.include_disk_images else _darwin_disk_images()
        )

        for part in psutil.disk_partitions(all=False):
            if part.fstype.lower() in _PSEUDO_FS_TYPES:
                continue
            if part.mountpoint in seen_mounts:
                continue
            seen_mounts.add(part.mountpoint)

            if not self.include_disk_images and (
                part.device in img_devices or part.mountpoint in img_mounts
            ):
                continue

            cid, is_virtual = _darwin_disk_info(part.mountpoint, part.device)
            if not self.include_disk_images and is_virtual:
                continue

            try:
                usage = psutil.disk_usage(part.mountpoint)
            except (PermissionError, OSError):
                continue

            raw_mounts.append(
                {
                    "device": part.device,
                    "mountpoint": part.mountpoint,
                    "fstype": part.fstype,
                    "container_id": cid or _apfs_container_key(part.device, part.mountpoint),
                    "total_bytes": usage.total,
                    "used_bytes": usage.used,
                    "free_bytes": usage.free,
                    "percent": round(usage.percent, 2),
                }
            )

        mounts = normalize_mounts(raw_mounts, exclude_volumes=self.exclude_volumes)
        totals = compute_disk_totals(mounts)

        io_data: dict[str, int] | None = None
        try:
            io = psutil.disk_io_counters()
            if io is not None:
                io_data = {
                    "read_count": io.read_count,
                    "write_count": io.write_count,
                    "read_bytes": io.read_bytes,
                    "write_bytes": io.write_bytes,
                }
        except (OSError, RuntimeError):
            io_data = None

        elapsed_ms = max(0, int((time.monotonic() - start) * 1000))
        return CollectorResult(
            name=self.name,
            ts=time.time(),
            ok=True,
            duration_ms=elapsed_ms,
            data={"mounts": mounts, "totals": totals, "io_counters": io_data},
            error=None,
        )
