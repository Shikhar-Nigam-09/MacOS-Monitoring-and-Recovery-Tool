"""CPU, load average, RAM, swap I/O, and macOS memory pressure collector."""

from __future__ import annotations

import os
import platform
import re
import subprocess
import time
from typing import Any

import psutil

from sentinel.collectors.base import Collector, CollectorResult

_MP_FREE_RE = re.compile(r"System-wide memory free percentage:\s*(\d+)%", re.IGNORECASE)
_VM_PAGE_SIZE_RE = re.compile(r"page size of (\d+) bytes", re.IGNORECASE)


def _classify_free_pct(free_pct: float) -> str:
    if free_pct >= 25.0:
        return "normal"
    if free_pct >= 10.0:
        return "warn"
    return "critical"


def parse_memory_pressure(output: str) -> str | None:
    """Parse `memory_pressure` output into normal | warn | critical."""
    match = _MP_FREE_RE.search(output)
    if match:
        return _classify_free_pct(float(match.group(1)))
    lower = output.lower()
    if "critical" in lower:
        return "critical"
    if "warn" in lower:
        return "warn"
    if "normal" in lower:
        return "normal"
    return None


def parse_vm_stat_pressure(output: str) -> str | None:
    """Estimate memory pressure level from `vm_stat` page counts."""
    counts: dict[str, int] = {}
    for line in output.splitlines():
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        val_clean = val.strip().rstrip(".")
        if val_clean.isdigit():
            counts[key.strip().lower()] = int(val_clean)

    free_pages = counts.get("pages free", 0) + counts.get("pages speculative", 0)
    inactive_pages = counts.get("pages inactive", 0)
    active_pages = counts.get("pages active", 0)
    wired_pages = counts.get("pages wired down", 0)
    total_pages = free_pages + inactive_pages + active_pages + wired_pages
    if total_pages <= 0:
        return None
    available_pct = ((free_pages + inactive_pages) / total_pages) * 100.0
    return _classify_free_pct(available_pct)


def parse_vm_stat_swap(output: str) -> dict[str, int] | None:
    """Parse macOS `vm_stat` Swapins/Swapouts into bytes using the reported page size."""
    ps_match = _VM_PAGE_SIZE_RE.search(output)
    page_size = int(ps_match.group(1)) if ps_match else 16384

    swapins: int | None = None
    swapouts: int | None = None
    for line in output.splitlines():
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        val_clean = val.strip().rstrip(".")
        if not val_clean.isdigit():
            continue
        k = key.strip().lower()
        if k == "swapins":
            swapins = int(val_clean) * page_size
        elif k == "swapouts":
            swapouts = int(val_clean) * page_size

    if swapins is None and swapouts is None:
        return None
    return {
        "swapins_bytes": swapins or 0,
        "swapouts_bytes": swapouts or 0,
    }


def _run_vm_stat() -> str | None:
    try:
        proc = subprocess.run(
            ["vm_stat"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
            shell=False,
        )
        if proc.returncode == 0 and proc.stdout:
            return proc.stdout
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


_MP_CACHE: tuple[float, str | None] = (0.0, None)


def _get_darwin_pressure_and_swap() -> tuple[str | None, dict[str, int] | None]:
    """Query macOS vm_stat and cached memory_pressure (15s TTL) to reduce subprocess overhead."""
    global _MP_CACHE
    vm_out = _run_vm_stat()
    swap_io = parse_vm_stat_swap(vm_out) if vm_out else None

    now_mono = time.monotonic()
    cached_ts, cached_level = _MP_CACHE
    if cached_level is not None and (now_mono - cached_ts) < 15.0:
        return cached_level, swap_io

    pressure: str | None = None
    try:
        proc = subprocess.run(
            ["memory_pressure"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
            shell=False,
        )
        if proc.returncode == 0 and proc.stdout:
            pressure = parse_memory_pressure(proc.stdout)
    except (OSError, subprocess.TimeoutExpired):
        pass

    if pressure is None and vm_out:
        pressure = parse_vm_stat_pressure(vm_out)

    if pressure is not None:
        _MP_CACHE = (now_mono, pressure)
    return pressure, swap_io


class CpuMemCollector(Collector):
    """Collect CPU utilization, load averages, RAM, swap I/O, and memory pressure."""

    name = "cpu_mem"
    default_interval = 5

    def __init__(
        self,
        interval_seconds: int | None = None,
        timeout_seconds: int = 5,
        sample_interval: float = 0.1,
    ) -> None:
        super().__init__(interval_seconds=interval_seconds, timeout_seconds=timeout_seconds)
        self.sample_interval = sample_interval
        self._cpu_primed = False

    def collect(self) -> CollectorResult:
        start = time.monotonic()
        iv = None if self._cpu_primed else self.sample_interval
        per_core = psutil.cpu_percent(interval=iv, percpu=True)
        self._cpu_primed = True
        cpu_total = round(sum(per_core) / len(per_core), 2) if per_core else 0.0

        load_avg: dict[str, float] | None = None
        if hasattr(os, "getloadavg"):
            try:
                l1, l5, l15 = os.getloadavg()
                load_avg = {"1m": round(l1, 2), "5m": round(l5, 2), "15m": round(l15, 2)}
            except OSError:
                load_avg = None

        vm = psutil.virtual_memory()
        sw = psutil.swap_memory()
        if platform.system() == "Darwin":
            pressure_level, darwin_swap = _get_darwin_pressure_and_swap()
        else:
            pressure_level, darwin_swap = None, None

        swap_dict: dict[str, Any] = {
            "total_bytes": sw.total,
            "used_bytes": sw.used,
            "free_bytes": sw.free,
            "percent": round(sw.percent, 2),
            "pageins_bytes": sw.sin,
            "pageouts_bytes": sw.sout,
            "swapins_bytes": darwin_swap["swapins_bytes"] if darwin_swap else None,
            "swapouts_bytes": darwin_swap["swapouts_bytes"] if darwin_swap else None,
        }

        data: dict[str, Any] = {
            "cpu_percent_total": cpu_total,
            "cpu_percent_per_core": [round(x, 2) for x in per_core],
            "cpu_count_logical": psutil.cpu_count(logical=True) or len(per_core),
            "load_avg": load_avg,
            "pressure_level": pressure_level,
            "ram": {
                "total_bytes": vm.total,
                "available_bytes": vm.available,
                "used_bytes": vm.used,
                "percent": round(vm.percent, 2),
            },
            "swap": swap_dict,
        }
        elapsed_ms = max(0, int((time.monotonic() - start) * 1000))
        return CollectorResult(
            name=self.name,
            ts=time.time(),
            ok=True,
            duration_ms=elapsed_ms,
            data=data,
            error=None,
        )
