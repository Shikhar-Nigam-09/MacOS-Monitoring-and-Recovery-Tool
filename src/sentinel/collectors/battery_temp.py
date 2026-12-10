"""Battery and thermal sensor collector using psutil with Apple Silicon handling."""

from __future__ import annotations

import platform
import re
import time
from typing import Any

import psutil

from sentinel.collectors.base import Collector, CollectorResult

_PMSET_PCT_RE = re.compile(r"(\d+)%")


def parse_pmset_batt(output: str) -> dict[str, Any]:
    """Parse `pmset -g batt` output into a structured battery dict."""
    text = output.strip()
    if not text:
        return {"available": False, "reason": "Empty pmset battery output"}
    plugged = "AC Power" in text or "charging" in text.lower()
    pct_match = _PMSET_PCT_RE.search(text)
    if pct_match:
        return {
            "available": True,
            "percent": float(pct_match.group(1)),
            "power_plugged": plugged,
            "secs_left": None,
        }
    return {
        "available": False,
        "power_plugged": plugged,
        "reason": text.splitlines()[0],
    }


def parse_pmset_therm(output: str) -> dict[str, Any]:
    """Parse `pmset -g therm` output, handling Apple Silicon error messages gracefully."""
    text = output.strip()
    lower = text.lower()
    if not text or "failed to get thermal" in lower or "no cpu power status" in lower:
        return {
            "available": False,
            "reason": "not exposed on Apple Silicon without sudo",
        }
    return {"available": True, "raw": text}


class BatteryTempCollector(Collector):
    """Collect battery status and thermal/temperature sensors, degrading gracefully."""

    name = "battery_temp"
    default_interval = 30

    def collect(self) -> CollectorResult:
        start = time.monotonic()

        battery_data: dict[str, Any]
        try:
            batt = psutil.sensors_battery() if hasattr(psutil, "sensors_battery") else None
            if batt is not None:
                secs_left = None if batt.secsleft in (-1, -2) else int(batt.secsleft)
                battery_data = {
                    "available": True,
                    "percent": round(float(batt.percent), 2),
                    "power_plugged": batt.power_plugged,
                    "secs_left": secs_left,
                }
            else:
                battery_data = {
                    "available": False,
                    "reason": "No battery sensor available",
                }
        except Exception as exc:  # noqa: BLE001
            battery_data = {
                "available": False,
                "reason": f"Battery sensor unavailable: {exc}",
            }

        temp_data: dict[str, Any]
        if hasattr(psutil, "sensors_temperatures"):
            try:
                raw_temps = psutil.sensors_temperatures() or {}
                if raw_temps:
                    sensors: dict[str, list[dict[str, Any]]] = {}
                    for chip, entries in raw_temps.items():
                        sensors[chip] = [
                            {
                                "label": entry.label or chip,
                                "current_c": round(float(entry.current), 2),
                                "high_c": (
                                    round(float(entry.high), 2)
                                    if entry.high is not None
                                    else None
                                ),
                                "critical_c": (
                                    round(float(entry.critical), 2)
                                    if entry.critical is not None
                                    else None
                                ),
                            }
                            for entry in entries
                        ]
                    temp_data = {"available": True, "sensors": sensors}
                else:
                    temp_data = {
                        "available": False,
                        "reason": "No temperature sensors reported",
                    }
            except Exception as exc:  # noqa: BLE001
                temp_data = {
                    "available": False,
                    "reason": f"Temperature sensors unavailable: {exc}",
                }
        elif platform.system() == "Darwin":
            temp_data = {
                "available": False,
                "reason": "not exposed on Apple Silicon without sudo",
            }
        else:
            temp_data = {
                "available": False,
                "reason": "Temperature sensors not supported on this platform",
            }

        elapsed_ms = max(0, int((time.monotonic() - start) * 1000))
        return CollectorResult(
            name=self.name,
            ts=time.time(),
            ok=True,
            duration_ms=elapsed_ms,
            data={"battery": battery_data, "thermal": temp_data, "temperatures": temp_data},
            error=None,
        )
