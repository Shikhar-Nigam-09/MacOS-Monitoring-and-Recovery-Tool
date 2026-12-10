"""Static detection rules, registry, and configuration-driven rule builder."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

from sentinel.config import RuleConfig, SentinelConfig

Severity = Literal["info", "warning", "critical"]


@dataclass
class Evaluation:
    """Result of evaluating a single rule against a ring-buffer snapshot."""

    rule: str
    triggered: bool
    severity: Severity
    value: float | None
    key: str
    message: str
    details: dict[str, Any] = field(default_factory=dict)
    raw_first_seen_at: float | None = None


class Rule(ABC):
    """Abstract base class for static detection rules."""

    name: str = ""
    required_metrics: tuple[str, ...] = ()

    def __init__(
        self,
        open_consecutive: int | None = None,
        resolve_consecutive: int | None = None,
    ) -> None:
        self.open_consecutive = open_consecutive
        self.resolve_consecutive = resolve_consecutive

    @property
    def thresholds_summary(self) -> dict[str, Any]:
        """Return configured thresholds for display in `sentinel rules list`."""
        return {}

    @abstractmethod
    def evaluate(self, snapshot: dict[str, Any], state: dict[str, Any]) -> Evaluation | None:
        """Evaluate the rule on a snapshot, returning None if required data is absent."""


class DiskLowRule(Rule):
    """Trigger when primary volume free percentage drops below warning/critical thresholds."""

    name = "disk_low"
    required_metrics = ("disk",)

    def __init__(
        self,
        warning_free_pct: float = 10.0,
        critical_free_pct: float = 5.0,
        mountpoint: str | None = None,
        open_consecutive: int | None = None,
        resolve_consecutive: int | None = None,
    ) -> None:
        super().__init__(open_consecutive=open_consecutive, resolve_consecutive=resolve_consecutive)
        self.warning_free_pct = warning_free_pct
        self.critical_free_pct = critical_free_pct
        self.mountpoint = mountpoint

    @property
    def thresholds_summary(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "warning_free_pct": self.warning_free_pct,
            "critical_free_pct": self.critical_free_pct,
        }
        if self.mountpoint:
            out["mountpoint"] = self.mountpoint
        return out

    def evaluate(self, snapshot: dict[str, Any], state: dict[str, Any]) -> Evaluation | None:
        results = snapshot.get("results") or {}
        disk_res = results.get("disk") or {}
        if not disk_res.get("ok"):
            return None
        mounts = (disk_res.get("data") or {}).get("mounts") or []
        if not mounts:
            return None

        if self.mountpoint:
            target = next((m for m in mounts if m.get("mountpoint") == self.mountpoint), None)
            if target is None:
                return None
        else:
            target = next((m for m in mounts if m.get("primary")), None)
            if target is None:
                target = next((m for m in mounts if m.get("role") != "swap"), mounts[0])

        total_b = float(target.get("total_bytes") or 0)
        free_b = float(target.get("free_bytes") or 0)
        if total_b > 0:
            free_pct = round((free_b / total_b) * 100.0, 2)
        else:
            free_pct = round(max(0.0, 100.0 - float(target.get("percent") or 0.0)), 2)

        mp = str(target.get("mountpoint") or "/")
        details = {
            "mountpoint": mp,
            "free_pct": free_pct,
            "free_bytes": int(free_b),
            "total_bytes": int(total_b),
            "warning_free_pct": self.warning_free_pct,
            "critical_free_pct": self.critical_free_pct,
        }

        if free_pct < self.critical_free_pct:
            return Evaluation(
                rule=self.name,
                triggered=True,
                severity="critical",
                value=free_pct,
                key=mp,
                message=(
                    f"Primary volume {mp} free space critical: "
                    f"{free_pct:.2f}% free (< {self.critical_free_pct}%)"
                ),
                details=details,
            )
        if free_pct < self.warning_free_pct:
            return Evaluation(
                rule=self.name,
                triggered=True,
                severity="warning",
                value=free_pct,
                key=mp,
                message=(
                    f"Primary volume {mp} free space low: "
                    f"{free_pct:.2f}% free (< {self.warning_free_pct}%)"
                ),
                details=details,
            )
        return Evaluation(
            rule=self.name,
            triggered=False,
            severity="info",
            value=free_pct,
            key=mp,
            message=f"Primary volume {mp} free space normal: {free_pct:.2f}% free",
            details=details,
        )


class MemoryPressureRule(Rule):
    """Trigger on macOS memory pressure level (warn/critical), never raw RAM%."""

    name = "memory_pressure"
    required_metrics = ("cpu_mem",)

    _DEFAULT_MAP: dict[str, tuple[bool, Severity, float]] = {
        "normal": (False, "info", 0.0),
        "warn": (True, "warning", 1.0),
        "critical": (True, "critical", 2.0),
    }

    def __init__(
        self,
        severity_map: dict[str, str] | None = None,
        open_consecutive: int | None = None,
        resolve_consecutive: int | None = None,
    ) -> None:
        super().__init__(open_consecutive=open_consecutive, resolve_consecutive=resolve_consecutive)
        self.severity_map = severity_map or {}

    @property
    def thresholds_summary(self) -> dict[str, Any]:
        return {"warn": self.severity_map.get("warn", "warning"), "critical": self.severity_map.get("critical", "critical")}

    def evaluate(self, snapshot: dict[str, Any], state: dict[str, Any]) -> Evaluation | None:
        results = snapshot.get("results") or {}
        cm_res = results.get("cpu_mem") or {}
        if not cm_res.get("ok"):
            return None
        data = cm_res.get("data") or {}
        level = data.get("pressure_level")
        if not isinstance(level, str):
            return None

        lvl = level.lower()
        mapped = self._DEFAULT_MAP.get(lvl)
        if mapped is None:
            return None
        triggered, severity, num_val = mapped
        if lvl in self.severity_map and self.severity_map[lvl] in ("info", "warning", "critical"):
            severity = self.severity_map[lvl]  # type: ignore[assignment]
        swap = data.get("swap") or {}
        details = {
            "pressure_level": lvl,
            "swapins_bytes": swap.get("swapins_bytes"),
            "swapouts_bytes": swap.get("swapouts_bytes"),
        }
        return Evaluation(
            rule=self.name,
            triggered=triggered,
            severity=severity,
            value=num_val,
            key="macos_memory_pressure",
            message=f"macOS memory pressure is {lvl}",
            details=details,
        )


class SwapThrashRule(Rule):
    """Trigger on sustained swap-out rate (bytes/s) from vm_stat Swapouts deltas."""

    name = "swap_thrash"
    required_metrics = ("cpu_mem",)

    def __init__(
        self,
        warning_bps: float = 25_000_000.0,
        critical_bps: float = 75_000_000.0,
        open_consecutive: int | None = 3,
        resolve_consecutive: int | None = None,
    ) -> None:
        super().__init__(open_consecutive=open_consecutive, resolve_consecutive=resolve_consecutive)
        self.warning_bps = warning_bps
        self.critical_bps = critical_bps

    @property
    def thresholds_summary(self) -> dict[str, Any]:
        return {"warning_bps": self.warning_bps, "critical_bps": self.critical_bps}

    def evaluate(self, snapshot: dict[str, Any], state: dict[str, Any]) -> Evaluation | None:
        results = snapshot.get("results") or {}
        cm_res = results.get("cpu_mem") or {}
        if not cm_res.get("ok"):
            return None
        data = cm_res.get("data") or {}
        swap = data.get("swap") or {}
        sout = swap.get("swapouts_bytes")
        if sout is None:
            return None

        ts = float(cm_res.get("ts") or snapshot.get("ts") or 0.0)
        cur_sout = int(sout)
        prev_ts = state.get("prev_ts")
        prev_sout = state.get("prev_sout")

        state["prev_ts"] = ts
        state["prev_sout"] = cur_sout

        if prev_ts is None or prev_sout is None:
            return None
        if snapshot.get("sleep_gap"):
            return None

        dt = ts - float(prev_ts)
        if dt <= 0:
            return None
        if dt > 30.0:
            # Skip large collection/sleep gaps without treating as thrash
            return None
        if cur_sout < int(prev_sout):
            # Counter reset (e.g. reboot)
            return None

        rate = round((cur_sout - int(prev_sout)) / dt, 2)
        details = {
            "rate_bps": rate,
            "warning_bps": self.warning_bps,
            "critical_bps": self.critical_bps,
            "pressure_level": data.get("pressure_level"),
        }
        if rate >= self.critical_bps:
            return Evaluation(
                rule=self.name,
                triggered=True,
                severity="critical",
                value=rate,
                key="swapouts_rate",
                message=f"Critical swap-out rate: {rate / (1024*1024):.1f} MB/s",
                details=details,
            )
        if rate >= self.warning_bps:
            return Evaluation(
                rule=self.name,
                triggered=True,
                severity="warning",
                value=rate,
                key="swapouts_rate",
                message=f"High swap-out rate: {rate / (1024*1024):.1f} MB/s",
                details=details,
            )
        return Evaluation(
            rule=self.name,
            triggered=False,
            severity="info",
            value=rate,
            key="swapouts_rate",
            message=f"Swap-out rate normal: {rate / (1024*1024):.2f} MB/s",
            details=details,
        )


class CpuSustainedRule(Rule):
    """Trigger when total CPU stays above warning/critical thresholds for a sustained duration."""

    name = "cpu_sustained"
    required_metrics = ("cpu_mem",)

    def __init__(
        self,
        warning_pct: float = 90.0,
        warning_duration_seconds: float = 60.0,
        critical_pct: float = 98.0,
        critical_duration_seconds: float = 120.0,
        open_consecutive: int | None = 1,
        resolve_consecutive: int | None = None,
    ) -> None:
        super().__init__(open_consecutive=open_consecutive, resolve_consecutive=resolve_consecutive)
        self.warning_pct = warning_pct
        self.warning_duration_seconds = warning_duration_seconds
        self.critical_pct = critical_pct
        self.critical_duration_seconds = critical_duration_seconds

    @property
    def thresholds_summary(self) -> dict[str, Any]:
        return {
            "warning_pct": self.warning_pct,
            "warning_duration_s": self.warning_duration_seconds,
            "critical_pct": self.critical_pct,
            "critical_duration_s": self.critical_duration_seconds,
        }

    def evaluate(self, snapshot: dict[str, Any], state: dict[str, Any]) -> Evaluation | None:
        results = snapshot.get("results") or {}
        cm_res = results.get("cpu_mem") or {}
        if not cm_res.get("ok"):
            return None
        cpu_val = (cm_res.get("data") or {}).get("cpu_percent_total")
        if cpu_val is None:
            return None

        cpu = float(cpu_val)
        ts = float(snapshot.get("ts") or cm_res.get("ts") or 0.0)

        warn_since = state.get("warn_since")
        crit_since = state.get("crit_since")

        if cpu >= self.critical_pct:
            if crit_since is None:
                crit_since = ts
            if warn_since is None:
                warn_since = ts
        elif cpu >= self.warning_pct:
            crit_since = None
            if warn_since is None:
                warn_since = ts
        else:
            crit_since = None
            warn_since = None

        state["warn_since"] = warn_since
        state["crit_since"] = crit_since

        crit_dur = (ts - float(crit_since)) if crit_since is not None else 0.0
        warn_dur = (ts - float(warn_since)) if warn_since is not None else 0.0

        details = {
            "cpu_percent_total": cpu,
            "warning_pct": self.warning_pct,
            "warning_duration_s": round(warn_dur, 1),
            "critical_pct": self.critical_pct,
            "critical_duration_s": round(crit_dur, 1),
        }

        if crit_since is not None and crit_dur >= self.critical_duration_seconds:
            return Evaluation(
                rule=self.name,
                triggered=True,
                severity="critical",
                value=cpu,
                key="cpu_total",
                message=f"CPU sustained >= {self.critical_pct}% for {crit_dur:.0f}s ({cpu:.1f}%)",
                details=details,
                raw_first_seen_at=float(warn_since) if warn_since is not None else float(crit_since),
            )
        if warn_since is not None and warn_dur >= self.warning_duration_seconds:
            return Evaluation(
                rule=self.name,
                triggered=True,
                severity="warning",
                value=cpu,
                key="cpu_total",
                message=f"CPU sustained >= {self.warning_pct}% for {warn_dur:.0f}s ({cpu:.1f}%)",
                details=details,
                raw_first_seen_at=float(warn_since),
            )
        return Evaluation(
            rule=self.name,
            triggered=False,
            severity="info",
            value=cpu,
            key="cpu_total",
            message=f"CPU normal ({cpu:.1f}%)",
            details=details,
        )


class NetworkDownRule(Rule):
    """Layered network failure diagnosis: local network vs ISP/upstream vs DNS."""

    name = "network_down"
    required_metrics = ("network_probe",)

    def __init__(
        self,
        open_consecutive: int | None = 3,
        resolve_consecutive: int | None = 2,
    ) -> None:
        super().__init__(open_consecutive=open_consecutive, resolve_consecutive=resolve_consecutive)

    @property
    def thresholds_summary(self) -> dict[str, Any]:
        return {"consecutive_probes": self.open_consecutive or 3}

    def evaluate(self, snapshot: dict[str, Any], state: dict[str, Any]) -> Evaluation | None:
        results = snapshot.get("results") or {}
        np_res = results.get("network_probe") or {}
        if not np_res.get("ok"):
            return None

        probe_ts = float(np_res.get("ts") or snapshot.get("ts") or 0.0)
        if state.get("last_probe_ts") == probe_ts:
            return None
        state["last_probe_ts"] = probe_ts

        data = np_res.get("data") or {}
        gw = data.get("gateway") or {}
        up = data.get("upstream") or {}
        dns = data.get("dns") or {}

        gw_ok = bool(gw.get("reachable"))
        up_ok = bool(up.get("reachable"))
        dns_ok = bool(dns.get("ok"))

        details = {"gateway": gw, "upstream": up, "dns": dns}

        if not gw_ok:
            layer = "local network (Wi-Fi/router)"
            return Evaluation(
                rule=self.name,
                triggered=True,
                severity="critical",
                value=1.0,
                key=layer,
                message=f"Network down at {layer}: gateway unreachable",
                details={**details, "layer": layer},
            )
        if not up_ok:
            layer = "ISP/upstream"
            return Evaluation(
                rule=self.name,
                triggered=True,
                severity="critical",
                value=2.0,
                key=layer,
                message=f"Network down at {layer}: gateway ok, upstream unreachable",
                details={**details, "layer": layer},
            )
        if not dns_ok:
            layer = "DNS"
            return Evaluation(
                rule=self.name,
                triggered=True,
                severity="warning",
                value=3.0,
                key=layer,
                message=f"Network degraded at {layer}: gateway & upstream ok, DNS failing",
                details={**details, "layer": layer},
            )

        last_layer = str(state.get("last_bad_layer") or "network")
        return Evaluation(
            rule=self.name,
            triggered=False,
            severity="info",
            value=0.0,
            key=last_layer,
            message="Network healthy (gateway, upstream, DNS ok)",
            details=details,
        )


class CollectorDownRule(Rule):
    """Trigger when a collector returns ok=False for >= N consecutive ticks."""

    name = "collector_down"
    required_metrics = ()

    def __init__(
        self,
        consecutive_ticks: int = 5,
        open_consecutive: int | None = 1,
        resolve_consecutive: int | None = 1,
    ) -> None:
        super().__init__(open_consecutive=open_consecutive, resolve_consecutive=resolve_consecutive)
        self.consecutive_ticks = max(1, consecutive_ticks)

    @property
    def thresholds_summary(self) -> dict[str, Any]:
        return {"consecutive_ticks": self.consecutive_ticks}

    def evaluate(self, snapshot: dict[str, Any], state: dict[str, Any]) -> Evaluation | None:
        # Note: RuleEngine evaluates 1 Evaluation per rule per snapshot;
        # we track each collector in state and return the highest-priority failing/recovering one,
        # OR use evaluate_multi if multiple collectors fail. Here we pick the worst failing collector
        # or first recovering collector.
        results = snapshot.get("results") or {}
        counts: dict[str, int] = state.setdefault("fail_counts", {})
        last_ts_map: dict[str, float] = state.setdefault("last_ts", {})
        active_set: set[str] = state.setdefault("active_collectors", set())

        worst_name: str | None = None
        worst_count = 0
        worst_err: str | None = None
        recovered_name: str | None = None

        for cname, res in sorted(results.items()):
            res_ts = float(res.get("ts") or snapshot.get("ts") or 0.0)
            if last_ts_map.get(cname) == res_ts:
                continue
            last_ts_map[cname] = res_ts

            if res.get("ok") is False:
                counts[cname] = counts.get(cname, 0) + 1
                if counts[cname] >= self.consecutive_ticks and counts[cname] > worst_count:
                    worst_name = cname
                    worst_count = counts[cname]
                    worst_err = str(res.get("error") or "collector failed")
                    active_set.add(cname)
            else:
                # ok=True (even if data.available=False) resets failure counter
                counts[cname] = 0
                if cname in active_set and recovered_name is None:
                    active_set.remove(cname)
                    recovered_name = cname

        if worst_name is not None:
            return Evaluation(
                rule=self.name,
                triggered=True,
                severity="warning",
                value=float(worst_count),
                key=worst_name,
                message=(
                    f"Collector '{worst_name}' failed {worst_count} consecutive times: {worst_err}"
                ),
                details={
                    "collector": worst_name,
                    "consecutive_failures": worst_count,
                    "last_error": worst_err,
                },
            )
        if recovered_name is not None:
            return Evaluation(
                rule=self.name,
                triggered=False,
                severity="info",
                value=0.0,
                key=recovered_name,
                message=f"Collector '{recovered_name}' recovered",
                details={"collector": recovered_name},
            )
        return None


class BatteryLowRule(Rule):
    """Trigger when battery is unplugged and below warning/critical percentages."""

    name = "battery_low"
    required_metrics = ("battery_temp",)

    def __init__(
        self,
        warning_pct: float = 15.0,
        critical_pct: float = 7.0,
        open_consecutive: int | None = 3,
        resolve_consecutive: int | None = None,
    ) -> None:
        super().__init__(open_consecutive=open_consecutive, resolve_consecutive=resolve_consecutive)
        self.warning_pct = warning_pct
        self.critical_pct = critical_pct

    @property
    def thresholds_summary(self) -> dict[str, Any]:
        return {"warning_pct": self.warning_pct, "critical_pct": self.critical_pct}

    def evaluate(self, snapshot: dict[str, Any], state: dict[str, Any]) -> Evaluation | None:
        results = snapshot.get("results") or {}
        bt_res = results.get("battery_temp") or {}
        if not bt_res.get("ok"):
            return None
        batt = (bt_res.get("data") or {}).get("battery") or {}
        if not batt.get("available"):
            return None

        pct = batt.get("percent")
        plugged = batt.get("power_plugged")
        if pct is None:
            return None

        pct_f = float(pct)
        details = {"percent": pct_f, "power_plugged": plugged}
        if plugged is True:
            return Evaluation(
                rule=self.name,
                triggered=False,
                severity="info",
                value=pct_f,
                key="battery",
                message=f"Battery plugged in ({pct_f:.0f}%)",
                details=details,
            )

        if pct_f < self.critical_pct:
            return Evaluation(
                rule=self.name,
                triggered=True,
                severity="critical",
                value=pct_f,
                key="battery",
                message=f"Battery critical ({pct_f:.0f}%, unplugged)",
                details=details,
            )
        if pct_f < self.warning_pct:
            return Evaluation(
                rule=self.name,
                triggered=True,
                severity="warning",
                value=pct_f,
                key="battery",
                message=f"Battery low ({pct_f:.0f}%, unplugged)",
                details=details,
            )
        return Evaluation(
            rule=self.name,
            triggered=False,
            severity="info",
            value=pct_f,
            key="battery",
            message=f"Battery normal ({pct_f:.0f}%)",
            details=details,
        )


class SentinelSelfRule(Rule):
    """Trigger when the Sentinel daemon itself exceeds CPU average or RSS budgets."""

    name = "sentinel_self"
    required_metrics = ("sentinel_self",)

    def __init__(
        self,
        cpu_avg_warning_pct: float = 5.0,
        cpu_window_seconds: float = 300.0,
        rss_warning_mb: float = 120.0,
        open_consecutive: int | None = 1,
        resolve_consecutive: int | None = 3,
    ) -> None:
        super().__init__(open_consecutive=open_consecutive, resolve_consecutive=resolve_consecutive)
        self.cpu_avg_warning_pct = cpu_avg_warning_pct
        self.cpu_window_seconds = cpu_window_seconds
        self.rss_warning_mb = rss_warning_mb

    @property
    def thresholds_summary(self) -> dict[str, Any]:
        return {
            "cpu_avg_warning_pct": self.cpu_avg_warning_pct,
            "cpu_window_seconds": self.cpu_window_seconds,
            "rss_warning_mb": self.rss_warning_mb,
        }

    def evaluate(self, snapshot: dict[str, Any], state: dict[str, Any]) -> Evaluation | None:
        self_info = snapshot.get("sentinel_self")
        if not isinstance(self_info, dict) or "ts" not in self_info:
            return None

        ts = float(self_info["ts"])
        cpu_pct = float(self_info.get("cpu_percent") or 0.0)
        rss_bytes = float(self_info.get("rss_bytes") or 0.0)
        rss_mb = rss_bytes / (1024 * 1024)
        top_tasks = self_info.get("top_tasks") or []

        samples: list[tuple[float, float]] = state.setdefault("cpu_samples", [])
        if not samples or ts > samples[-1][0]:
            samples.append((ts, cpu_pct))
        cutoff = ts - self.cpu_window_seconds
        while samples and samples[0][0] < cutoff:
            samples.pop(0)

        avg_cpu = sum(v for _, v in samples) / len(samples)
        span = (samples[-1][0] - samples[0][0]) if len(samples) >= 2 else 0.0
        min_span = min(60.0, self.cpu_window_seconds * 0.5)
        cpu_over = len(samples) >= 2 and span >= min_span and avg_cpu > self.cpu_avg_warning_pct
        rss_over = rss_mb > self.rss_warning_mb

        details = {
            "avg_cpu_percent": round(avg_cpu, 2),
            "latest_cpu_percent": round(cpu_pct, 2),
            "cpu_window_seconds": self.cpu_window_seconds,
            "cpu_sample_count": len(samples),
            "rss_mb": round(rss_mb, 2),
            "rss_warning_mb": self.rss_warning_mb,
            "cpu_avg_warning_pct": self.cpu_avg_warning_pct,
            "top_tasks": top_tasks[:10],
        }
        if cpu_over or rss_over:
            reasons: list[str] = []
            if cpu_over:
                reasons.append(f"5m avg CPU {avg_cpu:.1f}% > {self.cpu_avg_warning_pct:.1f}%")
            if rss_over:
                reasons.append(f"RSS {rss_mb:.1f} MB > {self.rss_warning_mb:.1f} MB")
            return Evaluation(
                rule=self.name,
                triggered=True,
                severity="warning",
                value=round(avg_cpu if cpu_over else rss_mb, 2),
                key="daemon",
                message=f"Daemon self-health warning: {'; '.join(reasons)}",
                details=details,
            )
        return Evaluation(
            rule=self.name,
            triggered=False,
            severity="info",
            value=round(avg_cpu, 2),
            key="daemon",
            message=f"Daemon self-health normal (avg CPU {avg_cpu:.1f}%, RSS {rss_mb:.1f} MB)",
            details=details,
        )


RuleFactory = Callable[[RuleConfig, SentinelConfig], Rule]


def _build_disk_low(rc: RuleConfig, cfg: SentinelConfig) -> Rule:
    warn = float(rc.thresholds.get("warning_free_pct", cfg.detection.disk_low_warning_free_pct))
    crit = float(rc.thresholds.get("critical_free_pct", cfg.detection.disk_low_critical_free_pct))
    mp = rc.thresholds.get("mountpoint")
    return DiskLowRule(
        warning_free_pct=warn,
        critical_free_pct=crit,
        mountpoint=str(mp) if mp else None,
        open_consecutive=rc.open_consecutive,
        resolve_consecutive=rc.resolve_consecutive,
    )


def _build_memory_pressure(rc: RuleConfig, _cfg: SentinelConfig) -> Rule:
    return MemoryPressureRule(
        severity_map=rc.severity_map,
        open_consecutive=rc.open_consecutive,
        resolve_consecutive=rc.resolve_consecutive,
    )


def _build_swap_thrash(rc: RuleConfig, _cfg: SentinelConfig) -> Rule:
    return SwapThrashRule(
        warning_bps=float(rc.thresholds.get("warning_bps", 25_000_000.0)),
        critical_bps=float(rc.thresholds.get("critical_bps", 75_000_000.0)),
        open_consecutive=rc.open_consecutive or 3,
        resolve_consecutive=rc.resolve_consecutive,
    )


def _build_cpu_sustained(rc: RuleConfig, _cfg: SentinelConfig) -> Rule:
    return CpuSustainedRule(
        warning_pct=float(rc.thresholds.get("warning_pct", 90.0)),
        warning_duration_seconds=float(rc.thresholds.get("warning_duration_seconds", 60.0)),
        critical_pct=float(rc.thresholds.get("critical_pct", 98.0)),
        critical_duration_seconds=float(rc.thresholds.get("critical_duration_seconds", 120.0)),
        open_consecutive=rc.open_consecutive or 1,
        resolve_consecutive=rc.resolve_consecutive,
    )


def _build_network_down(rc: RuleConfig, _cfg: SentinelConfig) -> Rule:
    return NetworkDownRule(
        open_consecutive=rc.open_consecutive or 3,
        resolve_consecutive=rc.resolve_consecutive or 2,
    )


def _build_collector_down(rc: RuleConfig, _cfg: SentinelConfig) -> Rule:
    return CollectorDownRule(
        consecutive_ticks=int(rc.thresholds.get("consecutive_ticks", 5)),
        open_consecutive=rc.open_consecutive or 1,
        resolve_consecutive=rc.resolve_consecutive or 1,
    )


def _build_battery_low(rc: RuleConfig, _cfg: SentinelConfig) -> Rule:
    return BatteryLowRule(
        warning_pct=float(rc.thresholds.get("warning_pct", 15.0)),
        critical_pct=float(rc.thresholds.get("critical_pct", 7.0)),
        open_consecutive=rc.open_consecutive or 3,
        resolve_consecutive=rc.resolve_consecutive,
    )


def _build_sentinel_self(rc: RuleConfig, _cfg: SentinelConfig) -> Rule:
    return SentinelSelfRule(
        cpu_avg_warning_pct=float(rc.thresholds.get("cpu_avg_warning_pct", 5.0)),
        cpu_window_seconds=float(rc.thresholds.get("cpu_window_seconds", 300.0)),
        rss_warning_mb=float(rc.thresholds.get("rss_warning_mb", 120.0)),
        open_consecutive=rc.open_consecutive or 1,
        resolve_consecutive=rc.resolve_consecutive or 3,
    )


RULE_REGISTRY: dict[str, RuleFactory] = {
    "disk_low": _build_disk_low,
    "memory_pressure": _build_memory_pressure,
    "swap_thrash": _build_swap_thrash,
    "cpu_sustained": _build_cpu_sustained,
    "network_down": _build_network_down,
    "collector_down": _build_collector_down,
    "battery_low": _build_battery_low,
    "sentinel_self": _build_sentinel_self,
}


def build_rules(config: SentinelConfig) -> list[Rule]:
    """Build enabled static detection rules from SentinelConfig."""
    rules: list[Rule] = []
    for name, rc in config.detection.rules.items():
        if not rc.enabled:
            continue
        factory = RULE_REGISTRY.get(name)
        if factory is not None:
            rules.append(factory(rc, config))
    return rules
