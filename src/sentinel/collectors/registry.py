"""Collector registry that constructs enabled collectors from SentinelConfig."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from sentinel.collectors.base import Collector
from sentinel.collectors.battery_temp import BatteryTempCollector
from sentinel.collectors.cpu_mem import CpuMemCollector
from sentinel.collectors.disk import DiskCollector
from sentinel.collectors.processes import ProcessesCollector
from sentinel.collectors.shell_runner import ShellCollector
from sentinel.config import CollectorConfig, SentinelConfig

CollectorFactory = Callable[[CollectorConfig, Path], Collector]


def _default_collectors_dir() -> Path:
    return Path("collectors")


def _build_cpu_mem(cfg: CollectorConfig, _collectors_dir: Path) -> Collector:
    return CpuMemCollector(
        interval_seconds=cfg.interval_seconds,
        timeout_seconds=cfg.timeout_seconds,
    )


def _build_processes(cfg: CollectorConfig, _collectors_dir: Path) -> Collector:
    top_n = int(cfg.options.get("top_n", 10))
    return ProcessesCollector(
        interval_seconds=cfg.interval_seconds,
        timeout_seconds=cfg.timeout_seconds,
        top_n=top_n,
    )


def _build_disk(cfg: CollectorConfig, _collectors_dir: Path) -> Collector:
    exclude = cfg.options.get("exclude_volumes")
    exclude_list = [str(x) for x in exclude] if isinstance(exclude, list) else None
    include_disk_images = bool(cfg.options.get("include_disk_images", False))
    return DiskCollector(
        interval_seconds=cfg.interval_seconds,
        timeout_seconds=cfg.timeout_seconds,
        exclude_volumes=exclude_list,
        include_disk_images=include_disk_images,
    )


def _build_battery_temp(cfg: CollectorConfig, _collectors_dir: Path) -> Collector:
    return BatteryTempCollector(
        interval_seconds=cfg.interval_seconds,
        timeout_seconds=cfg.timeout_seconds,
    )


def _build_ports(cfg: CollectorConfig, collectors_dir: Path) -> Collector:
    return ShellCollector(
        name="ports",
        script_path=collectors_dir / "ports.sh",
        default_interval=15,
        interval_seconds=cfg.interval_seconds,
        timeout_seconds=cfg.timeout_seconds,
    )


def _build_network_probe(cfg: CollectorConfig, collectors_dir: Path) -> Collector:
    ping_target = str(cfg.options.get("ping_target", "1.1.1.1"))
    dns_host = str(cfg.options.get("dns_host", "example.com"))
    return ShellCollector(
        name="network_probe",
        script_path=collectors_dir / "net_probe.sh",
        default_interval=30,
        interval_seconds=cfg.interval_seconds,
        timeout_seconds=cfg.timeout_seconds,
        args=[ping_target, dns_host],
    )


def _build_journal_tail(cfg: CollectorConfig, collectors_dir: Path) -> Collector:
    lines = str(cfg.options.get("lines", 20))
    return ShellCollector(
        name="journal_tail",
        script_path=collectors_dir / "journal_tail.sh",
        default_interval=30,
        interval_seconds=cfg.interval_seconds,
        timeout_seconds=cfg.timeout_seconds,
        args=[lines],
    )


def _build_docker(cfg: CollectorConfig, collectors_dir: Path) -> Collector:
    return ShellCollector(
        name="docker",
        script_path=collectors_dir / "docker_stats.sh",
        default_interval=15,
        interval_seconds=cfg.interval_seconds,
        timeout_seconds=cfg.timeout_seconds,
    )


COLLECTOR_REGISTRY: dict[str, CollectorFactory] = {
    "cpu_mem": _build_cpu_mem,
    "processes": _build_processes,
    "disk": _build_disk,
    "battery_temp": _build_battery_temp,
    "ports": _build_ports,
    "network_probe": _build_network_probe,
    "journal_tail": _build_journal_tail,
    "docker": _build_docker,
}


def build_collectors(
    config: SentinelConfig,
    collectors_dir: Path | None = None,
    only: str | None = None,
) -> list[Collector]:
    """Build enabled collectors from config, optionally filtered to a single collector name."""
    base_dir = collectors_dir if collectors_dir is not None else _default_collectors_dir()
    collectors: list[Collector] = []

    for name, c_cfg in config.collectors.items():
        if only is not None and name != only:
            continue
        if not c_cfg.enabled and only is None:
            continue
        factory = COLLECTOR_REGISTRY.get(name)
        if factory is None:
            continue
        collectors.append(factory(c_cfg, base_dir))

    return collectors
