"""Configuration loading and Pydantic v2 validation for Sentinel."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]


class ConfigError(Exception):
    """Raised when Sentinel configuration cannot be loaded or validated."""


class RingBufferConfig(BaseModel):
    """In-memory flight recorder ring buffer settings."""

    model_config = ConfigDict(extra="forbid")

    window_seconds: int = Field(default=300, ge=10, description="Rolling window in seconds.")
    flush_interval_seconds: int = Field(
        default=120, ge=5, description="Periodic snapshot flush interval in seconds."
    )
    post_trigger_seconds: int = Field(
        default=30, ge=0, description="Post-trigger capture window in seconds."
    )
    max_entries: int = Field(
        default=600, ge=10, description="Hard cap on snapshots kept in the ring buffer."
    )


class DaemonConfig(BaseModel):
    """Background daemon and scheduler settings."""

    model_config = ConfigDict(extra="forbid")

    tick_interval_seconds: float = Field(default=1.0, ge=0.1)
    worker_pool_size: int = Field(default=4, ge=1, le=32)
    writer_flush_seconds: float = Field(default=2.0, ge=0.2)
    writer_batch_size: int = Field(default=50, ge=1)
    self_health_interval_seconds: int = Field(default=10, ge=1)
    stop_grace_seconds: float = Field(default=5.0, ge=0.5)
    backoff_base_seconds: float = Field(default=5.0, ge=1.0)
    backoff_max_seconds: float = Field(default=300.0, ge=5.0)


class ApiConfig(BaseModel):
    """Local FastAPI server settings."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = Field(default=True)
    host: str = Field(default="127.0.0.1", min_length=1, description="Bind host.")
    port: int = Field(default=8765, ge=1, le=65535, description="Bind port.")


class ServicesManagerConfig(BaseModel):
    """Service manager settings for YAML-defined project services."""

    model_config = ConfigDict(extra="forbid")

    services_dir: str = Field(default="config/services")
    check_interval_seconds: int = Field(default=10, ge=1)
    max_log_mb: float = Field(default=5.0, gt=0.001)
    log_backups: int = Field(default=3, ge=1)


class RetentionConfig(BaseModel):
    """SQLite metric retention and storage safety valve settings."""

    model_config = ConfigDict(extra="forbid")

    raw_days: int = Field(default=3, ge=1, description="Days to retain raw metric samples.")
    aggregate_days: int = Field(
        default=90, ge=1, description="Days to retain 1-minute downsampled aggregates."
    )
    max_db_mb: float = Field(
        default=300.0, gt=0.1, description="Max DB+WAL size in MB before emergency pruning."
    )


class ServiceConfig(BaseModel):
    """macOS LaunchAgent service settings."""

    model_config = ConfigDict(extra="forbid")

    label: str = Field(default="com.sentinel.daemon", min_length=1)
    nice: int = Field(default=5, ge=-20, le=20)
    throttle_interval: int = Field(default=30, ge=1)
    low_priority_io: bool = Field(default=True)


class RuleConfig(BaseModel):
    """Per-rule configuration for static detection rules."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = Field(default=True)
    open_consecutive: int | None = Field(default=None, ge=1)
    resolve_consecutive: int | None = Field(default=None, ge=1)
    thresholds: dict[str, Any] = Field(default_factory=dict)
    severity_map: dict[str, str] = Field(default_factory=dict)


def _default_rules() -> dict[str, RuleConfig]:
    return {
        "disk_low": RuleConfig(
            enabled=True,
            thresholds={"warning_free_pct": 10.0, "critical_free_pct": 5.0},
        ),
        "memory_pressure": RuleConfig(enabled=True),
        "swap_thrash": RuleConfig(
            enabled=True,
            open_consecutive=3,
            thresholds={"warning_bps": 25_000_000.0, "critical_bps": 75_000_000.0},
        ),
        "cpu_sustained": RuleConfig(
            enabled=True,
            open_consecutive=1,
            thresholds={
                "warning_pct": 90.0,
                "warning_duration_seconds": 60.0,
                "critical_pct": 98.0,
                "critical_duration_seconds": 120.0,
            },
        ),
        "network_down": RuleConfig(
            enabled=True,
            open_consecutive=3,
            resolve_consecutive=2,
        ),
        "collector_down": RuleConfig(
            enabled=True,
            open_consecutive=1,
            thresholds={"consecutive_ticks": 5},
        ),
        "battery_low": RuleConfig(
            enabled=True,
            open_consecutive=3,
            thresholds={"warning_pct": 15.0, "critical_pct": 7.0},
        ),
        "sentinel_self": RuleConfig(
            enabled=True,
            open_consecutive=1,
            resolve_consecutive=3,
            thresholds={
                "cpu_avg_warning_pct": 5.0,
                "cpu_window_seconds": 300.0,
                "rss_warning_mb": 120.0,
            },
        ),
    }


class BaselineConfig(BaseModel):
    """Statistical baseline learning and anomaly detection settings."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = Field(default=True)
    unit_seconds: int = Field(default=30, ge=5)
    eval_interval_seconds: int = Field(default=10, ge=1)
    min_samples_bucket: int = Field(default=60, ge=5)
    min_samples_global: int = Field(default=240, ge=10)
    z_threshold: float = Field(default=3.5, gt=0.5)
    consecutive_samples: int = Field(default=3, ge=1)
    resolve_consecutive: int = Field(default=12, ge=1)
    max_bucket_values: int = Field(default=2000, ge=50)
    recompute_interval_seconds: int = Field(default=300, ge=10)
    contamination_pause_max_seconds: int = Field(default=21600, ge=60)


class DetectionConfig(BaseModel):
    """Static rule thresholds, hysteresis, and rule registry settings."""

    model_config = ConfigDict(extra="forbid")

    disk_low_warning_free_pct: float = Field(default=10.0, gt=0.0, lt=100.0)
    disk_low_critical_free_pct: float = Field(default=5.0, gt=0.0, lt=100.0)
    open_consecutive: int = Field(default=3, ge=1)
    resolve_consecutive: int = Field(default=12, ge=1)
    rules: dict[str, RuleConfig] = Field(default_factory=_default_rules)
    baselines: BaselineConfig = Field(default_factory=BaselineConfig)


class IncidentsConfig(BaseModel):
    """Incident lifecycle, bundle size, and retention settings."""

    model_config = ConfigDict(extra="forbid")

    cooldown_seconds: int = Field(default=1800, ge=0)
    capture_window_seconds: int = Field(default=30, ge=0)
    max_bundle_mb: float = Field(default=5.0, gt=0.1)
    bundle_retention_days: int = Field(default=30, ge=1)
    max_total_bundles_mb: float = Field(default=500.0, gt=1.0)


def _default_protected_processes() -> list[str]:
    """Return default protected process names that Sentinel must never terminate or renice."""
    return [
        "launchd",
        "kernel_task",
        "WindowServer",
        "loginwindow",
        "Finder",
        "Dock",
        "SystemUIServer",
        "sentinel",
        "Terminal",
        "iTerm2",
        "Antigravity",
        "Code",
        "Visual Studio Code",
        "Xcode",
        "Claude",
    ]


def _default_cache_roots() -> list[str]:
    """Return default allowlisted cache roots for clear_cache_dir."""
    return [
        "~/Library/Developer/Xcode/DerivedData",
        "~/Library/Logs",
    ]


class HealingConfig(BaseModel):
    """Self-healing runbook engine, allowlists, and safety rail settings."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = Field(default=True)
    runbooks_dir: str = Field(default="config/runbooks")
    scripts_dir: str = Field(default="config/scripts")
    terminable_processes: list[str] = Field(default_factory=list)
    protected_processes: list[str] = Field(default_factory=_default_protected_processes)
    allowed_cache_roots: list[str] = Field(default_factory=_default_cache_roots)
    max_cache_delete_bytes_per_run: int = Field(default=5 * 1024 * 1024 * 1024, ge=1)
    logs_min_age_days: int = Field(default=30, ge=0)
    step_timeout_seconds: int = Field(default=30, ge=1)
    runbook_modes: dict[str, Literal["off", "shadow", "auto"]] = Field(default_factory=dict)


class CollectorConfig(BaseModel):
    """Per-collector schedule and timeout configuration."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = Field(default=True)
    interval_seconds: int = Field(default=30, ge=1)
    timeout_seconds: int = Field(default=5, ge=1)
    options: dict[str, Any] = Field(default_factory=dict)


def _default_collectors() -> dict[str, CollectorConfig]:
    """Return default collector schedules matching PRD Section 4.2."""
    return {
        "cpu_mem": CollectorConfig(interval_seconds=5),
        "processes": CollectorConfig(interval_seconds=10),
        "disk": CollectorConfig(interval_seconds=30),
        "network_probe": CollectorConfig(interval_seconds=30),
        "ports": CollectorConfig(interval_seconds=15),
        "docker": CollectorConfig(interval_seconds=15),
        "journal_tail": CollectorConfig(interval_seconds=60),
        "battery_temp": CollectorConfig(interval_seconds=30),
        "services": CollectorConfig(interval_seconds=10),
    }


class SentinelConfig(BaseModel):
    """Root configuration model for Sentinel."""

    model_config = ConfigDict(extra="forbid")

    data_dir: str = Field(default="~/Library/Application Support/Sentinel")
    config_dir: str = Field(default="~/.config/sentinel")
    log_dir: str = Field(default="~/Library/Logs/Sentinel")
    log_level: LogLevel = Field(default="INFO")
    ring_buffer: RingBufferConfig = Field(default_factory=RingBufferConfig)
    daemon: DaemonConfig = Field(default_factory=DaemonConfig)
    api: ApiConfig = Field(default_factory=ApiConfig)
    retention: RetentionConfig = Field(default_factory=RetentionConfig)
    service: ServiceConfig = Field(default_factory=ServiceConfig)
    detection: DetectionConfig = Field(default_factory=DetectionConfig)
    incidents: IncidentsConfig = Field(default_factory=IncidentsConfig)
    healing: HealingConfig = Field(default_factory=HealingConfig)
    services: ServicesManagerConfig = Field(default_factory=ServicesManagerConfig)
    collectors: dict[str, CollectorConfig] = Field(default_factory=_default_collectors)

    @field_validator("log_level", mode="before")
    @classmethod
    def _normalize_log_level(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().upper()
        return value

    @property
    def resolved_data_dir(self) -> Path:
        """Return expanded Path for data_dir."""
        return Path(self.data_dir).expanduser()

    @property
    def resolved_config_dir(self) -> Path:
        """Return expanded Path for config_dir."""
        return Path(self.config_dir).expanduser()

    @property
    def resolved_log_dir(self) -> Path:
        """Return expanded Path for log_dir."""
        return Path(self.log_dir).expanduser()


def resolve_config_path(path: Path | str | None = None) -> Path:
    """Resolve the configuration file path using explicit path, env var, or defaults."""
    if path is not None:
        return Path(path).expanduser()

    env_path = os.environ.get("SENTINEL_CONFIG")
    if env_path:
        return Path(env_path).expanduser()

    user_cfg = Path("~/.config/sentinel/sentinel.yaml").expanduser()
    if user_cfg.exists():
        return user_cfg

    return Path("config/sentinel.yaml")


def _format_validation_error(exc: ValidationError, source: Path) -> str:
    """Format Pydantic ValidationError into a human-readable message."""
    lines = [f"Invalid configuration in {source}:"]
    for err in exc.errors():
        loc = ".".join(str(part) for part in err.get("loc", ())) or "<root>"
        msg = err.get("msg", "validation error")
        lines.append(f"  - {loc}: {msg}")
    return "\n".join(lines)


def load_config(path: Path | str | None = None) -> SentinelConfig:
    """Load and validate Sentinel configuration from a YAML file."""
    resolved = resolve_config_path(path)
    if not resolved.exists():
        raise ConfigError(f"Configuration file not found: {resolved}")
    if not resolved.is_file():
        raise ConfigError(f"Configuration path is not a file: {resolved}")

    try:
        raw_text = resolved.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"Unable to read configuration file {resolved}: {exc}") from exc

    try:
        data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML syntax in {resolved}: {exc}") from exc

    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ConfigError(
            f"Invalid configuration in {resolved}: top-level YAML value must be a mapping."
        )

    try:
        return SentinelConfig.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(_format_validation_error(exc, resolved)) from exc
