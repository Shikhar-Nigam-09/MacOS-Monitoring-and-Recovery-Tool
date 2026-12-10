"""Base collector contract and safe execution wrapper."""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class CollectorResult(BaseModel):
    """Standard collector output record matching PRD Section 4.1."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    ts: float
    ok: bool
    duration_ms: int = Field(ge=0)
    data: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None


class Collector(ABC):
    """Abstract base class for all Sentinel collectors."""

    name: str = ""
    default_interval: int = 30

    def __init__(self, interval_seconds: int | None = None, timeout_seconds: int = 5) -> None:
        self.interval_seconds = interval_seconds if interval_seconds is not None else self.default_interval
        self.timeout_seconds = timeout_seconds

    @abstractmethod
    def collect(self) -> CollectorResult:
        """Collect metrics and return a CollectorResult."""


def run_collector_safely(collector: Collector) -> CollectorResult:
    """Execute a collector, catching any unexpected exception as ok=False."""
    start = time.monotonic()
    try:
        return collector.collect()
    except Exception as exc:  # noqa: BLE001
        elapsed_ms = max(0, int((time.monotonic() - start) * 1000))
        return CollectorResult(
            name=collector.name or type(collector).__name__,
            ts=time.time(),
            ok=False,
            duration_ms=elapsed_ms,
            data={},
            error=f"{type(exc).__name__}: {exc}",
        )
