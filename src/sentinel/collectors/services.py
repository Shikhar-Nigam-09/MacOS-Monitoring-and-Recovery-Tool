"""Collector wrapper that polls ServiceManager on the scheduler's 10s interval."""

from __future__ import annotations

import time

from sentinel.collectors.base import Collector, CollectorResult
from sentinel.services.manager import ServiceManager


class ServicesCollector(Collector):
    """Scheduler collector that runs ServiceManager.poll_all()."""

    name = "services"
    default_interval = 10

    def __init__(
        self,
        service_manager: ServiceManager,
        interval_seconds: int | None = None,
        timeout_seconds: int = 10,
    ) -> None:
        super().__init__(interval_seconds=interval_seconds, timeout_seconds=timeout_seconds)
        self.service_manager = service_manager

    def collect(self) -> CollectorResult:
        t0 = time.monotonic()
        data = self.service_manager.poll_all()
        return CollectorResult(
            name=self.name,
            ts=time.time(),
            ok=True,
            duration_ms=int((time.monotonic() - t0) * 1000),
            data=data,
        )
