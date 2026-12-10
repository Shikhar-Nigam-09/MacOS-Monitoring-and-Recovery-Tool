"""Process metrics collector with Process caching, warm-up, and secret redaction."""

from __future__ import annotations

import re
import time
from typing import Any

import psutil

from sentinel.collectors.base import Collector, CollectorResult

_SENSITIVE_KEY_WORDS = (
    "password|passwd|pwd|token|secret|api[-_]?key|access[-_]?key|auth|credential|private[-_]?key"
)
_FLAG_SPACE_RE = re.compile(
    rf"(--?(?:{_SENSITIVE_KEY_WORDS}))(\s+)([^\s\"']+|\"[^\"]*\"|'[^']*')",
    re.IGNORECASE,
)
_FLAG_EQ_RE = re.compile(
    rf"(--?(?:{_SENSITIVE_KEY_WORDS}))=([^\s\"']+|\"[^\"]*\"|'[^']*')",
    re.IGNORECASE,
)
_ENV_KV_RE = re.compile(
    rf"(\b[A-Z0-9_]*(?:{_SENSITIVE_KEY_WORDS})[A-Z0-9_]*)=([^\s\"']+|\"[^\"]*\"|'[^']*')",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE)
_AUTH_HEADER_RE = re.compile(
    r"\b(Authorization\s*:\s*)(?!\*\*\*REDACTED\*\*\*)(?:(Bearer|Basic|Token)\s+)?([^\s\"']+|\"[^\"]*\"|'[^']*')",
    re.IGNORECASE,
)


def redact_cmdline(cmdline: str, max_len: int | None = 200) -> str:
    """Redact likely secrets from a process command line or log string and optionally truncate."""
    if not cmdline:
        return ""
    redacted = _FLAG_EQ_RE.sub(r"\1=***REDACTED***", cmdline)
    redacted = _FLAG_SPACE_RE.sub(r"\1\2***REDACTED***", redacted)
    redacted = _ENV_KV_RE.sub(r"\1=***REDACTED***", redacted)
    redacted = _BEARER_RE.sub(r"\1 ***REDACTED***", redacted)
    redacted = _AUTH_HEADER_RE.sub(r"\1***REDACTED***", redacted)
    if max_len is not None and len(redacted) > max_len:
        return redacted[: max_len - 3] + "..."
    return redacted


class ProcessesCollector(Collector):
    """Collect top N processes by CPU and by RSS with Process caching and secret redaction."""

    name = "processes"
    default_interval = 5

    def __init__(
        self,
        interval_seconds: int | None = None,
        timeout_seconds: int = 5,
        top_n: int = 10,
        one_shot: bool = False,
        warmup_sleep: float = 1.0,
    ) -> None:
        super().__init__(interval_seconds=interval_seconds, timeout_seconds=timeout_seconds)
        self.top_n = max(1, top_n)
        self.one_shot = one_shot
        self.warmup_sleep = max(0.0, warmup_sleep)
        self._proc_cache: dict[tuple[int, float], psutil.Process] = {}
        self._primed = False

    def _sample_once(self) -> list[dict[str, Any]]:
        light_samples: list[tuple[psutil.Process, dict[str, Any]]] = []
        active_keys: set[tuple[int, float]] = set()

        for proc in psutil.process_iter(attrs=["pid", "create_time", "name"]):
            try:
                pid = int(proc.pid)
                ctime = float(proc.info.get("create_time") or 0.0)
                key = (pid, ctime)
                active_keys.add(key)

                cached = self._proc_cache.get(key)
                if cached is None:
                    cached = proc
                    self._proc_cache[key] = cached

                with cached.oneshot():
                    name = cached.name() or f"pid-{pid}"
                    mem_info = cached.memory_info()
                    rss_bytes = int(mem_info.rss) if mem_info is not None else 0
                    cpu_pct = float(cached.cpu_percent(interval=None) or 0.0)
                    threads = int(cached.num_threads() or 0)

                light_samples.append(
                    (
                        cached,
                        {
                            "pid": pid,
                            "name": name,
                            "cmdline": name,
                            "cpu_percent": round(cpu_pct, 2),
                            "rss_bytes": rss_bytes,
                            "threads": threads,
                            "open_fds": None,
                        },
                    )
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        # Prune terminated processes from cache
        for stale_key in list(self._proc_cache.keys()):
            if stale_key not in active_keys:
                del self._proc_cache[stale_key]

        # Only fetch expensive cmdline() + open_fds + redact_cmdline() for top N by CPU/RSS
        by_cpu = sorted(light_samples, key=lambda x: x[1]["cpu_percent"], reverse=True)[: self.top_n]
        by_rss = sorted(light_samples, key=lambda x: x[1]["rss_bytes"], reverse=True)[: self.top_n]
        top_pids: set[int] = set()
        for cached, item in by_cpu + by_rss:
            pid = int(item["pid"])
            if pid in top_pids:
                continue
            top_pids.add(pid)
            try:
                raw_cmd = cached.cmdline() or []
                cmdline_str = " ".join(str(part) for part in raw_cmd) if raw_cmd else item["name"]
                item["cmdline"] = redact_cmdline(cmdline_str)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                pass
            try:
                item["open_fds"] = cached.num_fds() if hasattr(cached, "num_fds") else None
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                item["open_fds"] = None

        return [item for _, item in light_samples]

    def collect(self) -> CollectorResult:
        start = time.monotonic()

        if self.one_shot and not self._primed:
            self._sample_once()
            self._primed = True
            if self.warmup_sleep > 0:
                time.sleep(self.warmup_sleep)
            samples = self._sample_once()
            warming_up = False
        elif not self._primed:
            samples = self._sample_once()
            self._primed = True
            warming_up = True
        else:
            samples = self._sample_once()
            warming_up = False

        top_by_cpu = (
            []
            if warming_up
            else sorted(samples, key=lambda p: p["cpu_percent"], reverse=True)[: self.top_n]
        )
        top_by_rss = sorted(samples, key=lambda p: p["rss_bytes"], reverse=True)[: self.top_n]

        elapsed_ms = max(0, int((time.monotonic() - start) * 1000))
        return CollectorResult(
            name=self.name,
            ts=time.time(),
            ok=True,
            duration_ms=elapsed_ms,
            data={
                "warming_up": warming_up,
                "total_processes": len(samples),
                "top_by_cpu": top_by_cpu,
                "top_by_rss": top_by_rss,
            },
            error=None,
        )
