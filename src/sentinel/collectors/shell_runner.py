"""Subprocess runner for Bash collectors implementing the JSON stdout contract."""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from sentinel.collectors.base import Collector, CollectorResult


def run_shell_collector(
    name: str,
    script_path: Path,
    timeout_seconds: int = 5,
    args: list[str] | None = None,
    env_overrides: dict[str, str] | None = None,
) -> CollectorResult:
    """Run a Bash collector script safely without shell=True and return a CollectorResult.

    Never raises; converts missing scripts, timeouts, non-zero exits, and invalid JSON
    into a CollectorResult with ok=False.
    """
    start = time.monotonic()
    ts = time.time()

    if not script_path.exists() or not script_path.is_file():
        return CollectorResult(
            name=name,
            ts=ts,
            ok=False,
            duration_ms=0,
            data={},
            error=f"Collector script not found: {script_path}",
        )

    cmd: list[str] = ["bash", str(script_path), *(args or [])]
    env = os.environ.copy()
    if env_overrides:
        env.update(env_overrides)

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
            shell=False,
            env=env,
        )
    except subprocess.TimeoutExpired:
        elapsed_ms = max(0, int((time.monotonic() - start) * 1000))
        return CollectorResult(
            name=name,
            ts=ts,
            ok=False,
            duration_ms=elapsed_ms,
            data={},
            error=f"Collector '{name}' timed out after {timeout_seconds}s",
        )
    except OSError as exc:
        elapsed_ms = max(0, int((time.monotonic() - start) * 1000))
        return CollectorResult(
            name=name,
            ts=ts,
            ok=False,
            duration_ms=elapsed_ms,
            data={},
            error=f"Failed to execute collector '{name}': {exc}",
        )

    elapsed_ms = max(0, int((time.monotonic() - start) * 1000))

    if proc.returncode != 0:
        stderr_msg = proc.stderr.strip() or proc.stdout.strip() or "no error output"
        return CollectorResult(
            name=name,
            ts=ts,
            ok=False,
            duration_ms=elapsed_ms,
            data={},
            error=f"Exit code {proc.returncode}: {stderr_msg[:500]}",
        )

    raw_stdout = proc.stdout.strip()
    if not raw_stdout:
        return CollectorResult(
            name=name,
            ts=ts,
            ok=False,
            duration_ms=elapsed_ms,
            data={},
            error="Collector produced empty stdout (expected one JSON object)",
        )

    try:
        payload: Any = json.loads(raw_stdout)
    except json.JSONDecodeError as exc:
        return CollectorResult(
            name=name,
            ts=ts,
            ok=False,
            duration_ms=elapsed_ms,
            data={},
            error=f"Invalid JSON from collector '{name}': {exc.msg}",
        )

    if not isinstance(payload, dict):
        return CollectorResult(
            name=name,
            ts=ts,
            ok=False,
            duration_ms=elapsed_ms,
            data={},
            error=f"Expected a JSON object from collector '{name}', got {type(payload).__name__}",
        )

    if {"name", "ok", "data"}.issubset(payload.keys()):
        normalized: dict[str, Any] = {
            "name": payload.get("name") or name,
            "ts": payload.get("ts") if payload.get("ts") is not None else ts,
            "ok": payload.get("ok"),
            "duration_ms": (
                payload.get("duration_ms") if payload.get("duration_ms") is not None else elapsed_ms
            ),
            "data": payload.get("data") if payload.get("data") is not None else {},
            "error": payload.get("error"),
        }
        try:
            return CollectorResult.model_validate(normalized)
        except ValidationError as exc:
            return CollectorResult(
                name=name,
                ts=ts,
                ok=False,
                duration_ms=elapsed_ms,
                data={},
                error=f"Invalid CollectorResult schema from '{name}': {exc}",
            )

    return CollectorResult(
        name=name,
        ts=ts,
        ok=True,
        duration_ms=elapsed_ms,
        data=payload,
        error=None,
    )


class ShellCollector(Collector):
    """Collector implementation backed by a Bash script."""

    def __init__(
        self,
        name: str,
        script_path: Path,
        default_interval: int = 30,
        interval_seconds: int | None = None,
        timeout_seconds: int = 5,
        args: list[str] | None = None,
        env_overrides: dict[str, str] | None = None,
    ) -> None:
        self.name = name
        self.default_interval = default_interval
        super().__init__(interval_seconds=interval_seconds, timeout_seconds=timeout_seconds)
        self.script_path = script_path
        self.args = args or []
        self.env_overrides = env_overrides or {}

    def collect(self) -> CollectorResult:
        return run_shell_collector(
            name=self.name,
            script_path=self.script_path,
            timeout_seconds=self.timeout_seconds,
            args=self.args,
            env_overrides=self.env_overrides,
        )
