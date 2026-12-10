"""Unit tests for sentinel collectors, shell_runner, secret redaction, and registry."""

from __future__ import annotations

from pathlib import Path

import psutil
import pytest
from pydantic import ValidationError

from sentinel.collectors.base import Collector, CollectorResult, run_collector_safely
from sentinel.collectors.battery_temp import BatteryTempCollector
from sentinel.collectors.cpu_mem import CpuMemCollector
from sentinel.collectors.disk import DiskCollector
from sentinel.collectors.processes import ProcessesCollector, redact_cmdline
from sentinel.collectors.registry import build_collectors
from sentinel.collectors.shell_runner import run_shell_collector
from sentinel.config import SentinelConfig

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "collectors"


class _BrokenCollector(Collector):
    name = "broken"
    default_interval = 5

    def collect(self) -> CollectorResult:
        raise RuntimeError("boom inside collector")


def test_collector_result_validation() -> None:
    res = CollectorResult(name="cpu_mem", ts=1733750000.0, ok=True, duration_ms=10, data={"a": 1})
    assert res.error is None
    with pytest.raises(ValidationError):
        CollectorResult(name="", ts=1733750000.0, ok=True, duration_ms=10)
    with pytest.raises(ValidationError):
        CollectorResult(name="cpu_mem", ts=1733750000.0, ok=True, duration_ms=-1)


def test_run_collector_safely_catches_exception() -> None:
    res = run_collector_safely(_BrokenCollector())
    assert res.ok is False
    assert res.name == "broken"
    assert "RuntimeError: boom inside collector" in (res.error or "")


def test_shell_runner_success_raw_and_envelope() -> None:
    raw = run_shell_collector("raw_test", FIXTURES_DIR / "ok_raw.sh")
    assert raw.ok is True
    assert raw.data == {"value": 42}

    env = run_shell_collector("env_test", FIXTURES_DIR / "ok_envelope.sh")
    assert env.ok is True
    assert env.name == "fake_env"
    assert env.data == {"x": 1}


def test_shell_runner_failures() -> None:
    missing = run_shell_collector("missing", FIXTURES_DIR / "nope.sh")
    assert missing.ok is False
    assert "not found" in (missing.error or "")

    bad_exit = run_shell_collector("fail", FIXTURES_DIR / "fail_exit.sh")
    assert bad_exit.ok is False
    assert "Exit code 2" in (bad_exit.error or "")
    assert "something went wrong" in (bad_exit.error or "")

    bad_json = run_shell_collector("bad_json", FIXTURES_DIR / "bad_json.sh")
    assert bad_json.ok is False
    assert "Invalid JSON" in (bad_json.error or "")

    timed_out = run_shell_collector("slow", FIXTURES_DIR / "slow.sh", timeout_seconds=1)
    assert timed_out.ok is False
    assert "timed out" in (timed_out.error or "")


def test_redact_cmdline() -> None:
    cmd = (
        "python app.py --password supersecret --token=tok123 --api-key 'my key' "
        'DB_SECRET="xyz999" -H "Authorization: Bearer abc.def.ghi" --safe ok'
    )
    redacted = redact_cmdline(cmd)
    assert "supersecret" not in redacted
    assert "tok123" not in redacted
    assert "my key" not in redacted
    assert "xyz999" not in redacted
    assert "abc.def.ghi" not in redacted
    assert "--safe ok" in redacted
    assert "***REDACTED***" in redacted

    long_cmd = "python " + ("x" * 300)
    assert len(redact_cmdline(long_cmd, max_len=100)) == 100
    assert redact_cmdline(long_cmd, max_len=100).endswith("...")


def test_python_collectors_output_shapes() -> None:
    cm = CpuMemCollector(sample_interval=0.05).collect()
    assert cm.ok is True
    assert "cpu_percent_total" in cm.data
    assert isinstance(cm.data["cpu_percent_per_core"], list)
    assert "percent" in cm.data["ram"]
    assert "percent" in cm.data["swap"]

    pr = ProcessesCollector(top_n=3).collect()
    assert pr.ok is True
    assert len(pr.data["top_by_cpu"]) <= 3
    assert len(pr.data["top_by_rss"]) <= 3

    dk = DiskCollector().collect()
    assert dk.ok is True
    assert isinstance(dk.data["mounts"], list)

    bt = BatteryTempCollector().collect()
    assert bt.ok is True
    assert "available" in bt.data["battery"]
    assert "available" in bt.data["temperatures"]


def test_battery_temp_degrades_gracefully_when_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(psutil, "sensors_battery", lambda: None, raising=False)
    monkeypatch.delattr(psutil, "sensors_temperatures", raising=False)
    bt = BatteryTempCollector().collect()
    assert bt.ok is True
    assert bt.data["battery"]["available"] is False
    assert bt.data["temperatures"]["available"] is False


def test_registry_build_collectors() -> None:
    cfg = SentinelConfig()
    cfg.collectors["docker"].enabled = False
    built = build_collectors(cfg)
    names = {c.name for c in built}
    assert "cpu_mem" in names
    assert "docker" not in names

    only_docker = build_collectors(cfg, only="docker")
    assert len(only_docker) == 1
    assert only_docker[0].name == "docker"
