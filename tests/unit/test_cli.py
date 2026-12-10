"""Unit tests for sentinel.cli."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from sentinel import __version__
from sentinel.cli import app

runner = CliRunner()


def test_cli_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert f"sentinel {__version__}" in result.stdout


def test_cli_doctor_with_valid_config() -> None:
    result = runner.invoke(app, ["doctor", "--config", "config/sentinel.yaml"])
    assert result.exit_code == 0
    assert "Sentinel Doctor" in result.stdout
    assert "Config  : OK" in result.stdout


def test_cli_config_validate_valid_and_invalid(tmp_path: Path) -> None:
    ok_res = runner.invoke(app, ["config", "validate", "--config", "config/sentinel.yaml"])
    assert ok_res.exit_code == 0
    assert "Configuration valid" in ok_res.stdout

    missing = tmp_path / "missing.yaml"
    bad_res = runner.invoke(app, ["config", "validate", "--config", str(missing)])
    assert bad_res.exit_code == 1


def test_cli_config_show() -> None:
    result = runner.invoke(app, ["config", "show", "--config", "config/sentinel.yaml"])
    assert result.exit_code == 0
    assert "port: 8765" in result.stdout


def test_cli_collect_once_and_top(tmp_path: Path) -> None:
    cfg_file = tmp_path / "sentinel.yaml"
    data_dir = tmp_path / "data"
    cfg_file.write_text(f"data_dir: {data_dir}\n", encoding="utf-8")

    res = runner.invoke(
        app, ["collect", "--once", "--only", "cpu_mem", "--json", "--config", str(cfg_file)]
    )
    assert res.exit_code == 0
    assert '"name": "cpu_mem"' in res.stdout
    assert (data_dir / "sentinel.db").exists()

    top_res = runner.invoke(app, ["top", "--config", str(cfg_file)])
    assert top_res.exit_code == 0
    assert "Sentinel Top" in top_res.stdout
    assert "CPU :" in top_res.stdout
