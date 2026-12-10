"""Unit tests for sentinel.config."""

from __future__ import annotations

from pathlib import Path

import pytest

from sentinel.config import ConfigError, SentinelConfig, load_config


def test_load_default_repo_config() -> None:
    cfg = load_config(Path("config/sentinel.yaml"))
    assert isinstance(cfg, SentinelConfig)
    assert cfg.api.host == "127.0.0.1"
    assert cfg.api.port == 8765
    assert cfg.ring_buffer.window_seconds == 300
    assert cfg.collectors["cpu_mem"].interval_seconds == 5
    assert cfg.collectors["ports"].interval_seconds == 15


def test_load_valid_custom_config(tmp_path: Path) -> None:
    cfg_file = tmp_path / "sentinel.yaml"
    cfg_file.write_text(
        """
data_dir: /tmp/sentinel-data
log_level: debug
api:
  host: 127.0.0.1
  port: 9000
ring_buffer:
  window_seconds: 120
""",
        encoding="utf-8",
    )
    cfg = load_config(cfg_file)
    assert cfg.log_level == "DEBUG"
    assert cfg.api.port == 9000
    assert cfg.ring_buffer.window_seconds == 120
    assert cfg.resolved_data_dir == Path("/tmp/sentinel-data")


def test_load_missing_file(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.yaml"
    with pytest.raises(ConfigError, match="Configuration file not found"):
        load_config(missing)


def test_load_invalid_yaml_syntax(tmp_path: Path) -> None:
    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("api:\n  port: [unclosed\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="Invalid YAML syntax"):
        load_config(bad_yaml)


def test_load_non_mapping_root(tmp_path: Path) -> None:
    list_yaml = tmp_path / "list.yaml"
    list_yaml.write_text("- item1\n- item2\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="top-level YAML value must be a mapping"):
        load_config(list_yaml)


def test_load_invalid_values(tmp_path: Path) -> None:
    invalid_yaml = tmp_path / "invalid.yaml"
    invalid_yaml.write_text(
        """
log_level: TRACE
api:
  port: 70000
ring_buffer:
  window_seconds: 2
""",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError) as exc_info:
        load_config(invalid_yaml)
    msg = str(exc_info.value)
    assert "log_level" in msg
    assert "api.port" in msg
    assert "ring_buffer.window_seconds" in msg


def test_load_rejects_unknown_keys(tmp_path: Path) -> None:
    extra_yaml = tmp_path / "extra.yaml"
    extra_yaml.write_text("unknown_setting: 123\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="unknown_setting"):
        load_config(extra_yaml)
