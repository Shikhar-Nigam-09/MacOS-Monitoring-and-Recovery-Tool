"""Tests for Milestone F4: configurable disk_low mountpoint and hermetic test guard."""

from __future__ import annotations

from pathlib import Path

import pytest

from sentinel.config import SentinelConfig
from sentinel.detect.rules import DiskLowRule, build_rules
from tests.conftest import _REAL_HOME


def test_disk_low_configurable_mountpoint() -> None:
    """DiskLowRule watches the configured mountpoint when set, ignoring primary volume."""
    snap = {
        "ts": 1000.0,
        "results": {
            "disk": {
                "ok": True,
                "data": {
                    "mounts": [
                        {"mountpoint": "/System/Volumes/Data", "primary": True, "total_bytes": 1000, "free_bytes": 800},
                        {"mountpoint": "/Volumes/SentinelChaos", "primary": False, "total_bytes": 1000, "free_bytes": 30},
                    ]
                },
            }
        },
    }
    # Default watches primary -> OK
    default_rule = DiskLowRule(warning_free_pct=10.0, critical_free_pct=5.0)
    ev_def = default_rule.evaluate(snap, {})
    assert ev_def is not None and ev_def.triggered is False

    # Configured mountpoint -> critical (3% free)
    cfg = SentinelConfig.model_validate(
        {
            "detection": {
                "rules": {
                    "disk_low": {
                        "enabled": True,
                        "thresholds": {
                            "warning_free_pct": 10.0,
                            "critical_free_pct": 5.0,
                            "mountpoint": "/Volumes/SentinelChaos",
                        },
                    }
                }
            }
        }
    )
    rules = {r.name: r for r in build_rules(cfg)}
    ev_cfg = rules["disk_low"].evaluate(snap, {})
    assert ev_cfg is not None
    assert ev_cfg.triggered is True
    assert ev_cfg.severity == "critical"
    assert ev_cfg.key == "/Volumes/SentinelChaos"


def test_hermetic_guard_blocks_real_home() -> None:
    """Hermetic fixture blocks opening files under the real user home directory."""
    forbidden = Path(_REAL_HOME) / "Library" / "Application Support" / "Sentinel" / "sentinel.db"
    with pytest.raises(AssertionError, match="Hermetic test guard"):
        forbidden.read_text(encoding="utf-8")
