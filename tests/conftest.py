"""Global hermetic test fixtures: isolate HOME, TMPDIR, XDG/Library paths and guard real home."""

from __future__ import annotations

import builtins
import io
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

_REAL_HOME = Path.home().resolve()
_REPO_ROOT = Path(__file__).resolve().parent.parent


def _is_forbidden_real_home_path(raw_path: object) -> bool:
    if not isinstance(raw_path, (str, os.PathLike)):
        return False
    try:
        p_str = os.fspath(raw_path)
    except TypeError:
        return False
    if not isinstance(p_str, str) or not p_str:
        return False
    p = Path(p_str)
    if not p.is_absolute():
        return False
    try:
        res = p.resolve()
    except OSError:
        res = p
    if res == _REPO_ROOT or _REPO_ROOT in res.parents:
        return False
    return res == _REAL_HOME or _REAL_HOME in res.parents


@pytest.fixture(autouse=True)
def _hermetic_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Isolate HOME, TMPDIR, and XDG/Library dirs to per-test tmp_path and guard real home."""
    fake_home = (tmp_path / "hermetic home café").resolve()
    fake_tmp = (tmp_path / "hermetic tmp café").resolve()
    fake_home.mkdir(parents=True, exist_ok=True)
    fake_tmp.mkdir(parents=True, exist_ok=True)
    (fake_home / "Library" / "Application Support").mkdir(parents=True, exist_ok=True)
    (fake_home / "Library" / "Logs").mkdir(parents=True, exist_ok=True)
    (fake_home / ".config").mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("TMPDIR", str(fake_tmp))
    monkeypatch.setenv("XDG_DATA_HOME", str(fake_home / ".local" / "share"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(fake_home / ".config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(fake_home / ".cache"))

    orig_open = builtins.open

    def _guarded_open(file: Any, *args: Any, **kwargs: Any) -> Any:
        if _is_forbidden_real_home_path(file):
            raise AssertionError(f"Hermetic test guard blocked access to real home path: {file}")
        return orig_open(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", _guarded_open)
    monkeypatch.setattr(io, "open", _guarded_open)
    yield
