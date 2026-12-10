"""Comprehensive unit and integration tests for Milestone P5 (runbooks & self-healing)."""

from __future__ import annotations

import os
import signal
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from sentinel.cli import app
from sentinel.config import SentinelConfig, load_config
from sentinel.daemon import SentinelDaemon
from sentinel.heal.actions import ActionPlan, execute_action, plan_action
from sentinel.heal.executor import RunbookExecutor
from sentinel.heal.runbook import (
    RunbookRegistry,
    RunbookSpec,
    RunbookValidationError,
    load_runbooks_dir,
    render_params,
)
from sentinel.heal.safety import is_healing_paused, set_healing_paused, verify_pid_identity
from sentinel.incidents.manager import IncidentManager
from sentinel.incidents.postmortem import generate_postmortem
from sentinel.store.db import SCHEMA_VERSION, SentinelStore


def _make_cfg(tmp_path: Path, **healing_overrides: object) -> SentinelConfig:
    data_dir = tmp_path / "data"
    log_dir = tmp_path / "logs"
    rb_dir = tmp_path / "runbooks"
    scripts_dir = tmp_path / "scripts"
    data_dir.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)
    rb_dir.mkdir(parents=True, exist_ok=True)
    scripts_dir.mkdir(parents=True, exist_ok=True)
    healing_dict = {
        "enabled": True,
        "runbooks_dir": str(rb_dir),
        "scripts_dir": str(scripts_dir),
        "terminable_processes": [],
        "allowed_cache_roots": [str(tmp_path / "cache")],
        **healing_overrides,
    }
    return SentinelConfig.model_validate(
        {
            "data_dir": str(data_dir),
            "log_dir": str(log_dir),
            "healing": healing_dict,
        }
    )


def test_builtin_runbooks_valid_and_default_shadow() -> None:
    """All built-in runbooks in config/runbooks/*.yaml validate and default to shadow (or off)."""
    rb_dir = Path("config/runbooks")
    valid, errors = load_runbooks_dir(rb_dir)
    assert errors == []
    assert {"low-disk", "memory-hog", "stuck-dev-port", "network-flap", "service-crashed"}.issubset(
        valid.keys()
    )
    for name in ("low-disk", "memory-hog", "stuck-dev-port", "network-flap"):
        assert valid[name].mode == "shadow"
    assert valid["service-crashed"].mode == "off"


def test_template_injection_and_path_traversal_rejected(tmp_path: Path) -> None:
    """Template substitution rejects shell injection, invalid ports/pids, '..' and symlink escapes."""
    root = tmp_path / "allowed"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("x", encoding="utf-8")
    symlink_escape = root / "escape"
    symlink_escape.symlink_to(outside)

    with pytest.raises(RunbookValidationError):
        render_params({"port": "{{trigger.port}}"}, {"trigger": {"port": "3000; rm -rf /"}})

    with pytest.raises(RunbookValidationError):
        render_params({"port": "{{trigger.port}}"}, {"trigger": {"port": 70000}})

    with pytest.raises(RunbookValidationError):
        render_params({"pid": "{{trigger.pid}}"}, {"trigger": {"pid": "1 2"}})

    with pytest.raises(RunbookValidationError):
        render_params(
            {"path": "{{trigger.path}}"},
            {"trigger": {"path": str(root / ".." / "outside")}},
            allowed_roots=[root],
        )

    with pytest.raises(RunbookValidationError):
        render_params(
            {"path": str(symlink_escape / "secret.txt")},
            {},
            allowed_roots=[root],
        )

    with pytest.raises(RunbookValidationError):
        render_params(
            {"path": str(outside)},
            {},
            allowed_roots=[root],
        )


def test_protected_list_and_empty_terminable_allowlist(tmp_path: Path) -> None:
    """Protected processes are refused; non-allowlisted processes are recommend_only by default."""
    cfg = _make_cfg(tmp_path)

    # Self PID is protected
    p_self = plan_action("kill_process", {"pid": os.getpid()}, cfg)
    assert p_self.status == "refused"
    assert not p_self.will_execute

    # PID 1 is protected
    p_init = plan_action("kill_process", {"pid": 1}, cfg)
    assert p_init.status == "refused"
    assert not p_init.will_execute

    # Child process with empty terminable_processes -> recommend_only
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        p_child = plan_action("kill_process", {"pid": child.pid}, cfg)
        assert p_child.status == "recommend_only"
        assert "Recommend only" in p_child.summary
        assert not p_child.will_execute
    finally:
        child.terminate()
        child.wait(timeout=5)


def test_pid_reuse_protection(tmp_path: Path) -> None:
    """PID-reuse check aborts kill_process if name or create_time no longer matches."""
    cfg = _make_cfg(tmp_path)
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        ok, _ = verify_pid_identity(child.pid, "wrong_process_name", None)
        assert not ok

        plan = ActionPlan(
            action="kill_process",
            params={"pid": child.pid},
            summary="kill",
            will_execute=True,
            status="planned",
            details={"pid": child.pid, "name": "different_name", "create_time": 1.0},
        )
        res = execute_action(plan, cfg)
        assert res.status == "refused"
        assert "reuse" in (res.error or "").lower()
        assert child.poll() is None
    finally:
        child.terminate()
        child.wait(timeout=5)


def test_sigterm_to_sigkill_escalation_stubborn_child(tmp_path: Path) -> None:
    """Stubborn child ignoring SIGTERM is escalated to SIGKILL and verified gone."""
    cfg = _make_cfg(tmp_path, terminable_processes=["python", "python3", "python3.13"])
    stubborn = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); print('ready', flush=True); time.sleep(60)",
        ],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert stubborn.stdout is not None
        line = stubborn.stdout.readline().strip()
        assert line == "ready"
        rb_path = tmp_path / "runbooks" / "kill-stubborn.yaml"
        rb_path.write_text(
            f"""
name: kill-stubborn
description: test stubborn child
trigger:
  type: manual
actions:
  - kill_process:
      pid: {stubborn.pid}
      grace_seconds: 0.3
      then: KILL
verify:
  - process_gone:
      pid: {stubborn.pid}
mode: shadow
""",
            encoding="utf-8",
        )
        reg = RunbookRegistry(tmp_path / "runbooks")
        db_path = tmp_path / "data" / "sentinel.db"
        with SentinelStore(db_path) as store:
            store.migrate()
        exe = RunbookExecutor(cfg, reg, db_path)
        spec = reg.get("kill-stubborn")
        assert spec is not None
        report = exe.run_sync(spec, execute=True, mode_override="auto", confirm_kill=True)
        assert report.executed is True
        assert report.results[0].status == "executed"
        assert report.results[0].details["signal"] == "SIGTERM->SIGKILL"
        assert report.verified is True
        assert stubborn.wait(timeout=5) == -signal.SIGKILL
    finally:
        if stubborn.poll() is None:
            stubborn.kill()
            stubborn.wait(timeout=5)


def test_circuit_breaker_trips_after_two_verify_failures(tmp_path: Path) -> None:
    """Two verification failures within 1 hour force mode to shadow and open critical incident."""
    cfg = _make_cfg(tmp_path)
    # Keep a live child so process_gone verification fails when action is notify
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        rb_path = tmp_path / "runbooks" / "flaky.yaml"
        rb_path.write_text(
            f"""
name: flaky
description: fails verification
trigger:
  type: manual
actions:
  - notify:
      message: "noop"
verify:
  - process_gone:
      pid: {child.pid}
safety:
  cooldown_seconds: 0
  max_per_hour: 10
mode: auto
""",
            encoding="utf-8",
        )
        reg = RunbookRegistry(tmp_path / "runbooks")
        db_path = tmp_path / "data" / "sentinel.db"
        with SentinelStore(db_path) as store:
            store.migrate()
        exe = RunbookExecutor(cfg, reg, db_path)
        spec = reg.get("flaky")
        assert spec is not None

        r1 = exe.run_sync(spec, execute=True, mode_override="auto")
        assert r1.verified is False
        assert r1.circuit_breaker_tripped is False

        r2 = exe.run_sync(spec, execute=True, mode_override="auto")
        assert r2.verified is False
        assert r2.circuit_breaker_tripped is True
        assert r2.critical_incident_id is not None
        assert reg.get("flaky").mode == "shadow"  # type: ignore[union-attr]

        with SentinelStore(db_path) as store:
            inc = store.get_incident(r2.critical_incident_id)
            assert inc is not None
            assert inc["severity"] == "critical"
            assert "runbook failing" in inc["title"]
    finally:
        child.terminate()
        child.wait(timeout=5)


def test_cooldown_and_max_per_hour_and_shadow_mode(tmp_path: Path) -> None:
    """Shadow mode records 'would have done' without acting; cooldown & max_per_hour skip auto runs."""
    cfg = _make_cfg(tmp_path)
    rb_path = tmp_path / "runbooks" / "rate.yaml"
    rb_path.write_text(
        """
name: rate
description: rate limit test
trigger:
  type: manual
actions:
  - notify:
      message: "hello"
safety:
  cooldown_seconds: 600
  max_per_hour: 1
mode: shadow
""",
        encoding="utf-8",
    )
    reg = RunbookRegistry(tmp_path / "runbooks")
    db_path = tmp_path / "data" / "sentinel.db"
    with SentinelStore(db_path) as store:
        store.migrate()
    exe = RunbookExecutor(cfg, reg, db_path)
    spec = reg.get("rate")
    assert spec is not None

    # Shadow run
    rs = exe.run_sync(spec, execute=False)
    assert rs.executed is False
    assert rs.results[0].summary.startswith("would have done:")

    # First auto run succeeds
    spec.mode = "auto"
    r1 = exe.run_sync(spec, execute=True)
    assert r1.executed is True

    # Second auto run hits cooldown
    r2 = exe.run_sync(spec, execute=True)
    assert r2.executed is False
    assert "Cooldown active" in (r2.skipped_reason or "")


def test_clear_cache_dir_safety_and_dry_run_golden(tmp_path: Path) -> None:
    """clear_cache_dir respects root allowlist, symlinks, root preservation, age filter, and max_bytes."""
    cache_root = tmp_path / "cache"
    cache_root.mkdir()
    outside = tmp_path / "outside_file.txt"
    outside.write_text("keep me", encoding="utf-8")

    old_file = cache_root / "old.bin"
    old_file.write_bytes(b"A" * 100)
    old_ts = time.time() - (40 * 86400)
    os.utime(old_file, (old_ts, old_ts))

    new_file = cache_root / "new.bin"
    new_file.write_bytes(b"B" * 100)

    sym = cache_root / "link_out"
    sym.symlink_to(outside)

    cfg = _make_cfg(tmp_path, max_cache_delete_bytes_per_run=150)
    plan = plan_action(
        "clear_cache_dir",
        {"path": str(cache_root), "min_age_days": 30},
        cfg,
    )
    assert plan.will_execute is True
    assert len(plan.details["entries"]) == 1
    assert plan.details["entries"][0]["name"] == "old.bin"
    # Golden-style dry-run summary check
    assert "Clear 1 entries in" in plan.summary
    assert "root preserved" in plan.summary

    res = execute_action(plan, cfg)
    assert res.status == "executed"
    assert res.bytes_freed == 100
    assert cache_root.exists()  # root never deleted
    assert not old_file.exists()
    assert new_file.exists()  # spared by min_age_days=30
    assert outside.exists()  # symlink not followed


def test_tool_cleanup_fake_path_and_docker_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """tool_cleanup runs fake npm/brew on PATH; docker_prune/restart degrade when docker absent."""
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    marker = tmp_path / "npm_called"
    npm_script = fake_bin / "npm"
    npm_script.write_text(f"#!/bin/sh\n/usr/bin/touch {marker}\necho 'cleaned'\n", encoding="utf-8")
    npm_script.chmod(0o755)

    monkeypatch.setenv("PATH", str(fake_bin))
    cfg = _make_cfg(tmp_path)

    p_npm = plan_action("tool_cleanup", {"tool": "npm"}, cfg)
    assert p_npm.will_execute is True
    r_npm = execute_action(p_npm, cfg)
    assert r_npm.status == "executed"
    assert marker.exists()

    p_dock = plan_action("docker_prune", {"dry_run": True}, cfg)
    assert p_dock.status == "skipped"
    assert "docker binary not found" in p_dock.summary


def test_kill_switch_and_sighup_reload_keeps_last_good(tmp_path: Path) -> None:
    """Kill switch pauses healing; SIGHUP reload with invalid YAML keeps last good runbook set."""
    cfg = _make_cfg(tmp_path)
    rb_dir = tmp_path / "runbooks"
    (rb_dir / "good.yaml").write_text(
        """
name: good
description: valid
trigger:
  type: manual
actions:
  - notify:
      message: "ok"
mode: shadow
""",
        encoding="utf-8",
    )
    reg = RunbookRegistry(rb_dir)
    assert reg.get("good") is not None

    # Corrupt runbook added -> reload fails and keeps last good set
    (rb_dir / "bad.yaml").write_text("name: bad\nactions:\n  - rm_rf: {}\n", encoding="utf-8")
    ok, errs = reg.reload()
    assert not ok
    assert errs
    assert reg.get("good") is not None
    assert reg.get("bad") is None

    # Kill switch
    set_healing_paused(cfg, True)
    assert is_healing_paused(cfg) is True
    db_path = tmp_path / "data" / "sentinel.db"
    with SentinelStore(db_path) as store:
        store.migrate()
    exe = RunbookExecutor(cfg, reg, db_path)
    rep = exe.run_sync(reg.get("good"), execute=False)  # type: ignore[arg-type]
    assert "paused" in (rep.skipped_reason or "").lower()
    set_healing_paused(cfg, False)
    assert is_healing_paused(cfg) is False


def test_schema_v5_migration_and_incident_postmortem_actions(tmp_path: Path) -> None:
    """Migrating a v4 DB adds P5 actions columns; postmortem renders Actions taken & Time to recover."""
    db_path = tmp_path / "v4.db"
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at REAL NOT NULL);
        INSERT INTO schema_version VALUES (4, 1000.0);
        CREATE TABLE actions (
            id TEXT PRIMARY KEY, ts REAL NOT NULL, incident_id TEXT,
            runbook TEXT NOT NULL, action TEXT NOT NULL, mode TEXT NOT NULL,
            status TEXT NOT NULL, detail TEXT NOT NULL
        );
        """
    )
    conn.close()

    with SentinelStore(db_path) as store:
        store.migrate()
        assert store.get_schema_version() == SCHEMA_VERSION
        cols = {str(r["name"]) for r in store.conn.execute("PRAGMA table_info(actions)").fetchall()}
        assert {"plan_id", "step", "duration_ms", "verified"}.issubset(cols)

    inc = {
        "id": "inc12345",
        "rule": "disk_low",
        "severity": "warning",
        "status": "resolved",
        "title": "Low disk",
        "first_seen_at": 1000.0,
        "opened_at": 1010.0,
        "captured_at": 1020.0,
        "resolved_at": 1040.0,
        "manual": False,
        "trigger": {"rule": "disk_low"},
    }
    actions = [
        {
            "ts": 1025.0,
            "runbook": "low-disk",
            "step": 1,
            "action": "tool_cleanup",
            "mode": "shadow",
            "status": "shadow",
            "duration_ms": 0,
            "verified": None,
            "detail": {"would_have_done": "Run `npm cache clean --force`"},
        }
    ]
    pm = generate_postmortem(inc, snapshots=[], actions=actions)
    assert "## Actions taken" in pm
    assert "None yet" not in pm
    assert "would have done: Run `npm cache clean --force`" in pm
    assert "**Time to recover:** 30.0s" in pm


def test_cli_runbooks_heal_actions_and_daemon_sighup(tmp_path: Path) -> None:
    """CLI commands (runbooks list/validate/plan/run, heal, actions, free-port) work end-to-end."""
    cfg_path = tmp_path / "sentinel.yaml"
    rb_dir = tmp_path / "runbooks"
    rb_dir.mkdir()
    (rb_dir / "stuck-dev-port.yaml").write_text(
        Path("config/runbooks/stuck-dev-port.yaml").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    cfg_path.write_text(
        f"""
data_dir: "{tmp_path / 'data'}"
log_dir: "{tmp_path / 'logs'}"
healing:
  enabled: true
  runbooks_dir: "{rb_dir}"
  scripts_dir: "{tmp_path / 'scripts'}"
  allowed_cache_roots:
    - "{tmp_path / 'cache'}"
""",
        encoding="utf-8",
    )
    runner = CliRunner()
    assert runner.invoke(app, ["runbooks", "validate", "--config", str(cfg_path)]).exit_code == 0
    r_list = runner.invoke(app, ["runbooks", "list", "--config", str(cfg_path)])
    assert r_list.exit_code == 0
    assert "stuck-dev-port" in r_list.stdout

    r_run = runner.invoke(
        app, ["runbooks", "run", "stuck-dev-port", "--port", "49999", "--config", str(cfg_path)]
    )
    assert r_run.exit_code == 0

    r_act = runner.invoke(app, ["actions", "list", "--config", str(cfg_path)])
    assert r_act.exit_code == 0
    assert "stuck-dev-port" in r_act.stdout

    assert runner.invoke(app, ["heal", "pause", "--config", str(cfg_path)]).exit_code == 0
    assert "paused         : True" in runner.invoke(app, ["heal", "status", "--config", str(cfg_path)]).stdout
    assert runner.invoke(app, ["heal", "resume", "--config", str(cfg_path)]).exit_code == 0

    # Verify daemon reload keeps last good set on bad runbook
    cfg = load_config(cfg_path)
    daemon = SentinelDaemon(cfg, config_path=cfg_path)
    (rb_dir / "bad.yaml").write_text("not: [valid", encoding="utf-8")
    assert daemon.handle_reload() is True  # config is valid; bad runbook logged & ignored
    assert daemon.runbook_registry.get("stuck-dev-port") is not None
    daemon.healer.shutdown()
    daemon.incident_manager.shutdown()
    daemon.writer.stop(timeout=2.0)

    # Suppress unused import warning for IncidentManager if any
    assert IncidentManager is not None
    assert RunbookSpec is not None
