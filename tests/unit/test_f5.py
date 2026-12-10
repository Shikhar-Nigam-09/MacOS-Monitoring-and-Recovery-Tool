"""Unit tests for F5: sanitized bundle/DB export, CLI export-db, and demo seeder."""

from __future__ import annotations

import gzip
import importlib.util
import stat
import time
import zipfile
from pathlib import Path

from typer.testing import CliRunner

from sentinel.cli import app
from sentinel.export import export_incident_bundle, export_sanitized_db, sanitize_text
from sentinel.store.db import SentinelStore


def test_sanitize_text_redacts_secrets_and_paths() -> None:
    raw = "Authorization: Bearer super_secret_tok_123 path=/Users/alice/projects/app API_KEY=xyz987"
    cleaned = sanitize_text(raw, anonymize_host=True)
    assert "super_secret_tok_123" not in cleaned
    assert "xyz987" not in cleaned
    assert "/Users/<USER>/projects/app" in cleaned
    assert "Authorization: ***REDACTED***" in cleaned


def test_export_incident_bundle_preserves_nested_gz_paths_and_0600(tmp_path: Path) -> None:
    bdir = tmp_path / "bundle"
    (bdir / "logs").mkdir(parents=True)
    (bdir / "postmortem.md").write_text(
        "Failed with token=my_secret_value in /Users/bob/app",
        encoding="utf-8",
    )
    with gzip.open(bdir / "logs" / "backend.log.gz", "wb") as gz:
        gz.write(b"Authorization: Bearer topsecret999\n")

    out_zip = tmp_path / "out.zip"
    export_incident_bundle(bdir, out_zip, sanitize=True)

    assert (out_zip.stat().st_mode & 0o777) == 0o600
    with zipfile.ZipFile(out_zip, "r") as zf:
        names = set(zf.namelist())
        assert "postmortem.md" in names
        assert "logs/backend.log" in names
        pm = zf.read("postmortem.md").decode("utf-8")
        log_txt = zf.read("logs/backend.log").decode("utf-8")
        assert "my_secret_value" not in pm
        assert "/Users/<USER>/app" in pm
        assert "topsecret999" not in log_txt


def test_export_sanitized_db_vacuums_secrets_and_sets_0600(tmp_path: Path) -> None:
    db_path = tmp_path / "sentinel.db"
    now = time.time()
    with SentinelStore(db_path) as store:
        store.insert_event(
            now,
            source="test",
            level="error",
            message="Leak at /Users/charlie/work token=very_secret_db_token_42",
        )
        store.insert_action(
            {
                "id": "act-1",
                "ts": now,
                "incident_id": None,
                "plan_id": "p1",
                "step": 1,
                "runbook": "rb",
                "action": "notify",
                "mode": "shadow",
                "status": "ok",
                "duration_ms": 1,
                "verified": True,
                "detail": "Authorization: Bearer another_secret_99",
            }
        )
        store.conn.commit()

    out_db = tmp_path / "sanitized.db"
    export_sanitized_db(db_path, out_db, anonymize_host=True)

    assert stat.S_IMODE(out_db.stat().st_mode) == 0o600
    raw_bytes = out_db.read_bytes()
    assert b"very_secret_db_token_42" not in raw_bytes
    assert b"another_secret_99" not in raw_bytes
    assert b"/Users/charlie" not in raw_bytes


def test_cli_export_db_command(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    log_dir = tmp_path / "logs"
    data_dir.mkdir()
    log_dir.mkdir()
    cfg_file = tmp_path / "sentinel.yaml"
    cfg_file.write_text(f"data_dir: {data_dir}\nlog_dir: {log_dir}\n", encoding="utf-8")

    with SentinelStore(data_dir / "sentinel.db") as store:
        store.insert_event(
            time.time(), source="cli", level="info", message="API_KEY=cli_secret_777"
        )
        store.conn.commit()

    out_db = tmp_path / "cli_out.db"
    runner = CliRunner()
    res = runner.invoke(app, ["export-db", "--config", str(cfg_file), "--output", str(out_db)])
    assert res.exit_code == 0, res.output
    assert out_db.exists()
    assert b"cli_secret_777" not in out_db.read_bytes()


def test_seed_demo_creates_isolated_db_and_bundles(tmp_path: Path) -> None:
    seed_path = Path(__file__).resolve().parents[2] / "scripts" / "seed_demo.py"
    spec = importlib.util.spec_from_file_location("seed_demo", seed_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    demo_dir = tmp_path / "demo_env"
    info = mod.seed_demo(demo_dir, port=8799)
    assert Path(info["config"]).exists()
    db_path = Path(info["db_path"])
    assert db_path.exists()
    with SentinelStore(db_path) as store:
        incidents = store.list_incidents(status="all")
        assert len(incidents) == 3
        for inc in incidents:
            assert inc["bundle_path"] and Path(str(inc["bundle_path"])).exists()
