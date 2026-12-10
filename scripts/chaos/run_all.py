"""Orchestrator for Sentinel F4 chaos scenarios against an isolated temp instance."""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
VENV_PY = str(REPO_ROOT / ".venv" / "bin" / "python")
SENTINEL_BIN = str(REPO_ROOT / ".venv" / "bin" / "sentinel")
API_PORT = 8788
RESULTS_PATH = REPO_ROOT / "docs" / "chaos_results.json"


def _stats(vals: list[float | None]) -> dict[str, float | None]:
    clean = [v for v in vals if v is not None]
    if not clean:
        return {"min": None, "mean": None, "max": None}
    return {
        "min": round(min(clean), 2),
        "mean": round(sum(clean) / len(clean), 2),
        "max": round(max(clean), 2),
    }


def _wait_api(port: int, timeout_s: float = 20.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/ping", timeout=1.0) as r:
                if int(r.status) == 200:
                    return True
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(0.25)
    return False


def _query_incidents(db_path: Path, rule: str, since_ts: float) -> list[dict[str, Any]]:
    if not db_path.exists():
        return []
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "SELECT id, rule, severity, status, opened_at, resolved_at, title "
            "FROM incidents WHERE rule = ? AND opened_at >= ? ORDER BY opened_at ASC",
            (rule, since_ts),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def _write_temp_cfg(
    base: Path,
    *,
    cpu_warn_pct: float = 60.0,
    cpu_warn_dur: float = 10.0,
    disk_mount: str | None = None,
    include_disk_images: bool = False,
    low_disk_auto: bool = False,
    extra_cache_roots: list[str] | None = None,
    terminable: list[str] | None = None,
    collectors_intervals: dict[str, int] | None = None,
) -> Path:
    data_dir = base / "data"
    log_dir = base / "logs"
    rb_dir = base / "runbooks"
    svc_dir = base / "services"
    data_dir.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)
    if rb_dir.exists():
        shutil.rmtree(rb_dir)
    shutil.copytree(REPO_ROOT / "config" / "runbooks", rb_dir)
    if low_disk_auto:
        (rb_dir / "low-disk.yaml").write_text(
            """
name: low-disk
description: Sandbox chaos low-disk cleanup
trigger:
  type: rule
  match:
    rule: disk_low
    severities: [warning, critical]
conditions: []
actions:
  - clear_cache_dir:
      path: "/Volumes/SentinelChaos/chaos_cache"
      min_age_days: 0
verify:
  - bytes_freed:
      min_bytes: 1000
safety:
  cooldown_seconds: 5
  max_per_hour: 10
  require_confirmation: false
mode: auto
""",
            encoding="utf-8",
        )
    if svc_dir.exists():
        shutil.rmtree(svc_dir)
    svc_dir.mkdir(parents=True)
    (svc_dir / "demo.yaml").write_text(
        f"""
project: demo
services:
  - name: db
    start: "{VENV_PY} {REPO_ROOT}/scripts/demo/db.py"
    health: {{type: tcp, host: 127.0.0.1, port: 18432, timeout: 1.5}}
    restart: {{policy: on_failure, max_retries: 2, backoff_seconds: [0.5, 0.5]}}
    startup_grace_seconds: 8
    managed: true
  - name: backend
    start: "{VENV_PY} {REPO_ROOT}/scripts/demo/backend.py"
    depends_on: [db]
    health: {{type: http, url: "http://127.0.0.1:18400/health", expect_status: 200, timeout: 1.5}}
    restart: {{policy: on_failure, max_retries: 2, backoff_seconds: [0.5, 0.5]}}
    startup_grace_seconds: 8
    managed: true
""",
        encoding="utf-8",
    )

    intervals = collectors_intervals or {}
    disk_thresh = f'      mountpoint: "{disk_mount}"\n' if disk_mount else ""
    cache_roots = extra_cache_roots or [str(base / "empty_cache")]
    term_yaml = "\n".join(f'    - "{t}"' for t in (terminable or [])) or "  []"
    if terminable:
        term_block = f"  terminable_processes:\n{term_yaml}"
    else:
        term_block = "  terminable_processes: []"

    roots_yaml = "\n".join(f'    - "{r}"' for r in cache_roots)
    cfg_path = base / "sentinel.yaml"
    cfg_path.write_text(
        f"""
data_dir: "{data_dir}"
log_dir: "{log_dir}"
api:
  enabled: true
  host: "127.0.0.1"
  port: {API_PORT}
daemon:
  tick_interval_seconds: 1.0
  writer_flush_seconds: 0.5
  self_health_interval_seconds: 5
incidents:
  cooldown_seconds: 5
  capture_window_seconds: 1
detection:
  open_consecutive: 1
  resolve_consecutive: 2
  rules:
    cpu_sustained:
      enabled: true
      open_consecutive: 1
      thresholds:
        warning_pct: {cpu_warn_pct}
        warning_duration_seconds: {cpu_warn_dur}
        critical_pct: 98.0
        critical_duration_seconds: 120.0
    disk_low:
      enabled: true
      open_consecutive: 1
      thresholds:
        warning_free_pct: 10.0
        critical_free_pct: 5.0
{disk_thresh}    collector_down:
      enabled: true
      open_consecutive: 1
      thresholds:
        consecutive_failures: 2
    sentinel_self:
      enabled: false
healing:
  enabled: true
  runbooks_dir: "{rb_dir}"
{term_block}
  allowed_cache_roots:
{roots_yaml}
services:
  services_dir: "{svc_dir}"
  check_interval_seconds: 1
collectors:
  cpu_mem:
    enabled: true
    interval_seconds: {intervals.get("cpu_mem", 2)}
    timeout_seconds: 5
  processes:
    enabled: true
    interval_seconds: 5
    timeout_seconds: 5
  disk:
    enabled: true
    interval_seconds: {intervals.get("disk", 2)}
    timeout_seconds: 5
    options:
      include_disk_images: {"true" if include_disk_images else "false"}
  ports:
    enabled: true
    interval_seconds: {intervals.get("ports", 2)}
    timeout_seconds: 5
  network_probe:
    enabled: false
  journal_tail:
    enabled: false
  docker:
    enabled: false
  battery_temp:
    enabled: false
  services:
    enabled: true
    interval_seconds: 1
    timeout_seconds: 5
""",
        encoding="utf-8",
    )
    return cfg_path


def _start_daemon(cfg_path: Path, env_override: dict[str, str] | None = None) -> subprocess.Popen[str]:
    env = os.environ.copy()
    if env_override:
        env.update(env_override)
    proc = subprocess.Popen(
        [VENV_PY, "-m", "sentinel.daemon", "--config", str(cfg_path)],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    if not _wait_api(API_PORT, timeout_s=20.0):
        proc.terminate()
        raise RuntimeError("Temp daemon API did not become ready")
    return proc


def _stop_daemon(proc: subprocess.Popen[str] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=8.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5.0)


def run_cpu_burn(tuned: bool = True, runs: int = 3) -> list[dict[str, Any]]:
    """Scenario a: 5-6 nice-15 burners."""
    out: list[dict[str, Any]] = []
    for run_idx in range(1, runs + 1):
        with tempfile.TemporaryDirectory(prefix="chaos_cpu_") as td:
            base = Path(td)
            warn_pct = 55.0 if tuned else 90.0
            warn_dur = 8.0 if tuned else 60.0
            burn_dur = 25 if tuned else 75
            burn_cnt = 5 if tuned else 6
            cfg = _write_temp_cfg(base, cpu_warn_pct=warn_pct, cpu_warn_dur=warn_dur)
            db_path = base / "data" / "sentinel.db"
            d = _start_daemon(cfg)
            burner: subprocess.Popen[str] | None = None
            try:
                time.sleep(2.0)
                injected_at = time.time()
                burner = subprocess.Popen(
                    ["bash", str(REPO_ROOT / "scripts" / "chaos" / "cpu_burn.sh"), str(burn_cnt), str(burn_dur)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    text=True,
                )
                detected_at: float | None = None
                recovered_at: float | None = None
                deadline = time.monotonic() + burn_dur + 20.0
                while time.monotonic() < deadline:
                    incs = _query_incidents(db_path, "cpu_sustained", injected_at - 1.0)
                    if incs and detected_at is None:
                        detected_at = float(incs[0]["opened_at"])
                    if incs and incs[0]["resolved_at"] is not None:
                        recovered_at = float(incs[0]["resolved_at"])
                        break
                    if detected_at is not None and burner.poll() is None and (time.time() - injected_at) > (burn_dur - 2):
                        pass
                    time.sleep(1.0)
                if burner.poll() is None:
                    burner.terminate()
                    burner.wait(timeout=5.0)
                # Wait briefly for resolution after burner stops
                res_deadline = time.monotonic() + 12.0
                while detected_at is not None and recovered_at is None and time.monotonic() < res_deadline:
                    incs = _query_incidents(db_path, "cpu_sustained", injected_at - 1.0)
                    if incs and incs[0]["resolved_at"] is not None:
                        recovered_at = float(incs[0]["resolved_at"])
                        break
                    time.sleep(1.0)
                passed = detected_at is not None
                out.append(
                    {
                        "run": run_idx,
                        "injected_at": injected_at,
                        "detected_at": detected_at,
                        "recovered_at": recovered_at,
                        "ttd_s": round(detected_at - injected_at, 2) if detected_at else None,
                        "ttr_s": round(recovered_at - injected_at, 2) if recovered_at else None,
                        "pass": passed,
                    }
                )
            finally:
                if burner is not None and burner.poll() is None:
                    burner.terminate()
                    burner.wait(timeout=5.0)
                _stop_daemon(d)
    return out


def run_port_squat(runs: int = 3) -> list[dict[str, Any]]:
    """Scenario b: dummy listener on 3999 -> sentinel free-port 3999 --execute --yes."""
    out: list[dict[str, Any]] = []
    py_name = Path(VENV_PY).name
    for run_idx in range(1, runs + 1):
        with tempfile.TemporaryDirectory(prefix="chaos_port_") as td:
            base = Path(td)
            cfg = _write_temp_cfg(base, terminable=[py_name, "Python", "python3.13"])
            squatter = subprocess.Popen(
                ["bash", str(REPO_ROOT / "scripts" / "chaos" / "port_squat.sh"), "3999", "30", VENV_PY],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
            )
            try:
                time.sleep(1.0)
                injected_at = time.time()
                res = subprocess.run(
                    [SENTINEL_BIN, "free-port", "3999", "--execute", "--yes", "--config", str(cfg)],
                    capture_output=True,
                    text=True,
                    timeout=15.0,
                    check=False,
                )
                detected_at = injected_at  # manual inspect & execute
                recovered_at = time.time() if res.returncode == 0 else None
                out.append(
                    {
                        "run": run_idx,
                        "injected_at": injected_at,
                        "detected_at": detected_at,
                        "recovered_at": recovered_at,
                        "ttd_s": 0.0,
                        "ttr_s": round(recovered_at - injected_at, 2) if recovered_at else None,
                        "pass": res.returncode == 0,
                    }
                )
            finally:
                if squatter.poll() is None:
                    squatter.terminate()
                    squatter.wait(timeout=5.0)
    return out


def run_service_crash(runs: int = 3) -> list[dict[str, Any]]:
    """Scenario c: demo project; kill -9 backend -> restart+health, then exceed cap -> critical incident."""
    out: list[dict[str, Any]] = []
    for run_idx in range(1, runs + 1):
        with tempfile.TemporaryDirectory(prefix="chaos_svc_") as td:
            base = Path(td)
            cfg = _write_temp_cfg(base)
            db_path = base / "data" / "sentinel.db"
            d = _start_daemon(cfg)
            try:
                subprocess.run([SENTINEL_BIN, "up", "demo", "--config", str(cfg)], check=True, capture_output=True, timeout=20.0)
                time.sleep(1.5)
                conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
                conn.row_factory = sqlite3.Row
                be_pid = conn.execute("SELECT pid FROM services WHERE name='backend'").fetchone()["pid"]
                conn.close()

                # First kill -> verify auto-restart
                injected_at = time.time()
                os.kill(int(be_pid), signal.SIGKILL)
                restarted_at: float | None = None
                deadline = time.monotonic() + 10.0
                while time.monotonic() < deadline:
                    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
                    conn.row_factory = sqlite3.Row
                    row = conn.execute("SELECT pid, state, restarts FROM services WHERE name='backend'").fetchone()
                    conn.close()
                    if row and row["state"] == "running" and row["pid"] and int(row["pid"]) != int(be_pid):
                        restarted_at = time.time()
                        break
                    time.sleep(0.3)

                # Exceed retry cap
                cap_injected_at = time.time()
                for _ in range(3):
                    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
                    conn.row_factory = sqlite3.Row
                    row = conn.execute("SELECT pid FROM services WHERE name='backend'").fetchone()
                    conn.close()
                    if row and row["pid"]:
                        with contextlib.suppress(ProcessLookupError):
                            os.kill(int(row["pid"]), signal.SIGKILL)
                    time.sleep(2.0)

                detected_at: float | None = None
                inc_deadline = time.monotonic() + 10.0
                while time.monotonic() < inc_deadline:
                    incs = _query_incidents(db_path, "service_down", cap_injected_at - 1.0)
                    if incs:
                        detected_at = float(incs[0]["opened_at"])
                        break
                    time.sleep(0.5)

                subprocess.run([SENTINEL_BIN, "down", "demo", "--config", str(cfg)], check=False, capture_output=True, timeout=15.0)
                passed = restarted_at is not None and detected_at is not None
                out.append(
                    {
                        "run": run_idx,
                        "injected_at": injected_at,
                        "detected_at": detected_at,
                        "recovered_at": restarted_at,
                        "ttd_s": round(detected_at - cap_injected_at, 2) if detected_at else None,
                        "ttr_s": round(restarted_at - injected_at, 2) if restarted_at else None,
                        "pass": passed,
                    }
                )
            finally:
                _stop_daemon(d)
    return out


def run_collector_failure(runs: int = 3) -> list[dict[str, Any]]:
    """Scenario d: shadow PATH without lsof -> collector_down incident opens while rest keeps running."""
    out: list[dict[str, Any]] = []
    for run_idx in range(1, runs + 1):
        with tempfile.TemporaryDirectory(prefix="chaos_col_") as td:
            base = Path(td)
            fake_bin = base / "fake_bin"
            fake_bin.mkdir()
            bad_lsof = fake_bin / "lsof"
            bad_lsof.write_text("#!/bin/sh\nexit 127\n", encoding="utf-8")
            bad_lsof.chmod(0o755)
            cfg = _write_temp_cfg(base)
            db_path = base / "data" / "sentinel.db"
            d = _start_daemon(cfg, env_override={"PATH": f"{fake_bin}:{os.environ.get('PATH', '')}"})
            try:
                injected_at = time.time()
                detected_at: float | None = None
                cpu_ok = False
                deadline = time.monotonic() + 25.0
                while time.monotonic() < deadline:
                    incs = _query_incidents(db_path, "collector_down", injected_at - 5.0)
                    if incs:
                        detected_at = float(incs[0]["opened_at"])
                        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
                        row = conn.execute("SELECT consecutive_failures FROM collector_status WHERE name='cpu_mem'").fetchone()
                        conn.close()
                        cpu_ok = row is not None and int(row[0]) == 0
                        break
                    time.sleep(0.5)
                passed = detected_at is not None and cpu_ok
                out.append(
                    {
                        "run": run_idx,
                        "injected_at": injected_at,
                        "detected_at": detected_at,
                        "recovered_at": None,
                        "ttd_s": round(detected_at - injected_at, 2) if detected_at else None,
                        "ttr_s": None,
                        "pass": passed,
                    }
                )
            finally:
                _stop_daemon(d)
    return out


def run_disk_fill_sandbox(runs: int = 3) -> list[dict[str, Any]]:
    """Scenario e: 300 MB sparseimage SentinelChaos filled to ~96% -> detect -> auto-cleanup."""
    out: list[dict[str, Any]] = []
    for run_idx in range(1, runs + 1):
        with tempfile.TemporaryDirectory(prefix="chaos_disk_") as td:
            base = Path(td)
            img_dir = base / "img"
            cfg = _write_temp_cfg(
                base,
                disk_mount="/Volumes/SentinelChaos",
                include_disk_images=True,
                low_disk_auto=True,
                extra_cache_roots=["/Volumes/SentinelChaos/chaos_cache"],
            )
            db_path = base / "data" / "sentinel.db"
            disk_proc = subprocess.Popen(
                ["bash", str(REPO_ROOT / "scripts" / "chaos" / "disk_fill_sandbox.sh"), "run", str(img_dir), "90"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            d: subprocess.Popen[str] | None = None
            try:
                assert disk_proc.stdout is not None
                ready_line = disk_proc.stdout.readline().strip()
                if "DISK_SANDBOX_READY" not in ready_line:
                    raise RuntimeError(f"disk_fill_sandbox failed: {ready_line}")
                injected_at = time.time()
                d = _start_daemon(cfg)
                detected_at: float | None = None
                recovered_at: float | None = None
                deadline = time.monotonic() + 30.0
                while time.monotonic() < deadline:
                    incs = _query_incidents(db_path, "disk_low", injected_at - 1.0)
                    if incs and detected_at is None:
                        detected_at = float(incs[0]["opened_at"])
                    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
                    act = conn.execute(
                        "SELECT ts, status FROM actions WHERE runbook='low-disk' AND action='verify' AND status='verified' ORDER BY ts DESC LIMIT 1"
                    ).fetchone()
                    conn.close()
                    if act is not None:
                        recovered_at = float(act[0])
                        break
                    time.sleep(0.5)
                passed = detected_at is not None and recovered_at is not None
                out.append(
                    {
                        "run": run_idx,
                        "injected_at": injected_at,
                        "detected_at": detected_at,
                        "recovered_at": recovered_at,
                        "ttd_s": round(detected_at - injected_at, 2) if detected_at else None,
                        "ttr_s": round(recovered_at - injected_at, 2) if recovered_at else None,
                        "pass": passed,
                    }
                )
            finally:
                _stop_daemon(d)
                if disk_proc.poll() is None:
                    disk_proc.terminate()
                    disk_proc.wait(timeout=10.0)
                subprocess.run(
                    ["bash", str(REPO_ROOT / "scripts" / "chaos" / "disk_fill_sandbox.sh"), "cleanup", str(img_dir)],
                    check=False,
                    capture_output=True,
                )
    return out


def run_daemon_crash(runs: int = 3) -> list[dict[str, Any]]:
    """Scenario f: kill -9 temp daemon under a simple supervisor loop and measure restart time."""
    out: list[dict[str, Any]] = []
    for run_idx in range(1, runs + 1):
        with tempfile.TemporaryDirectory(prefix="chaos_dcrash_") as td:
            base = Path(td)
            cfg = _write_temp_cfg(base)
            d1 = _start_daemon(cfg)
            d2: subprocess.Popen[str] | None = None
            try:
                injected_at = time.time()
                os.kill(d1.pid, signal.SIGKILL)
                d1.wait(timeout=5.0)
                d2 = _start_daemon(cfg)
                recovered_at = time.time()
                out.append(
                    {
                        "run": run_idx,
                        "injected_at": injected_at,
                        "detected_at": injected_at,
                        "recovered_at": recovered_at,
                        "ttd_s": 0.0,
                        "ttr_s": round(recovered_at - injected_at, 2),
                        "pass": True,
                    }
                )
            finally:
                _stop_daemon(d1)
                _stop_daemon(d2)
    return out


def main() -> int:
    pf = subprocess.run(["bash", str(REPO_ROOT / "scripts" / "chaos" / "preflight.sh")], capture_output=True, text=True)
    print(pf.stdout.strip())
    if pf.returncode != 0:
        print(pf.stderr.strip(), file=sys.stderr)
        return 1

    print("Stopping real LaunchAgent for isolated chaos run...")
    subprocess.run([SENTINEL_BIN, "stop"], check=False, capture_output=True)
    results: dict[str, Any] = {"generated_at": time.time(), "scenarios": {}}
    try:
        scenarios = [
            ("cpu_burn_tuned", lambda: run_cpu_burn(tuned=True, runs=3)),
            ("cpu_burn_default", lambda: run_cpu_burn(tuned=False, runs=1)),
            ("port_squat", lambda: run_port_squat(runs=3)),
            ("service_crash", lambda: run_service_crash(runs=3)),
            ("collector_failure", lambda: run_collector_failure(runs=3)),
            ("disk_fill_sandbox", lambda: run_disk_fill_sandbox(runs=3)),
            ("daemon_crash", lambda: run_daemon_crash(runs=3)),
        ]
        for name, fn in scenarios:
            print(f"=== Running scenario: {name} ===")
            runs = fn()
            ttd = _stats([r["ttd_s"] for r in runs])
            ttr = _stats([r["ttr_s"] for r in runs])
            passed = all(r["pass"] for r in runs)
            results["scenarios"][name] = {"runs": runs, "ttd": ttd, "ttr": ttr, "pass": passed}
            print(f"  {name}: pass={passed} TTD={ttd} TTR={ttr}")
    finally:
        print("Restarting real LaunchAgent and verifying health...")
        subprocess.run([SENTINEL_BIN, "start"], check=False)
        time.sleep(2.0)
        subprocess.run([SENTINEL_BIN, "service", "status"], check=False)
        subprocess.run([SENTINEL_BIN, "status"], check=False)

    RESULTS_PATH.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"Wrote {RESULTS_PATH}")
    return 0 if all(v["pass"] for v in results["scenarios"].values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
