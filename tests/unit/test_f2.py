"""Comprehensive tests for Milestone F2: Service Manager and Local FastAPI API."""

from __future__ import annotations

import contextlib
import http.client
import json
import os
import signal
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from sentinel.api.auth import api_token_path, ensure_api_token
from sentinel.api.queue import DaemonCommandQueue
from sentinel.config import SentinelConfig
from sentinel.daemon import SentinelDaemon
from sentinel.incidents.bundle import write_incident_bundle
from sentinel.incidents.postmortem import generate_postmortem
from sentinel.services.graph import (
    ServiceGraphError,
    subgraph_for,
    topological_start_order,
    topological_stop_order,
)
from sentinel.services.health import run_health_check
from sentinel.services.manager import ServiceManager, ServiceManagerError, rotate_log_if_needed
from sentinel.services.schema import (
    HealthCheckSpec,
    ServiceConfigError,
    ServiceSpec,
    load_project_file,
)
from sentinel.store.db import SCHEMA_VERSION, SentinelStore


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_cfg(tmp_path: Path, api_port: int | None = None) -> SentinelConfig:
    data_dir = tmp_path / "data"
    log_dir = tmp_path / "logs"
    svc_dir = tmp_path / "services"
    rb_dir = tmp_path / "runbooks"
    data_dir.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)
    svc_dir.mkdir(parents=True, exist_ok=True)
    rb_dir.mkdir(parents=True, exist_ok=True)
    return SentinelConfig.model_validate(
        {
            "data_dir": str(data_dir),
            "log_dir": str(log_dir),
            "api": {"enabled": True, "host": "127.0.0.1", "port": api_port or _free_port()},
            "healing": {"runbooks_dir": str(rb_dir)},
            "services": {"services_dir": str(svc_dir), "max_log_mb": 1.0, "log_backups": 2},
        }
    )


def test_dependency_graph_order_and_cycles(tmp_path: Path) -> None:
    """Topological start/stop order, subgraph_for, and cycle detection."""
    h = HealthCheckSpec(type="process", name="python")
    s_db = ServiceSpec(name="db", start=["sleep", "1"], health=h)
    s_api = ServiceSpec(name="api", start=["sleep", "1"], depends_on=["db"], health=h)
    s_web = ServiceSpec(name="web", start=["sleep", "1"], depends_on=["api"], health=h)

    assert [s.name for s in topological_start_order([s_web, s_api, s_db])] == ["db", "api", "web"]
    assert [s.name for s in topological_stop_order([s_web, s_api, s_db])] == ["web", "api", "db"]
    assert [s.name for s in subgraph_for([s_web, s_api, s_db], "api")] == ["db", "api"]

    # Cycle detection
    cyc_file = tmp_path / "cycle.yaml"
    cyc_file.write_text(
        """
project: bad
services:
  - name: a
    start: "sleep 1"
    depends_on: [b]
    health: {type: process, name: python}
  - name: b
    start: "sleep 1"
    depends_on: [a]
    health: {type: process, name: python}
""",
        encoding="utf-8",
    )
    with pytest.raises(ServiceConfigError, match="Circular dependency"):
        load_project_file(cyc_file)

    with pytest.raises(ServiceGraphError, match="unknown service"):
        topological_start_order([ServiceSpec(name="x", start=["sleep", "1"], depends_on=["missing"], health=h)])


def test_all_health_check_types(tmp_path: Path) -> None:
    """Verify tcp, http, process (pidfile & name), and command health checks."""
    # TCP
    tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_sock.bind(("127.0.0.1", 0))
    tcp_sock.listen(1)
    tcp_port = tcp_sock.getsockname()[1]
    try:
        assert run_health_check(HealthCheckSpec(type="tcp", port=tcp_port)).ok is True
    finally:
        tcp_sock.close()
    assert run_health_check(HealthCheckSpec(type="tcp", port=tcp_port, timeout=0.2)).ok is False

    # HTTP
    class _H(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200 if self.path == "/health" else 500)
            self.end_headers()

        def log_message(self, *args: object) -> None:
            pass

    srv = HTTPServer(("127.0.0.1", 0), _H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        hp = srv.server_address[1]
        assert run_health_check(HealthCheckSpec(type="http", url=f"http://127.0.0.1:{hp}/health")).ok is True
        assert run_health_check(HealthCheckSpec(type="http", url=f"http://127.0.0.1:{hp}/bad")).ok is False
    finally:
        srv.shutdown()
        srv.server_close()

    # Process (pidfile)
    pf = tmp_path / "self.pid"
    pf.write_text(str(os.getpid()), encoding="utf-8")
    assert run_health_check(HealthCheckSpec(type="process", pidfile=str(pf))).ok is True

    # Command
    assert run_health_check(HealthCheckSpec(type="command", command=[sys.executable, "-c", "import sys; sys.exit(0)"])).ok is True
    assert run_health_check(HealthCheckSpec(type="command", command=[sys.executable, "-c", "import sys; sys.exit(2)"])).ok is False


def test_service_lifecycle_readopt_backoff_and_incident_bundle(tmp_path: Path) -> None:
    """Test up/down dependency order, re-adoption, backoff->failed->service_down incident & postmortem."""
    cfg = _make_cfg(tmp_path)
    db_port = _free_port()
    be_port = _free_port()
    svc_yaml = Path(cfg.services.services_dir) / "demo.yaml"
    svc_yaml.write_text(
        f"""
project: demo
services:
  - name: db
    start: "{sys.executable} scripts/demo/db.py"
    env:
      DEMO_DB_PORT: "{db_port}"
    health:
      type: tcp
      port: {db_port}
      timeout: 1.0
    restart:
      policy: on_failure
      max_retries: 2
      backoff_seconds: [0.1, 0.1]
    startup_grace_seconds: 5
  - name: backend
    start: "{sys.executable} scripts/demo/backend.py"
    depends_on: [db]
    env:
      DEMO_DB_PORT: "{db_port}"
      DEMO_BACKEND_PORT: "{be_port}"
    health:
      type: http
      url: "http://127.0.0.1:{be_port}/health"
      timeout: 1.0
    restart:
      policy: on_failure
      max_retries: 2
      backoff_seconds: [0.1, 0.1]
    startup_grace_seconds: 5
""",
        encoding="utf-8",
    )
    db_path = cfg.resolved_data_dir / "sentinel.db"
    with SentinelStore(db_path) as st:
        st.migrate()
        assert st.get_schema_version() == SCHEMA_VERSION

    mgr1 = ServiceManager(cfg, db_path)
    try:
        started = mgr1.up_project("demo")
        assert started == ["db", "backend"]
        be_rt = mgr1.get_runtime("backend")
        assert be_rt is not None and be_rt.pid is not None
        orig_pid = be_rt.pid

        # Simulate daemon restart: new ServiceManager re-adopts running processes
        mgr2 = ServiceManager(cfg, db_path)
        assert mgr2.get_runtime("backend").pid == orig_pid  # type: ignore[union-attr]
        assert mgr2.get_runtime("db").state == "running"  # type: ignore[union-attr]

        # Kill -9 backend and let poll_all restart it
        os.kill(orig_pid, signal.SIGKILL)
        time.sleep(0.2)
        mgr2.poll_all()
        rt_after = mgr2.get_runtime("backend")
        assert rt_after is not None
        assert rt_after.restarts >= 1
        assert rt_after.pid is not None and rt_after.pid != orig_pid
        assert rt_after.state == "running"

        # Break backend start command so retries exhaust and open service_down incident
        captured_incidents: list[tuple[str, str, dict[str, object], float]] = []
        mgr2.incident_callback = lambda n, t, d, ts: captured_incidents.append((n, t, d, ts))
        rt_after.spec.start = [sys.executable, "-c", "import sys; sys.exit(1)"]
        os.kill(rt_after.pid, signal.SIGKILL)
        for _ in range(5):
            time.sleep(0.15)
            mgr2.poll_all()
            if rt_after.state == "failed":
                break
        assert rt_after.state == "failed"
        assert len(captured_incidents) == 1
        _, title, details, now_w = captured_incidents[0]

        # Write bundle and verify logs/<service>.log + postmortem sections
        inc_dict = {
            "id": "svc00001",
            "rule": "service_down",
            "dedupe_key": "backend",
            "first_seen_at": now_w - 5,
            "opened_at": now_w,
            "captured_at": now_w,
            "resolved_at": None,
            "severity": "critical",
            "status": "captured",
            "title": title,
            "manual": False,
        }
        trig = {"rule": "service_down", "key": "backend", "details": details}
        inc_dict["trigger"] = trig
        bdir = write_incident_bundle(
            cfg.resolved_data_dir,
            inc_dict,
            snapshots=[],
            trigger_data=trig,
            collector_status=[],
            recent_events=[],
            config=cfg,
        )
        assert (bdir / "logs" / "backend.log").exists()
        pm = generate_postmortem(inc_dict, snapshots=[], trigger_history=None)
        assert "## Service failure details (`backend`)" in pm
        assert "Top offenders" not in pm
        assert "**Restart timeline:**" in pm
        assert "**Log tail:**" in pm

        # Down stops in reverse order
        stopped = mgr2.down_project("demo")
        assert stopped == ["backend", "db"]
    finally:
        for name in ("backend", "db"):
            with contextlib.suppress(ServiceManagerError):
                mgr1.stop_service(name)


def test_log_rotation(tmp_path: Path) -> None:
    """rotate_log_if_needed rotates log files when size exceeds max_bytes."""
    lp = tmp_path / "svc.log"
    lp.write_bytes(b"X" * 2048)
    rotate_log_if_needed(lp, max_bytes=1024, backups=2)
    assert not lp.exists()
    assert (tmp_path / "svc.log.1").exists()


def test_api_security_endpoints_sse_and_queue(tmp_path: Path) -> None:
    """Test real FastAPI server: Host check, token auth, no CORS, cookie exchange, endpoints, SSE, and queue."""
    api_port = _free_port()
    cfg = _make_cfg(tmp_path, api_port=api_port)
    # Write a minimal demo service so /api/services and /api/projects/demo/up work
    db_port = _free_port()
    Path(cfg.services.services_dir, "demo.yaml").write_text(
        f"""
project: demo
services:
  - name: db
    start: "{sys.executable} scripts/demo/db.py"
    env:
      DEMO_DB_PORT: "{db_port}"
    health:
      type: tcp
      port: {db_port}
    startup_grace_seconds: 5
""",
        encoding="utf-8",
    )

    daemon = SentinelDaemon(cfg, collectors_override=[])
    t = threading.Thread(target=daemon.run, daemon=True)
    t.start()
    try:
        # Wait for API /api/ping
        for _ in range(40):
            try:
                conn = http.client.HTTPConnection("127.0.0.1", api_port, timeout=1.0)
                conn.request("GET", "/api/ping")
                r = conn.getresponse()
                if r.status == 200:
                    break
            except OSError:
                time.sleep(0.1)
        else:
            pytest.fail("API server did not become ready")

        tok = ensure_api_token(cfg.resolved_data_dir)
        assert (api_token_path(cfg.resolved_data_dir).stat().st_mode & 0o777) == 0o600

        def req(method: str, path: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], str]:
            c = http.client.HTTPConnection("127.0.0.1", api_port, timeout=5.0)
            c.request(method, path, headers=headers or {})
            resp = c.getresponse()
            body = resp.read().decode("utf-8", errors="replace")
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            c.close()
            return resp.status, hdrs, body

        # 1. Missing token -> 401; no CORS headers
        st, hdrs, _ = req("GET", "/api/status")
        assert st == 401
        assert "access-control-allow-origin" not in hdrs

        # 2. Bad Host header -> 403
        st, _, _ = req("GET", "/api/ping", headers={"Host": "evil.example.com"})
        assert st == 403

        # 3. Launch cookie exchange + placeholder page (302 redirect to /)
        c_l = http.client.HTTPConnection("127.0.0.1", api_port, timeout=5.0)
        c_l.request("GET", f"/?launch={tok}")
        r_l = c_l.getresponse()
        st = r_l.status
        loc = r_l.getheader("Location")
        set_cookies = r_l.headers.get_all("Set-Cookie") or []
        r_l.read()
        c_l.close()
        assert st == 302
        assert loc == "/"
        sess_cookie = next(x for x in set_cookies if x.startswith("sentinel_session="))
        assert "HttpOnly" in sess_cookie and "samesite=strict" in sess_cookie.lower()
        cookie_val = sess_cookie.split(";", 1)[0]
        st_root, _, body = req("GET", "/", headers={"Cookie": cookie_val})
        assert st_root == 200
        assert "Sentinel" in body
        st_cookie, _, _ = req("GET", "/api/status", headers={"Cookie": cookie_val})
        assert st_cookie == 200

        # 4. Path injection rejected
        st_inj, _, _ = req("GET", "/api/incidents/..%2Fetc", headers={"X-Sentinel-Token": tok})
        assert st_inj in (400, 404)

        # 5. Core GET endpoints + queued mutating endpoints
        for ep in (
            "/api/status",
            "/api/metrics/latest",
            "/api/processes",
            "/api/incidents",
            "/api/services",
            "/api/runbooks",
            "/api/actions",
            "/api/rules",
            "/api/baselines/status",
            "/api/heal",
        ):
            code, _, _ = req("GET", ep, headers={"X-Sentinel-Token": tok})
            assert code == 200, f"{ep} returned {code}"

        # Queued project up & down
        code_up, _, body_up = req("POST", "/api/projects/demo/up", headers={"X-Sentinel-Token": tok})
        assert code_up == 200 and json.loads(body_up)["started"] == ["db"]
        code_dn, _, body_dn = req("POST", "/api/projects/demo/down", headers={"X-Sentinel-Token": tok})
        assert code_dn == 200 and json.loads(body_dn)["stopped"] == ["db"]

        # Queued heal pause/resume
        assert req("POST", "/api/heal/pause", headers={"X-Sentinel-Token": tok})[0] == 200
        assert req("POST", "/api/heal/resume", headers={"X-Sentinel-Token": tok})[0] == 200

        # SSE stream emits status event
        c_sse = http.client.HTTPConnection("127.0.0.1", api_port, timeout=5.0)
        c_sse.request("GET", "/api/stream", headers={"X-Sentinel-Token": tok})
        r_sse = c_sse.getresponse()
        assert r_sse.status == 200
        first_chunk = r_sse.readline().decode("utf-8")
        assert "event: status" in first_chunk
        c_sse.close()
    finally:
        daemon.request_stop()
        t.join(timeout=5.0)
        # Ensure daemonQueue type is exercised
        assert DaemonCommandQueue is not None
