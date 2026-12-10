"""FastAPI application for the local Sentinel API (127.0.0.1 only)."""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import json
import re
import secrets
import sqlite3
import time
from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Any, cast

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from markdown_it import MarkdownIt

from sentinel.api.auth import (
    validate_host_header,
    validate_safe_id,
    verify_origin_and_csrf,
    verify_token_or_cookie,
)
from sentinel.api.queue import DaemonCommandQueue
from sentinel.config import SentinelConfig
from sentinel.detect.rules import RULE_REGISTRY
from sentinel.heal.safety import build_safety_summary
from sentinel.profiler import TaskProfiler


@contextlib.contextmanager
def _ro_conn(db_path: Path) -> Any:
    if not db_path.exists():
        raise HTTPException(status_code=503, detail="Database not initialized yet")
    conn = sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


_CSP_HEADER = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
)
_MD_RENDERER = MarkdownIt("commonmark", {"html": False})
_DANGEROUS_HREF_RE = re.compile(r'href\s*=\s*"\s*(?:javascript|data|vbscript):[^"]*"', re.IGNORECASE)


def render_postmortem_html(md_text: str) -> str:
    """Render postmortem markdown to safe HTML (raw HTML disabled, dangerous hrefs stripped)."""
    rendered = _MD_RENDERER.render(md_text)
    return _DANGEROUS_HREF_RE.sub('href="#"', rendered)


def create_api_app(
    config: SentinelConfig,
    db_path: Path,
    api_token: str,
    cmd_queue: DaemonCommandQueue,
    web_dir: Path | None = None,
    profiler: TaskProfiler | None = None,
) -> FastAPI:
    """Create and configure the local-only FastAPI app (no CORS headers)."""
    app = FastAPI(title="Sentinel Local API", docs_url=None, redoc_url=None, openapi_url=None)
    status_path = config.resolved_data_dir / "daemon.status.json"
    resolved_web_dir = web_dir if web_dir is not None else Path("web")

    def _apply_security_headers(resp: Response) -> Response:
        resp.headers["Content-Security-Policy"] = _CSP_HEADER
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.middleware("http")
    async def _host_guard(request: Request, call_next: Any) -> Response:
        try:
            validate_host_header(request)
        except HTTPException as exc:
            return _apply_security_headers(
                Response(
                    content=json.dumps({"detail": exc.detail}),
                    status_code=exc.status_code,
                    media_type="application/json",
                )
            )
        if profiler is not None and not request.url.path.startswith("/api/stream"):
            with profiler.measure("api.request"):
                resp = cast(Response, await call_next(request))
        else:
            resp = cast(Response, await call_next(request))
        return _apply_security_headers(resp)

    def _auth(request: Request) -> None:
        auth_kind = verify_token_or_cookie(request, api_token)
        verify_origin_and_csrf(request, auth_kind, config.api.port)

    def _run_queued(cmd: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        res = cmd_queue.submit(cmd, payload=payload)
        if res.error is not None:
            raise HTTPException(status_code=res.status_code, detail=res.error)
        return res.result or {}

    @app.get("/", response_class=HTMLResponse)
    def root_page(launch: str | None = None) -> Response:
        if launch is not None:
            if not hmac.compare_digest(launch.strip(), api_token):
                raise HTTPException(status_code=403, detail="Invalid launch token")
            redir = RedirectResponse(url="/", status_code=302)
            redir.set_cookie(
                key="sentinel_session",
                value=api_token,
                httponly=True,
                samesite="strict",
                path="/",
            )
            redir.set_cookie(
                key="sentinel_csrf",
                value=secrets.token_urlsafe(24),
                httponly=True,
                samesite="strict",
                path="/",
            )
            return redir
        index_file = resolved_web_dir / "index.html"
        if index_file.exists():
            return HTMLResponse(content=index_file.read_text(encoding="utf-8"))
        return HTMLResponse(content="<!doctype html><html><body><h1>Sentinel API running</h1></body></html>")

    @app.get("/api/csrf", dependencies=[Depends(_auth)])
    def api_csrf(request: Request, response: Response) -> dict[str, str]:
        csrf_tok = request.cookies.get("sentinel_csrf") or secrets.token_urlsafe(24)
        response.set_cookie(
            key="sentinel_csrf",
            value=csrf_tok,
            httponly=True,
            samesite="strict",
            path="/",
        )
        return {"csrf_token": csrf_tok}

    @app.get("/api/ping")
    def api_ping() -> dict[str, Any]:
        return {"ok": True, "ts": time.time()}

    @app.get("/api/status", dependencies=[Depends(_auth)])
    def api_status() -> dict[str, Any]:
        if status_path.exists():
            try:
                loaded = json.loads(status_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    return loaded
            except (OSError, json.JSONDecodeError):
                pass
        return {"status": "unknown", "ts": time.time()}

    @app.get("/api/metrics/latest", dependencies=[Depends(_auth)])
    def api_metrics_latest() -> dict[str, Any]:
        with _ro_conn(db_path) as conn:
            rows = conn.execute(
                "SELECT m.name, m.ts, m.labels, m.value FROM metrics m "
                "INNER JOIN (SELECT name, MAX(id) AS max_id FROM metrics GROUP BY name) latest "
                "ON m.id = latest.max_id LIMIT 200"
            ).fetchall()
        return {"metrics": {str(r["name"]): dict(r) for r in rows}}

    @app.get("/api/metrics/series", dependencies=[Depends(_auth)])
    def api_metrics_series(
        metric: str = Query(..., min_length=1),
        from_ts: float | None = Query(None, alias="from"),
        to_ts: float | None = Query(None, alias="to"),
        step: int = Query(1, ge=1, le=300),
    ) -> dict[str, Any]:
        now = time.time()
        f_ts = from_ts if from_ts is not None else (now - 3600.0)
        t_ts = to_ts if to_ts is not None else now
        with _ro_conn(db_path) as conn:
            rows = conn.execute(
                "SELECT ts, labels, value FROM metrics "
                "WHERE name = ? AND ts >= ? AND ts <= ? ORDER BY ts ASC LIMIT 2000",
                (metric, f_ts, t_ts),
            ).fetchall()
        points = [dict(r) for i, r in enumerate(rows) if i % step == 0][:1000]
        return {"metric": metric, "points": points}

    @app.get("/api/processes", dependencies=[Depends(_auth)])
    def api_processes(limit: int = Query(20, ge=1, le=100)) -> dict[str, Any]:
        with _ro_conn(db_path) as conn:
            ts_row = conn.execute("SELECT MAX(ts) AS max_ts FROM process_samples").fetchone()
            if ts_row is None or ts_row["max_ts"] is None:
                return {"processes": []}
            rows = conn.execute(
                "SELECT pid, name, cpu, rss, threads, fds FROM process_samples "
                "WHERE ts = ? ORDER BY cpu DESC LIMIT ?",
                (ts_row["max_ts"], limit),
            ).fetchall()
        return {"processes": [dict(r) for r in rows]}

    @app.get("/api/incidents", dependencies=[Depends(_auth)])
    def api_incidents(
        status: str | None = Query(None),
        limit: int = Query(50, ge=1, le=200),
    ) -> dict[str, Any]:
        with _ro_conn(db_path) as conn:
            if status:
                rows = conn.execute(
                    "SELECT id, rule, severity, status, title, opened_at, resolved_at, "
                    "occurrences, eval_count, bundle_path FROM incidents "
                    "WHERE status = ? ORDER BY opened_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, rule, severity, status, title, opened_at, resolved_at, "
                    "occurrences, eval_count, bundle_path FROM incidents "
                    "ORDER BY opened_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return {"incidents": [dict(r) for r in rows]}

    @app.get("/api/incidents/{inc_id}", dependencies=[Depends(_auth)])
    def api_incident_detail(inc_id: str) -> dict[str, Any]:
        safe_id = validate_safe_id(inc_id, "incident id")
        with _ro_conn(db_path) as conn:
            row = conn.execute("SELECT * FROM incidents WHERE id = ?", (safe_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        d = dict(row)
        if isinstance(d.get("trigger"), str):
            with contextlib.suppress(json.JSONDecodeError):
                d["trigger"] = json.loads(d["trigger"])
        return {"incident": d}

    @app.get("/api/incidents/{inc_id}/postmortem", dependencies=[Depends(_auth)], response_class=PlainTextResponse)
    def api_incident_postmortem(
        inc_id: str,
        fmt: str = Query("md", alias="format"),
    ) -> Response:
        safe_id = validate_safe_id(inc_id, "incident id")
        with _ro_conn(db_path) as conn:
            row = conn.execute("SELECT bundle_path FROM incidents WHERE id = ?", (safe_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        bp = row["bundle_path"]
        if not bp:
            raise HTTPException(status_code=404, detail="Postmortem not captured yet")
        pm_path = Path(str(bp)) / "postmortem.md"
        if not pm_path.exists():
            raise HTTPException(status_code=404, detail="Postmortem file missing")
        md_text = pm_path.read_text(encoding="utf-8")
        if fmt == "html":
            return Response(content=render_postmortem_html(md_text), media_type="text/html")
        return Response(content=md_text, media_type="text/markdown")

    @app.post("/api/incidents/{inc_id}/ack", dependencies=[Depends(_auth)])
    def api_incident_ack(inc_id: str) -> dict[str, Any]:
        safe_id = validate_safe_id(inc_id, "incident id")
        return _run_queued("incident_ack", {"id": safe_id})

    @app.post("/api/incidents/{inc_id}/resolve", dependencies=[Depends(_auth)])
    def api_incident_resolve(inc_id: str) -> dict[str, Any]:
        safe_id = validate_safe_id(inc_id, "incident id")
        return _run_queued("incident_resolve", {"id": safe_id})

    @app.get("/api/services", dependencies=[Depends(_auth)])
    def api_services() -> dict[str, Any]:
        with _ro_conn(db_path) as conn:
            rows = conn.execute(
                "SELECT name, project, state, last_health_ts, restarts, last_error, "
                "pid, managed, last_exit_code, updated_at FROM services ORDER BY project, name LIMIT 200"
            ).fetchall()
        return {"services": [dict(r) for r in rows]}

    @app.post("/api/services/{name}/start", dependencies=[Depends(_auth)])
    def api_service_start(name: str) -> dict[str, Any]:
        safe = validate_safe_id(name, "service name")
        return _run_queued("service_start", {"name": safe})

    @app.post("/api/services/{name}/stop", dependencies=[Depends(_auth)])
    def api_service_stop(name: str) -> dict[str, Any]:
        safe = validate_safe_id(name, "service name")
        return _run_queued("service_stop", {"name": safe})

    @app.post("/api/services/{name}/restart", dependencies=[Depends(_auth)])
    def api_service_restart(name: str) -> dict[str, Any]:
        safe = validate_safe_id(name, "service name")
        return _run_queued("service_restart", {"name": safe})

    @app.get("/api/services/{name}/logs", dependencies=[Depends(_auth)])
    def api_service_logs(name: str, tail: int = Query(50, ge=1, le=500)) -> dict[str, Any]:
        safe = validate_safe_id(name, "service name")
        return _run_queued("service_logs", {"name": safe, "tail": tail})

    @app.post("/api/projects/{name}/up", dependencies=[Depends(_auth)])
    def api_project_up(name: str) -> dict[str, Any]:
        safe = validate_safe_id(name, "project name")
        return _run_queued("project_up", {"name": safe})

    @app.post("/api/projects/{name}/down", dependencies=[Depends(_auth)])
    def api_project_down(name: str) -> dict[str, Any]:
        safe = validate_safe_id(name, "project name")
        return _run_queued("project_down", {"name": safe})

    @app.get("/api/runbooks", dependencies=[Depends(_auth)])
    def api_runbooks() -> dict[str, Any]:
        return _run_queued("runbooks_list")

    @app.post("/api/runbooks/{name}/plan", dependencies=[Depends(_auth)])
    def api_runbook_plan(name: str, port: int | None = Query(None, ge=1, le=65535)) -> dict[str, Any]:
        safe = validate_safe_id(name, "runbook name")
        return _run_queued("runbook_plan", {"name": safe, "port": port})

    @app.post("/api/runbooks/{name}/run", dependencies=[Depends(_auth)])
    def api_runbook_run(
        name: str,
        execute: bool = Query(False),
        port: int | None = Query(None, ge=1, le=65535),
    ) -> dict[str, Any]:
        safe = validate_safe_id(name, "runbook name")
        return _run_queued("runbook_run", {"name": safe, "execute": execute, "port": port})

    @app.get("/api/actions", dependencies=[Depends(_auth)])
    def api_actions(
        incident_id: str | None = Query(None),
        limit: int = Query(50, ge=1, le=200),
    ) -> dict[str, Any]:
        with _ro_conn(db_path) as conn:
            if incident_id:
                safe_inc = validate_safe_id(incident_id, "incident_id")
                rows = conn.execute(
                    "SELECT id, ts, incident_id, plan_id, step, runbook, action, mode, status, "
                    "duration_ms, verified, detail FROM actions WHERE incident_id = ? "
                    "ORDER BY ts DESC, step ASC LIMIT ?",
                    (safe_inc, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, ts, incident_id, plan_id, step, runbook, action, mode, status, "
                    "duration_ms, verified, detail FROM actions ORDER BY ts DESC, step ASC LIMIT ?",
                    (limit,),
                ).fetchall()
        return {"actions": [dict(r) for r in rows]}

    @app.get("/api/rules", dependencies=[Depends(_auth)])
    def api_rules() -> dict[str, Any]:
        rules = []
        for name, cls in sorted(RULE_REGISTRY.items()):
            r_cfg = config.detection.rules.get(name)
            rules.append(
                {
                    "name": name,
                    "enabled": r_cfg.enabled if r_cfg else True,
                    "description": (cls.__doc__ or "").strip(),
                }
            )
        return {"rules": rules}

    @app.get("/api/baselines/status", dependencies=[Depends(_auth)])
    def api_baselines_status() -> dict[str, Any]:
        with _ro_conn(db_path) as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS buckets, COALESCE(SUM(n), 0) AS total_samples FROM baselines"
            ).fetchone()
        return {
            "enabled": config.detection.baselines.enabled,
            "buckets": int(row["buckets"]) if row else 0,
            "total_samples": int(row["total_samples"]) if row else 0,
        }

    @app.get("/api/heal", dependencies=[Depends(_auth)])
    def api_heal_status() -> dict[str, Any]:
        return build_safety_summary(config)

    @app.post("/api/heal/pause", dependencies=[Depends(_auth)])
    def api_heal_pause() -> dict[str, Any]:
        return _run_queued("heal_pause")

    @app.post("/api/heal/resume", dependencies=[Depends(_auth)])
    def api_heal_resume() -> dict[str, Any]:
        return _run_queued("heal_resume")

    @app.get("/api/stream", dependencies=[Depends(_auth)])
    async def api_stream(request: Request) -> StreamingResponse:
        async def _events() -> AsyncGenerator[str, None]:
            last_inc_ts = time.time()
            last_svc_states: dict[str, str] = {}
            while True:
                if await request.is_disconnected():
                    break
                tick_payload = {"ts": time.time(), "status": "ok"}
                if status_path.exists():
                    try:
                        st = json.loads(status_path.read_text(encoding="utf-8"))
                        tick_payload["uptime_seconds"] = st.get("uptime_seconds")
                        tick_payload["daemon"] = st.get("daemon")
                    except (OSError, json.JSONDecodeError):
                        pass
                yield f"event: status\ndata: {json.dumps(tick_payload)}\n\n"

                if db_path.exists():
                    try:
                        prof_cm = (
                            profiler.measure("api.sse_tick")
                            if profiler is not None
                            else contextlib.nullcontext()
                        )
                        with prof_cm, _ro_conn(db_path) as conn:
                            incs = conn.execute(
                                "SELECT id, severity, status, title, last_seen_at FROM incidents "
                                "WHERE last_seen_at > ? ORDER BY last_seen_at ASC LIMIT 20",
                                (last_inc_ts,),
                            ).fetchall()
                            for r in incs:
                                last_inc_ts = max(last_inc_ts, float(r["last_seen_at"] or 0.0))
                                yield f"event: incident\ndata: {json.dumps(dict(r))}\n\n"

                            svcs = conn.execute("SELECT name, state, restarts FROM services").fetchall()
                            for s in svcs:
                                sname = str(s["name"])
                                sstate = str(s["state"])
                                if last_svc_states.get(sname) != sstate:
                                    last_svc_states[sname] = sstate
                                    yield f"event: service\ndata: {json.dumps(dict(s))}\n\n"
                    except sqlite3.Error:
                        pass

                await asyncio.sleep(2.0)

        return StreamingResponse(_events(), media_type="text/event-stream")

    if resolved_web_dir.exists():
        app.mount("/static", StaticFiles(directory=str(resolved_web_dir)), name="static")

    return app
