"""Comprehensive unit & integration tests for Milestone F3 (menu bar, native window, web dashboard, API security)."""

from __future__ import annotations

import http.client
import json
import plistlib
import socket
import threading
import time
from pathlib import Path

import pytest

from sentinel.api.app import render_postmortem_html
from sentinel.api.auth import ensure_api_token
from sentinel.config import SentinelConfig
from sentinel.daemon import SentinelDaemon
from sentinel.gui.model import build_menu_model, compute_status_color
from sentinel.gui.notifications import _FIXED_APPLESCRIPT, NotificationTracker
from sentinel.gui.service import (
    build_menubar_plist,
    get_menubar_service_status,
    install_menubar_service,
    uninstall_menubar_service,
)
from sentinel.gui.window import (
    _api_reachable,
    _is_pid_alive,
    _offline_html,
    build_dashboard_url,
    build_hash_fragment,
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_status_color_and_menu_model() -> None:
    """Status color covers all combinations and ignores acknowledged/resolved incidents."""
    assert compute_status_color(False, [], []) == "white"
    assert compute_status_color(True, [], []) == "green"
    assert compute_status_color(True, [{"severity": "critical", "status": "acknowledged"}], []) == "green"
    assert compute_status_color(True, [{"severity": "critical", "status": "resolved"}], []) == "green"
    assert compute_status_color(True, [{"severity": "warning", "status": "open"}], []) == "yellow"
    assert compute_status_color(True, [], [{"managed": False, "state": "down"}]) == "yellow"
    assert compute_status_color(True, [{"severity": "critical", "status": "open"}], []) == "red"
    assert compute_status_color(True, [], [{"managed": True, "state": "failed"}]) == "red"

    model = build_menu_model(
        daemon_up=True,
        latest_metrics={"cpu_percent_total": {"value": 12.3}, "disk_free_percent": {"value": 45.6}},
        incidents=[{"id": f"i{i}", "severity": "warning", "status": "open", "title": f"inc {i}"} for i in range(8)],
        services=[{"name": "db", "project": "demo", "state": "running", "managed": True}],
        heal_paused=True,
        muted=True,
    )
    assert model.color == "yellow"
    assert model.icon == "🟡"
    assert "CPU 12.3%" in model.status_line
    assert len(model.open_incidents) == 5
    assert model.heal_label == "Resume healing"
    assert model.mute_label == "Unmute notifications"


def test_notifications_dedup_rate_limit_and_applescript_injection(tmp_path: Path) -> None:
    """Notifications de-duplicate across restarts, rate-limit at 30s, and never interpolate scripts."""
    sent: list[tuple[str, str]] = []
    state_p = tmp_path / "notified.json"
    tr = NotificationTracker(state_p, min_interval_seconds=30.0, sender=lambda t, m: (sent.append((t, m)), True)[1])

    hostile_title = '"; do shell script "rm -rf /"; "'
    incs = [
        {"id": "inc1", "severity": "warning", "status": "open", "title": hostile_title},
        {"id": "inc2", "severity": "critical", "status": "open", "title": "second"},
    ]
    out1 = tr.process_incidents(incs, now_ts=1000.0)
    assert len(out1) == 1  # inc2 rate-limited within 30s
    assert "do shell script" not in _FIXED_APPLESCRIPT

    # Reload from disk: inc1 is not re-notified; inc2 fires after 30s
    tr2 = NotificationTracker(state_p, min_interval_seconds=30.0, sender=lambda t, m: (sent.append((t, m)), True)[1])
    tr2.last_sent_ts = 1000.0
    out2 = tr2.process_incidents(incs, now_ts=1035.0)
    assert len(out2) == 1 and out2[0][1] == "second"

    # Resolved notification
    out3 = tr2.process_incidents(
        [{"id": "inc1", "severity": "warning", "status": "resolved", "title": hostile_title}],
        now_ts=1070.0,
    )
    assert len(out3) == 1 and "RESOLVED" in out3[0][0]

    # Muted suppresses delivery
    tr2.set_muted(True)
    out4 = tr2.process_incidents(
        [{"id": "inc3", "severity": "critical", "status": "open", "title": "muted"}],
        now_ts=1110.0,
    )
    assert out4 == []


def test_markdown_sanitization_and_no_innerhtml() -> None:
    """Hostile markdown/HTML is neutralized server-side, and web/app.js never uses innerHTML."""
    hostile_md = (
        "# Incident\n\n"
        "<script>alert(1)</script>\n"
        "<img src=x onerror=alert(2)>\n"
        "[click](javascript:alert(3))\n"
    )
    rendered = render_postmortem_html(hostile_md)
    assert "<script>" not in rendered
    assert "<img" not in rendered
    assert "<a " not in rendered.lower()
    assert 'href="javascript:' not in rendered.lower()

    app_js = Path("web/app.js").read_text(encoding="utf-8")
    assert "innerHTML" not in app_js


def test_deep_link_and_menubar_plist(tmp_path: Path) -> None:
    """Deep-link helpers validate pages/ids; menubar plist sets RunAtLoad and crash-only KeepAlive."""
    assert build_hash_fragment(page="services") == "#services"
    assert build_hash_fragment(incident_id="abc123") == "#incident/abc123"
    assert build_dashboard_url(8765, "tok123", page="runbooks") == "http://127.0.0.1:8765/?launch=tok123#runbooks"
    with pytest.raises(ValueError):
        build_hash_fragment(page="evil")
    with pytest.raises(ValueError):
        build_hash_fragment(incident_id="../etc")

    cfg = SentinelConfig.model_validate(
        {
            "data_dir": str(tmp_path / "data"),
            "log_dir": str(tmp_path / "logs"),
            "api": {"port": _free_port()},
        }
    )
    plist_bytes = build_menubar_plist(cfg)
    plist_obj = plistlib.loads(plist_bytes)
    assert plist_obj["Label"] == "com.sentinel.menubar"
    assert plist_obj["RunAtLoad"] is True
    assert plist_obj["KeepAlive"] == {"SuccessfulExit": False}
    assert plist_obj["ThrottleInterval"] == 30


def test_gui_service_and_window_helpers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Exercise gui/service.py install/status/uninstall and gui/window.py offline helpers."""
    import subprocess

    import sentinel.gui.service as gui_svc

    cfg = SentinelConfig.model_validate(
        {
            "data_dir": str(tmp_path / "data"),
            "log_dir": str(tmp_path / "logs"),
            "api": {"port": _free_port()},
        }
    )
    calls: list[list[str]] = []

    def fake_launchctl(args: list[str]) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        return subprocess.CompletedProcess(args=["launchctl", *args], returncode=0, stdout="state = running\n", stderr="")

    monkeypatch.setattr(gui_svc, "_run_launchctl", fake_launchctl)
    la_dir = tmp_path / "LaunchAgents"
    plist_p = install_menubar_service(cfg, launch_agents_dir=la_dir)
    assert plist_p.exists()
    st = get_menubar_service_status(launch_agents_dir=la_dir)
    assert st["installed"] is True and st["loaded"] is True
    _, existed = uninstall_menubar_service(launch_agents_dir=la_dir)
    assert existed is True and not plist_p.exists()

    err_html = _offline_html(8765, "not running <script>")
    assert "Sentinel Daemon Unreachable" in err_html
    assert "<script>" not in err_html
    assert _is_pid_alive(1) is False
    assert _api_reachable(_free_port(), timeout=0.2) is False


def test_menubar_app_poll_and_rebuild(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Exercise SentinelMenuBarApp._poll_once and _rebuild_menu without starting NSApplication loop."""
    import sentinel.gui.menubar as mb

    cfg = SentinelConfig.model_validate(
        {
            "data_dir": str(tmp_path / "data"),
            "log_dir": str(tmp_path / "logs"),
            "api": {"port": _free_port()},
        }
    )
    # Prevent background thread from sleeping forever; test _poll_once & _rebuild_menu directly
    app_obj = object.__new__(mb.SentinelMenuBarApp)
    app_obj.cfg = cfg
    app_obj.config_path = None
    app_obj.data_dir = cfg.resolved_data_dir
    app_obj.notifier = NotificationTracker(app_obj.data_dir / "notified.json", sender=lambda _t, _m: True)
    import threading
    app_obj._lock = threading.Lock()
    app_obj._dirty = False

    class _FakeMenu(dict):  # type: ignore[type-arg]
        def update(self, items: object) -> None:  # type: ignore[override]
            self["_items"] = items

    app_obj._menu = _FakeMenu()  # type: ignore[assignment]
    monkeypatch.setattr(mb.SentinelMenuBarApp, "title", property(lambda s: getattr(s, "_t", ""), lambda s, v: setattr(s, "_t", v)), raising=False)
    monkeypatch.setattr(mb.SentinelMenuBarApp, "menu", property(lambda s: s._menu), raising=False)
    app_obj._poll_once()
    assert app_obj._latest_model.daemon_up is False
    app_obj._rebuild_menu(app_obj._latest_model)
    assert app_obj._t == "⚪"  # type: ignore[attr-defined]
    model_up = build_menu_model(
        daemon_up=True,
        incidents=[{"id": "i1", "severity": "warning", "status": "open", "title": "warn"}],
        services=[{"name": "db", "project": "demo", "state": "running", "managed": True}],
    )
    app_obj._rebuild_menu(model_up)
    assert app_obj._t == "🟡"  # type: ignore[attr-defined]


def test_api_security_headers_redirect_csrf_origin_and_assets(tmp_path: Path) -> None:
    """Verify 302 redirect on ?launch=, CSRF + Origin checks, security headers, static assets, and no token in logs."""
    api_port = _free_port()
    log_dir = tmp_path / "logs"
    data_dir = tmp_path / "data"
    log_dir.mkdir()
    data_dir.mkdir()
    cfg = SentinelConfig.model_validate(
        {
            "data_dir": str(data_dir),
            "log_dir": str(log_dir),
            "api": {"enabled": True, "host": "127.0.0.1", "port": api_port},
            "healing": {"runbooks_dir": str(tmp_path / "rb")},
            "services": {"services_dir": str(tmp_path / "svc")},
        }
    )
    daemon = SentinelDaemon(cfg, collectors_override=[])
    t = threading.Thread(target=daemon.run, daemon=True)
    t.start()
    try:
        for _ in range(40):
            try:
                c = http.client.HTTPConnection("127.0.0.1", api_port, timeout=1.0)
                c.request("GET", "/api/ping")
                if c.getresponse().status == 200:
                    c.close()
                    break
            except OSError:
                time.sleep(0.1)

        tok = ensure_api_token(data_dir)

        def req(method: str, path: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], str]:
            c = http.client.HTTPConnection("127.0.0.1", api_port, timeout=5.0)
            c.request(method, path, headers=headers or {})
            r = c.getresponse()
            body = r.read().decode("utf-8", errors="replace")
            hdrs = {k.lower(): v for k, v in r.getheaders()}
            c.close()
            return r.status, hdrs, body

        # 1. ?launch= redirects 302 to / and sets HttpOnly SameSite=strict cookie + security headers
        st, hdrs, _ = req("GET", f"/?launch={tok}")
        assert st == 302
        assert hdrs.get("location") == "/"
        assert "default-src 'self'" in hdrs.get("content-security-policy", "")
        assert hdrs.get("x-content-type-options") == "nosniff"
        assert hdrs.get("referrer-policy") == "no-referrer"
        assert hdrs.get("cache-control") == "no-store"

        # Extract session cookie (note http.client folds multiple Set-Cookie headers or joins with comma)
        c_raw = http.client.HTTPConnection("127.0.0.1", api_port, timeout=5.0)
        c_raw.request("GET", f"/?launch={tok}")
        r_raw = c_raw.getresponse()
        set_cookies = r_raw.headers.get_all("Set-Cookie") or []
        r_raw.read()
        c_raw.close()
        sess_cookie = next(x.split(";", 1)[0] for x in set_cookies if x.startswith("sentinel_session="))
        csrf_cookie = next(x.split(";", 1)[0] for x in set_cookies if x.startswith("sentinel_csrf="))
        cookie_hdr = f"{sess_cookie}; {csrf_cookie}"

        # 2. GET /api/csrf returns csrf_token
        st_csrf, _, body_csrf = req("GET", "/api/csrf", headers={"Cookie": cookie_hdr})
        assert st_csrf == 200
        csrf_val = json.loads(body_csrf)["csrf_token"]

        # 3. Cookie POST without CSRF -> 403
        st_nocsrf, _, _ = req("POST", "/api/heal/pause", headers={"Cookie": cookie_hdr})
        assert st_nocsrf == 403

        # 4. Cookie POST with bad Origin -> 403
        st_bad_orig, _, _ = req(
            "POST",
            "/api/heal/pause",
            headers={"Cookie": cookie_hdr, "X-Sentinel-CSRF": csrf_val, "Origin": "http://evil.com"},
        )
        assert st_bad_orig == 403

        # 5. Cookie POST with valid CSRF + matching Origin -> 200
        st_ok, _, _ = req(
            "POST",
            "/api/heal/pause",
            headers={
                "Cookie": cookie_hdr,
                "X-Sentinel-CSRF": csrf_val,
                "Origin": f"http://127.0.0.1:{api_port}",
            },
        )
        assert st_ok == 200

        # 6. CLI header-token POST still works without CSRF
        st_hdr, _, _ = req("POST", "/api/heal/resume", headers={"X-Sentinel-Token": tok})
        assert st_hdr == 200

        # 7. Dashboard HTML and static assets served
        for asset in ("/", "/static/styles.css", "/static/app.js", "/static/vendor/chart.umd.min.js"):
            st_a, _, _ = req("GET", asset)
            assert st_a == 200, f"{asset} returned {st_a}"

        # 8. Token must never appear in any log file
        for log_file in log_dir.glob("*.log*"):
            assert tok not in log_file.read_text(encoding="utf-8", errors="replace")
    finally:
        daemon.request_stop()
        t.join(timeout=5.0)
