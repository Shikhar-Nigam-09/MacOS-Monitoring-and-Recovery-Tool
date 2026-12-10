"""Native macOS WKWebView dashboard window (separate process via pywebview)."""

from __future__ import annotations

import argparse
import contextlib
import html
import os
import re
import signal
import sys
import urllib.error
import urllib.request

from sentinel.api.auth import api_token_path
from sentinel.config import load_config

VALID_PAGES: frozenset[str] = frozenset({"overview", "incidents", "services", "runbooks", "health"})
_SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9._-]+$")


def build_hash_fragment(page: str | None = None, incident_id: str | None = None) -> str:
    """Build a validated hash route fragment for the dashboard."""
    if incident_id is not None:
        if not _SAFE_ID_RE.match(incident_id) or ".." in incident_id:
            raise ValueError(f"Invalid incident id: {incident_id!r}")
        return f"#incident/{incident_id}"
    if page is not None:
        norm = page.strip().lower()
        if norm not in VALID_PAGES:
            raise ValueError(f"Invalid page '{page}'; expected one of {sorted(VALID_PAGES)}")
        return f"#{norm}"
    return "#overview"


def build_dashboard_url(
    port: int,
    token: str | None,
    page: str | None = None,
    incident_id: str | None = None,
) -> str:
    """Build the local launch-exchange URL for pywebview."""
    frag = build_hash_fragment(page=page, incident_id=incident_id)
    if token:
        return f"http://127.0.0.1:{port}/?launch={token}{frag}"
    return f"http://127.0.0.1:{port}/{frag}"


def _is_pid_alive(pid: int) -> bool:
    if pid <= 1:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _activate_existing_window(pid: int) -> bool:
    """Bring an existing dashboard window process to the front via NSRunningApplication."""
    try:
        from AppKit import NSApplicationActivateIgnoringOtherApps, NSRunningApplication

        app = NSRunningApplication.runningApplicationWithProcessIdentifier_(pid)
        if app is not None:
            return bool(app.activateWithOptions_(NSApplicationActivateIgnoringOtherApps))
    except Exception:  # noqa: BLE001
        pass
    return False


def _api_reachable(port: int, timeout: float = 1.5) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/ping", timeout=timeout) as resp:
            return int(resp.status) == 200
    except (urllib.error.URLError, OSError):
        return False


def _offline_html(port: int, reason: str) -> str:
    safe_reason = html.escape(reason)
    return (
        "<!doctype html><html><body style='font-family:-apple-system,sans-serif;padding:32px;'>"
        "<h2>Sentinel Daemon Unreachable</h2>"
        f"<p>Could not connect to the local Sentinel API on <code>127.0.0.1:{port}</code>.</p>"
        f"<p style='color:#666;'>{safe_reason}</p>"
        "<p>Start the daemon with:</p>"
        "<pre style='background:#f3f4f6;padding:12px;border-radius:6px;'>sentinel start\n# or\nsentinel service start</pre>"
        "</body></html>"
    )


def run_window(
    config_path: str | None = None,
    page: str | None = None,
    incident_id: str | None = None,
) -> int:
    """Launch the native WKWebView dashboard window (single instance)."""
    cfg = load_config(config_path)
    data_dir = cfg.resolved_data_dir
    data_dir.mkdir(parents=True, exist_ok=True)
    pid_file = data_dir / "dashboard.pid"

    if pid_file.exists():
        try:
            old_pid = int(pid_file.read_text(encoding="utf-8").strip())
        except (ValueError, OSError):
            old_pid = 0
        if old_pid and old_pid != os.getpid() and _is_pid_alive(old_pid):
            _activate_existing_window(old_pid)
            print(f"Sentinel dashboard already running (pid={old_pid}).")
            return 0

    pid_file.write_text(str(os.getpid()), encoding="utf-8")
    os.chmod(pid_file, 0o600)

    def _cleanup(*_args: object) -> None:
        with contextlib.suppress(OSError):
            pid_file.unlink(missing_ok=True)

    def _handle_term(*_args: object) -> None:
        _cleanup()
        sys.exit(0)

    signal.signal(signal.SIGTERM, _handle_term)

    try:
        import webview

        tok_p = api_token_path(data_dir)
        token = tok_p.read_text(encoding="utf-8").strip() if tok_p.exists() else None
        if not token:
            webview.create_window(
                "Sentinel",
                html=_offline_html(cfg.api.port, f"API token not found at {tok_p}"),
                width=980,
                height=680,
                min_size=(820, 520),
            )
        elif not _api_reachable(cfg.api.port):
            webview.create_window(
                "Sentinel",
                html=_offline_html(cfg.api.port, "API /api/ping did not respond."),
                width=980,
                height=680,
                min_size=(820, 520),
            )
        else:
            url = build_dashboard_url(cfg.api.port, token, page=page, incident_id=incident_id)
            webview.create_window(
                "Sentinel",
                url=url,
                width=1180,
                height=780,
                min_size=(860, 560),
            )
        webview.start()
        return 0
    finally:
        _cleanup()


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for `python -m sentinel.gui.window`."""
    parser = argparse.ArgumentParser(description="Sentinel native dashboard window")
    parser.add_argument("--config", default=None)
    parser.add_argument("--page", default=None)
    parser.add_argument("--incident", default=None)
    args = parser.parse_args(argv)
    return run_window(config_path=args.config, page=args.page, incident_id=args.incident)


if __name__ == "__main__":
    raise SystemExit(main())
