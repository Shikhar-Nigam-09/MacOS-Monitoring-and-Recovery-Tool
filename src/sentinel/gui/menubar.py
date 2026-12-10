"""macOS menu bar application (rumps) running as a separate Dock-hidden process."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from typing import Any

import rumps

from sentinel.api.auth import api_token_path
from sentinel.config import SentinelConfig, load_config
from sentinel.gui.model import MenuModel, build_menu_model
from sentinel.gui.notifications import NotificationTracker


def hide_dock_icon() -> bool:
    """Set NSApplication activation policy to Accessory so no Dock icon appears."""
    try:
        from AppKit import NSApplication, NSApplicationActivationPolicyAccessory

        ns_app = NSApplication.sharedApplication()
        return bool(ns_app.setActivationPolicy_(NSApplicationActivationPolicyAccessory))
    except Exception:  # noqa: BLE001
        return False


def spawn_dashboard_window(
    config_path: str | None,
    page: str | None = None,
    incident_id: str | None = None,
) -> None:
    """Launch the native pywebview dashboard as a separate process."""
    cmd = [sys.executable, "-m", "sentinel.gui.window"]
    if config_path:
        cmd.extend(["--config", config_path])
    if page:
        cmd.extend(["--page", page])
    if incident_id:
        cmd.extend(["--incident", incident_id])
    subprocess.Popen(cmd, start_new_session=True, shell=False)


class SentinelMenuBarApp(rumps.App):
    """Menu bar status icon and quick-action dropdown."""

    def __init__(self, cfg: SentinelConfig, config_path: str | None = None) -> None:
        super().__init__("⚪", quit_button=None)
        self.cfg = cfg
        self.config_path = config_path
        self.data_dir = cfg.resolved_data_dir
        self.notifier = NotificationTracker(self.data_dir / "notified.json")

        self._lock = threading.Lock()
        self._latest_model: MenuModel = build_menu_model(
            daemon_up=False, muted=self.notifier.muted
        )
        self._dirty = True
        self._stop_poll = threading.Event()

        self._poll_thread = threading.Thread(
            target=self._poll_loop, name="sentinel-menubar-poll", daemon=True
        )
        self._poll_thread.start()
        self._ui_timer = rumps.Timer(self._on_ui_tick, 1.0)
        self._ui_timer.start()
        self._rebuild_menu(self._latest_model)

    def _read_token(self) -> str | None:
        tp = api_token_path(self.data_dir)
        if not tp.exists():
            return None
        try:
            return tp.read_text(encoding="utf-8").strip()
        except OSError:
            return None

    def _api_request(self, method: str, path: str, timeout: float = 1.0) -> dict[str, Any] | None:
        tok = self._read_token()
        if not tok:
            return None
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.cfg.api.port}{path}",
            data=b"" if method == "POST" else None,
            method=method,
            headers={"X-Sentinel-Token": tok},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
                return raw if isinstance(raw, dict) else {}
        except (urllib.error.URLError, OSError, json.JSONDecodeError):
            return None

    def _poll_once(self) -> None:
        ping = self._api_request("GET", "/api/ping", timeout=1.0)
        if ping is None:
            # /api/ping does not require token, check directly
            try:
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{self.cfg.api.port}/api/ping", timeout=1.0
                ) as resp:
                    daemon_up = int(resp.status) == 200
            except (urllib.error.URLError, OSError):
                daemon_up = False
        else:
            daemon_up = True

        if not daemon_up:
            model = build_menu_model(daemon_up=False, muted=self.notifier.muted)
        else:
            metrics_res = self._api_request("GET", "/api/metrics/latest") or {}
            incs_res = self._api_request("GET", "/api/incidents?limit=25") or {}
            svcs_res = self._api_request("GET", "/api/services") or {}
            heal_res = self._api_request("GET", "/api/heal") or {}
            inc_list = incs_res.get("incidents") or []
            self.notifier.process_incidents(inc_list)
            model = build_menu_model(
                daemon_up=True,
                latest_metrics=metrics_res.get("metrics") or {},
                incidents=inc_list,
                services=svcs_res.get("services") or [],
                heal_paused=bool(heal_res.get("paused", False)),
                muted=self.notifier.muted,
            )
        with self._lock:
            self._latest_model = model
            self._dirty = True

    def _poll_loop(self) -> None:
        while not self._stop_poll.is_set():
            self._poll_once()
            self._stop_poll.wait(timeout=5.0)

    def _on_ui_tick(self, _sender: Any) -> None:
        with self._lock:
            if not self._dirty:
                return
            model = self._latest_model
            self._dirty = False
        self._rebuild_menu(model)

    def _rebuild_menu(self, model: MenuModel) -> None:
        self.title = model.icon
        items: list[Any] = [
            rumps.MenuItem(model.status_line),
            None,
        ]
        if model.open_incidents:
            items.append(rumps.MenuItem("Open Incidents"))
            for inc in model.open_incidents:
                inc_id = inc.id
                label = f"  [{inc.severity.upper()}] {inc.title[:55]}"
                items.append(
                    rumps.MenuItem(
                        label,
                        callback=lambda _s, iid=inc_id: spawn_dashboard_window(
                            self.config_path, incident_id=iid
                        ),
                    )
                )
        else:
            items.append(rumps.MenuItem("No open incidents"))

        items.append(None)
        svc_menu = rumps.MenuItem("Services")
        if model.services:
            for svc in model.services:
                sub = rumps.MenuItem(f"{svc.name} ({svc.state})")
                if svc.managed:
                    sname = svc.name
                    sub.add(
                        rumps.MenuItem(
                            "Start",
                            callback=lambda _s, n=sname: self._svc_action(n, "start"),
                        )
                    )
                    sub.add(
                        rumps.MenuItem(
                            "Stop",
                            callback=lambda _s, n=sname: self._svc_action(n, "stop", confirm=True),
                        )
                    )
                    sub.add(
                        rumps.MenuItem(
                            "Restart",
                            callback=lambda _s, n=sname: self._svc_action(n, "restart"),
                        )
                    )
                else:
                    sub.add(rumps.MenuItem("Watch-only"))
                svc_menu.add(sub)
        else:
            svc_menu.add(rumps.MenuItem("None configured"))
        items.append(svc_menu)

        items.extend(
            [
                None,
                rumps.MenuItem(
                    "Open Dashboard",
                    callback=lambda _s: spawn_dashboard_window(self.config_path),
                ),
                rumps.MenuItem(
                    model.heal_label,
                    callback=lambda _s, paused=model.heal_paused: self._toggle_heal(paused),
                ),
                rumps.MenuItem(
                    model.mute_label,
                    callback=lambda _s: self._toggle_mute(),
                ),
                rumps.MenuItem(
                    "Open data folder",
                    callback=lambda _s: subprocess.Popen(
                        ["open", str(self.data_dir)], shell=False
                    ),
                ),
                None,
                rumps.MenuItem("Quit menu bar app", callback=self._quit_app),
            ]
        )
        self.menu.clear()
        self.menu.update(items)

    def _svc_action(self, name: str, action: str, confirm: bool = False) -> None:
        if confirm:
            resp = rumps.alert(
                title=f"Stop {name}?",
                message=f"Stop managed service '{name}'?",
                ok="Stop",
                cancel="Cancel",
            )
            if resp != 1:
                return
        def _do() -> None:
            self._api_request("POST", f"/api/services/{name}/{action}", timeout=10.0)
            self._poll_once()

        threading.Thread(target=_do, daemon=True).start()

    def _toggle_heal(self, currently_paused: bool) -> None:
        ep = "/api/heal/resume" if currently_paused else "/api/heal/pause"
        def _do() -> None:
            self._api_request("POST", ep, timeout=3.0)
            self._poll_once()

        threading.Thread(target=_do, daemon=True).start()

    def _toggle_mute(self) -> None:
        self.notifier.set_muted(not self.notifier.muted)
        with self._lock:
            self._latest_model.muted = self.notifier.muted
            self._latest_model.mute_label = (
                "Unmute notifications" if self.notifier.muted else "Mute notifications"
            )
            self._dirty = True

    def _quit_app(self, _sender: Any) -> None:
        self._stop_poll.set()
        rumps.quit_application()


def main(argv: list[str] | None = None) -> int:
    """Entry point for `python -m sentinel.gui.menubar`."""
    parser = argparse.ArgumentParser(description="Sentinel macOS menu bar app")
    parser.add_argument("--config", default=None)
    args = parser.parse_args(argv)
    cfg = load_config(args.config)
    hide_dock_icon()
    SentinelMenuBarApp(cfg, config_path=args.config).run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
