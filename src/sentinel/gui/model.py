"""Pure UI state & menu model for the Sentinel menu bar app (no GUI imports)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

StatusColor = Literal["white", "green", "yellow", "red"]

ICON_BY_COLOR: dict[StatusColor, str] = {
    "white": "⚪",
    "green": "🟢",
    "yellow": "🟡",
    "red": "🔴",
}


@dataclass
class MenuIncidentItem:
    """Menu representation of an active incident."""

    id: str
    severity: str
    status: str
    title: str


@dataclass
class MenuServiceItem:
    """Menu representation of a configured service."""

    name: str
    project: str
    state: str
    managed: bool


@dataclass
class MenuModel:
    """Complete menu bar state computed from API responses."""

    color: StatusColor
    icon: str
    daemon_up: bool
    status_line: str
    open_incidents: list[MenuIncidentItem] = field(default_factory=list)
    services: list[MenuServiceItem] = field(default_factory=list)
    heal_paused: bool = False
    heal_label: str = "Pause healing"
    muted: bool = False
    mute_label: str = "Mute notifications"


def compute_status_color(
    daemon_up: bool,
    incidents: list[dict[str, Any]],
    services: list[dict[str, Any]],
) -> StatusColor:
    """Compute status icon color; acknowledged/resolved incidents do not degrade color."""
    if not daemon_up:
        return "white"

    counting = [
        inc
        for inc in incidents
        if str(inc.get("status") or "").lower() not in ("resolved", "acknowledged")
    ]
    has_crit_inc = any(str(inc.get("severity") or "").lower() == "critical" for inc in counting)
    has_warn_inc = any(str(inc.get("severity") or "").lower() == "warning" for inc in counting)

    has_failed_managed_svc = any(
        bool(s.get("managed", True)) and str(s.get("state") or "").lower() == "failed"
        for s in services
    )
    has_degraded_svc = any(
        str(s.get("state") or "").lower() in ("unhealthy", "restarting", "down", "failed")
        for s in services
    )

    if has_crit_inc or has_failed_managed_svc:
        return "red"
    if has_warn_inc or has_degraded_svc:
        return "yellow"
    return "green"


def build_menu_model(
    *,
    daemon_up: bool,
    latest_metrics: dict[str, Any] | None = None,
    incidents: list[dict[str, Any]] | None = None,
    services: list[dict[str, Any]] | None = None,
    heal_paused: bool = False,
    muted: bool = False,
) -> MenuModel:
    """Build a MenuModel from raw API payloads."""
    inc_list = incidents or []
    svc_list = services or []
    metrics = latest_metrics or {}

    color = compute_status_color(daemon_up, inc_list, svc_list)
    icon = ICON_BY_COLOR[color]

    if not daemon_up:
        status_line = "Daemon: DOWN (unreachable)"
    else:
        cpu_m = metrics.get("cpu_percent_total") or {}
        cpu_str = f"{float(cpu_m['value']):.1f}%" if "value" in cpu_m else "?"
        press_m = metrics.get("memory_pressure_level") or {}
        p_code = int(float(press_m.get("value", 0))) if "value" in press_m else 0
        p_str = "crit" if p_code >= 2 else ("warn" if p_code >= 1 else "ok")
        disk_m = metrics.get("disk_free_percent") or {}
        disk_str = f"{float(disk_m['value']):.1f}%" if "value" in disk_m else "?"
        status_line = f"Daemon: UP | CPU {cpu_str} | Mem {p_str} | Disk {disk_str} free"

    open_incs = [
        MenuIncidentItem(
            id=str(inc.get("id") or ""),
            severity=str(inc.get("severity") or "info"),
            status=str(inc.get("status") or "open"),
            title=str(inc.get("title") or inc.get("id") or ""),
        )
        for inc in inc_list
        if str(inc.get("status") or "").lower() != "resolved"
    ][:5]

    svc_items = [
        MenuServiceItem(
            name=str(s.get("name") or ""),
            project=str(s.get("project") or ""),
            state=str(s.get("state") or "unknown"),
            managed=bool(s.get("managed", True)),
        )
        for s in svc_list
    ]

    return MenuModel(
        color=color,
        icon=icon,
        daemon_up=daemon_up,
        status_line=status_line,
        open_incidents=open_incs,
        services=svc_items,
        heal_paused=heal_paused,
        heal_label="Resume healing" if heal_paused else "Pause healing",
        muted=muted,
        mute_label="Unmute notifications" if muted else "Mute notifications",
    )
