"""Command-line interface for Sentinel."""

from __future__ import annotations

import datetime
import gzip
import json
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Annotated, Any

import typer
import yaml

from sentinel import __version__
from sentinel.api.auth import api_token_path, ensure_api_token
from sentinel.collectors.base import CollectorResult, run_collector_safely
from sentinel.collectors.processes import ProcessesCollector
from sentinel.collectors.registry import COLLECTOR_REGISTRY, build_collectors
from sentinel.config import ConfigError, SentinelConfig, load_config, resolve_config_path
from sentinel.daemon import (
    DaemonAlreadyRunningError,
    SentinelDaemon,
    read_live_pid,
    start_daemon_detached,
    stop_daemon,
)
from sentinel.detect.baseline import BASELINED_METRICS, METRIC_SPEC_MAP, BaselineEngine
from sentinel.detect.rules import RULE_REGISTRY, build_rules
from sentinel.export import export_incident_bundle, export_sanitized_db
from sentinel.gui.service import (
    get_menubar_service_status,
    install_menubar_service,
    uninstall_menubar_service,
)
from sentinel.gui.window import build_hash_fragment, run_window
from sentinel.heal.executor import RunbookExecutor
from sentinel.heal.runbook import (
    RunbookMode,
    RunbookRegistry,
    RunbookValidationError,
    load_runbooks_dir,
)
from sentinel.heal.safety import build_safety_summary, set_healing_paused
from sentinel.incidents.bundle import redact_text
from sentinel.incidents.manager import create_manual_incident
from sentinel.incidents.postmortem import generate_postmortem
from sentinel.incidents.space_scan import scan_space_consumers
from sentinel.service import (
    ServiceError,
    get_service_status,
    install_service,
    is_service_installed,
    restart_installed_service,
    start_installed_service,
    stop_installed_service,
    uninstall_service,
)
from sentinel.services.manager import ServiceManager, ServiceManagerError, tail_log_lines
from sentinel.services.schema import load_services_dir
from sentinel.store.db import SentinelStore
from sentinel.store.ring_buffer import RingBuffer

app = typer.Typer(
    name="sentinel",
    help="Sentinel: personal SRE and flight recorder for a developer's laptop.",
    no_args_is_help=True,
)
config_app = typer.Typer(help="Inspect and validate Sentinel configuration.", no_args_is_help=True)
incidents_app = typer.Typer(help="Browse and manage Sentinel incidents.", no_args_is_help=True)
rules_app = typer.Typer(help="Inspect configured detection rules.", no_args_is_help=True)
baseline_app = typer.Typer(help="Inspect and rebuild learned baselines.", no_args_is_help=True)
service_app = typer.Typer(help="Manage macOS LaunchAgent service.", no_args_is_help=True)
runbooks_app = typer.Typer(help="Inspect, validate, plan, and run self-healing runbooks.", no_args_is_help=True)
actions_app = typer.Typer(help="Inspect the self-healing action audit log.", no_args_is_help=True)
heal_app = typer.Typer(help="Control global self-healing kill switch.", no_args_is_help=True)
disk_app = typer.Typer(help="On-demand disk space scan and reclamation preview.", no_args_is_help=True)
services_app = typer.Typer(help="Manage project services and watch-only dependencies.", no_args_is_help=True)
api_app = typer.Typer(help="Inspect local FastAPI server status and token path.", no_args_is_help=True)
gui_app = typer.Typer(help="macOS menu bar app and LaunchAgent.", invoke_without_command=True)
app.add_typer(config_app, name="config")
app.add_typer(incidents_app, name="incidents")
app.add_typer(rules_app, name="rules")
app.add_typer(baseline_app, name="baseline")
app.add_typer(service_app, name="service")
app.add_typer(runbooks_app, name="runbooks")
app.add_typer(actions_app, name="actions")
app.add_typer(heal_app, name="heal")
app.add_typer(disk_app, name="disk")
app.add_typer(services_app, name="services")
app.add_typer(api_app, name="api")
app.add_typer(gui_app, name="gui")

TOOLS_TO_CHECK: tuple[tuple[str, str], ...] = (
    ("git", "Repo management and stale-repo automation"),
    ("docker", "Container stats collector and service management"),
    ("rsync", "Backup automation"),
    ("ss", "Linux listening-ports collector (degrades on macOS)"),
    ("journalctl", "Linux journal_tail collector (degrades on macOS)"),
    ("systemctl", "systemd user service (falls back to background process)"),
    ("shellcheck", "Bash script linter"),
    ("notify-send", "Linux desktop notifications"),
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"sentinel {__version__}")
        raise typer.Exit()


@app.callback()
def root(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            help="Show Sentinel version and exit.",
            callback=_version_callback,
            is_eager=True,
        ),
    ] = False,
) -> None:
    """Sentinel CLI."""


ConfigOption = Annotated[
    Path | None,
    typer.Option("--config", "-c", help="Path to sentinel.yaml config file."),
]


@app.command()
def doctor(config: ConfigOption = None) -> None:
    """Check host environment, tool availability, and configuration validity."""
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    py_ok = sys.version_info >= (3, 11)

    typer.echo("Sentinel Doctor")
    typer.echo("===============")
    typer.echo(f"OS      : {platform.system()} {platform.release()} ({platform.machine()})")
    typer.echo(f"Python  : {py_ver} ({'OK' if py_ok else 'ERROR: >=3.11 required'})")
    typer.echo("")
    typer.echo("Tools:")
    for tool, note in TOOLS_TO_CHECK:
        found = shutil.which(tool)
        status = f"available ({found})" if found else f"missing   ({note})"
        typer.echo(f"  - {tool:<12} {status}")

    typer.echo("")
    cfg_path = resolve_config_path(config)
    config_ok = True
    try:
        load_config(cfg_path)
        typer.echo(f"Config  : OK ({cfg_path})")
    except ConfigError as exc:
        config_ok = False
        typer.echo(f"Config  : INVALID ({cfg_path})", err=True)
        typer.echo(str(exc), err=True)

    if not py_ok or not config_ok:
        raise typer.Exit(code=1)


@config_app.command("validate")
def config_validate(config: ConfigOption = None) -> None:
    """Validate the Sentinel configuration file."""
    cfg_path = resolve_config_path(config)
    try:
        load_config(cfg_path)
    except ConfigError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"Configuration valid: {cfg_path}")


@config_app.command("show")
def config_show(config: ConfigOption = None) -> None:
    """Print the resolved and validated Sentinel configuration as YAML."""
    cfg_path = resolve_config_path(config)
    try:
        cfg = load_config(cfg_path)
    except ConfigError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(yaml.safe_dump(cfg.model_dump(), sort_keys=False), nl=False)


def _load_or_exit(config: Path | None) -> SentinelConfig:
    cfg_path = resolve_config_path(config)
    try:
        return load_config(cfg_path)
    except ConfigError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc


def _fmt_bytes(num: int | float) -> str:
    val = float(num)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0:
            return f"{val:.1f}{unit}"
        val /= 1024.0
    return f"{val:.1f}PB"


def _summarize_result(res: CollectorResult) -> str:
    if not res.ok:
        return res.error or "failed"
    d = res.data
    if res.name == "cpu_mem":
        ram = d.get("ram", {})
        return f"CPU {d.get('cpu_percent_total', '?')}% | RAM {ram.get('percent', '?')}%"
    if res.name == "processes":
        return f"{d.get('total_processes', 0)} procs"
    if res.name == "disk":
        return f"{len(d.get('mounts', []))} mounts"
    if res.name == "battery_temp":
        batt = d.get("battery", {})
        if batt.get("available"):
            return f"battery {batt.get('percent')}% (plugged={batt.get('power_plugged')})"
        return "sensors unavailable"
    if res.name == "ports":
        return f"{len(d.get('listening', []))} listening"
    if res.name == "network_probe":
        gw = d.get("gateway", {})
        up = d.get("upstream", {})
        dns = d.get("dns", {})
        return (
            f"gw={'ok' if gw.get('reachable') else 'down'} "
            f"upstream={'ok' if up.get('reachable') else 'down'} "
            f"dns={'ok' if dns.get('ok') else 'fail'}"
        )
    if res.name == "docker":
        if not d.get("available"):
            return str(d.get("reason", "unavailable"))
        return f"{len(d.get('containers', []))} containers"
    if res.name == "journal_tail":
        if not d.get("available"):
            return str(d.get("reason", "unavailable"))
        return f"{d.get('count', 0)} lines ({d.get('source')})"
    return "ok"


@app.command()
def collect(
    once: bool = typer.Option(
        False,
        "--once",
        help="Run enabled collectors once and store results.",
    ),
    json_out: bool = typer.Option(
        False,
        "--json",
        help="Output raw JSON results.",
    ),
    only: str | None = typer.Option(
        None,
        "--only",
        help="Run only the named collector.",
    ),
    config: ConfigOption = None,
) -> None:
    """Run collectors once and persist results to SQLite."""
    if not once:
        typer.echo("Pass --once to run a single collection pass (daemon mode is in P2).", err=True)
        raise typer.Exit(code=1)

    if only is not None and only not in COLLECTOR_REGISTRY:
        known = ", ".join(sorted(COLLECTOR_REGISTRY))
        typer.echo(f"Unknown collector '{only}'. Known collectors: {known}", err=True)
        raise typer.Exit(code=1)

    cfg = _load_or_exit(config)
    collectors = build_collectors(cfg, only=only)
    if not collectors:
        typer.echo("No matching collectors enabled.", err=True)
        raise typer.Exit(code=1)

    for c in collectors:
        if isinstance(c, ProcessesCollector):
            c.one_shot = True

    results = [run_collector_safely(c) for c in collectors]
    db_path = cfg.resolved_data_dir / "sentinel.db"
    with SentinelStore(db_path) as store:
        store.persist_results(results)

    if json_out:
        typer.echo(json.dumps([r.model_dump() for r in results], indent=2))
        return

    for res in results:
        status = "OK  " if res.ok else "FAIL"
        typer.echo(f"[{status}] {res.name:<14} ({res.duration_ms:4d}ms) {_summarize_result(res)}")


def _render_top_snapshot(cfg: SentinelConfig) -> str:
    names = ("cpu_mem", "disk", "processes", "ports", "network_probe")
    by_name: dict[str, CollectorResult] = {}
    for name in names:
        built = build_collectors(cfg, only=name)
        if built:
            if isinstance(built[0], ProcessesCollector):
                built[0].one_shot = True
            by_name[name] = run_collector_safely(built[0])

    lines: list[str] = [f"Sentinel Top — {time.strftime('%Y-%m-%d %H:%M:%S')}"]
    lines.append("=" * 68)

    cm = by_name.get("cpu_mem")
    if cm and cm.ok:
        d = cm.data
        ram = d.get("ram", {})
        sw = d.get("swap", {})
        load = d.get("load_avg") or {}
        lines.append(
            f"CPU : {d.get('cpu_percent_total', 0):5.1f}%  "
            f"Load: {load.get('1m', '-')}/{load.get('5m', '-')}/{load.get('15m', '-')}"
        )
        lines.append(
            f"RAM : {ram.get('percent', 0):5.1f}% "
            f"({_fmt_bytes(ram.get('used_bytes', 0))} / {_fmt_bytes(ram.get('total_bytes', 0))})  "
            f"Swap: {sw.get('percent', 0):4.1f}%"
        )
    elif cm:
        lines.append(f"CPU/RAM: unavailable ({cm.error})")

    dk = by_name.get("disk")
    if dk and dk.ok:
        lines.append("")
        lines.append("Disk:")
        for m in (dk.data.get("mounts") or [])[:6]:
            if m.get("primary"):
                tag = "[primary]"
            elif m.get("label"):
                tag = f"[{m['label']}]"
            else:
                tag = "         "
            lines.append(
                f"  {tag:<9} {m.get('mountpoint', ''):<22} {m.get('percent', 0):5.1f}%  "
                f"{_fmt_bytes(m.get('used_bytes', 0))} used / "
                f"{_fmt_bytes(m.get('free_bytes', 0))} free "
                f"({_fmt_bytes(m.get('total_bytes', 0))} total)"
            )
        totals = dk.data.get("totals")
        if isinstance(totals, dict) and totals.get("container_count"):
            lines.append(
                f"  Total ({totals['container_count']} container(s), dedup): "
                f"{_fmt_bytes(totals.get('used_bytes', 0))} used / "
                f"{_fmt_bytes(totals.get('free_bytes', 0))} free / "
                f"{_fmt_bytes(totals.get('total_bytes', 0))} total"
            )

    pr = by_name.get("processes")
    if pr and pr.ok:
        lines.append("")
        lines.append("Top Processes (by CPU):")
        lines.append(f"  {'PID':>7}  {'NAME':<20}  {'CPU%':>6}  {'RSS':>9}  CMD")
        for p in (pr.data.get("top_by_cpu") or [])[:5]:
            lines.append(
                f"  {p.get('pid', 0):>7}  {str(p.get('name', ''))[:20]:<20}  "
                f"{p.get('cpu_percent', 0):6.1f}  {_fmt_bytes(p.get('rss_bytes', 0)):>9}  "
                f"{str(p.get('cmdline', ''))[:40]}"
            )

    pt = by_name.get("ports")
    lines.append("")
    if pt and pt.ok:
        listening = pt.data.get("listening") or []
        summary = ", ".join(f"{x.get('port')}({x.get('proc') or '?'})" for x in listening[:8])
        lines.append(f"Listening Ports ({len(listening)}): {summary or 'none'}")
    elif pt:
        lines.append(f"Listening Ports: unavailable ({pt.error})")

    np = by_name.get("network_probe")
    if np and np.ok:
        gw = np.data.get("gateway", {})
        up = np.data.get("upstream", {})
        dns = np.data.get("dns", {})
        lines.append(
            f"Network: gw={gw.get('target')} ({'ok' if gw.get('reachable') else 'down'}, "
            f"loss={gw.get('loss_percent')}%) | "
            f"upstream={up.get('target')} ({'ok' if up.get('reachable') else 'down'}, "
            f"loss={up.get('loss_percent')}%) | "
            f"dns={dns.get('host')} ({'ok' if dns.get('ok') else 'fail'}, "
            f"{dns.get('duration_ms')}ms)"
        )
    elif np:
        lines.append(f"Network: unavailable ({np.error})")

    return "\n".join(lines)


def _render_top_from_db(cfg: SentinelConfig, pid: int) -> str | None:
    db_path = cfg.resolved_data_dir / "sentinel.db"
    if not db_path.exists():
        return None
    with SentinelStore(db_path) as store:
        latest = store.fetch_latest_metrics()
        procs = store.fetch_latest_processes(limit=5)
    if not latest:
        return None

    def _mval(name: str, default: float = 0.0) -> float:
        row = latest.get(name)
        return float(row["value"]) if row is not None else default

    lines: list[str] = [
        f"Sentinel Top (daemon pid={pid}) — {time.strftime('%Y-%m-%d %H:%M:%S')}"
    ]
    lines.append("=" * 68)
    lines.append(
        f"CPU : {_mval('cpu.total_percent'):5.1f}%  "
        f"Load: {_mval('cpu.load_1m'):.2f}/{_mval('cpu.load_5m'):.2f}/{_mval('cpu.load_15m'):.2f}"
    )
    ram_used = _mval("ram.used_bytes")
    ram_avail = _mval("ram.available_bytes")
    lines.append(
        f"RAM : {_mval('ram.percent'):5.1f}% "
        f"({_fmt_bytes(ram_used)} used / {_fmt_bytes(ram_avail)} avail)  "
        f"Swap: {_mval('swap.percent'):4.1f}%"
    )
    if procs:
        lines.append("")
        lines.append("Top Processes (from DB, by CPU):")
        lines.append(f"  {'PID':>7}  {'NAME':<22}  {'CPU%':>6}  {'RSS':>9}")
        for p in procs:
            lines.append(
                f"  {int(p['pid']):>7}  {str(p['name'])[:22]:<22}  "
                f"{float(p['cpu']):6.1f}  {_fmt_bytes(int(p['rss'])):>9}"
            )
    gw_ok = _mval("net.gateway.reachable") > 0.5
    up_ok = _mval("net.upstream.reachable") > 0.5
    dns_ok = _mval("net.dns.ok") > 0.5
    lines.append("")
    lines.append(
        f"Listening Ports: {int(_mval('ports.listening_count'))} | "
        f"Network: gw={'ok' if gw_ok else 'down'} "
        f"upstream={'ok' if up_ok else 'down'} "
        f"dns={'ok' if dns_ok else 'fail'} ({_mval('net.dns.duration_ms'):.0f}ms)"
    )
    return "\n".join(lines)


@app.command()
def top(
    watch: bool = typer.Option(False, "--watch", "-w", help="Refresh periodically until Ctrl+C."),
    interval: float = typer.Option(2.0, "--interval", "-n", min=0.5, help="Watch interval (s)."),
    config: ConfigOption = None,
) -> None:
    """Show a snapshot of CPU, RAM, disk, top processes, ports, and network."""
    cfg = _load_or_exit(config)

    def _render_once() -> str:
        live_pid = read_live_pid(cfg.resolved_data_dir / "sentinel.pid")
        if live_pid is not None:
            from_db = _render_top_from_db(cfg, live_pid)
            if from_db is not None:
                return from_db
        return _render_top_snapshot(cfg)

    if not watch:
        typer.echo(_render_once())
        return

    try:
        while True:
            snapshot = _render_once()
            typer.echo("\033[2J\033[H" + snapshot)
            time.sleep(interval)
    except KeyboardInterrupt:
        typer.echo("\nStopped.")


@app.command()
def start(
    foreground: bool = typer.Option(
        False, "--foreground", "-f", help="Run daemon in the foreground."
    ),
    config: ConfigOption = None,
) -> None:
    """Start the Sentinel daemon (uses launchctl bootstrap/kickstart if LaunchAgent is installed)."""
    cfg_path = resolve_config_path(config)
    cfg = _load_or_exit(cfg_path)
    try:
        if foreground:
            typer.echo(f"Starting Sentinel daemon in foreground (data_dir={cfg.resolved_data_dir})...")
            SentinelDaemon(cfg, config_path=cfg_path).run()
        elif is_service_installed(cfg):
            pid = start_installed_service(cfg)
            typer.echo(f"Sentinel LaunchAgent started (pid={pid}).")
        else:
            pid = start_daemon_detached(cfg_path)
            typer.echo(f"Sentinel daemon started (pid={pid}).")
    except (DaemonAlreadyRunningError, ServiceError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc


@app.command()
def stop(
    grace: float | None = typer.Option(
        None, "--grace", help="Grace period in seconds before SIGKILL."
    ),
    config: ConfigOption = None,
) -> None:
    """Stop the Sentinel daemon (uses launchctl bootout if LaunchAgent is installed)."""
    cfg = _load_or_exit(config)
    grace_s = grace if grace is not None else cfg.daemon.stop_grace_seconds
    if is_service_installed(cfg):
        stopped, msg = stop_installed_service(cfg, grace_seconds=grace_s)
    else:
        stopped, msg = stop_daemon(cfg.resolved_data_dir, grace_seconds=grace_s)
    typer.echo(msg)
    if not stopped:
        raise typer.Exit(code=1)


@app.command()
def restart(
    foreground: bool = typer.Option(
        False, "--foreground", "-f", help="Run daemon in the foreground after restart."
    ),
    config: ConfigOption = None,
) -> None:
    """Restart the Sentinel daemon (uses launchctl kickstart if LaunchAgent is installed)."""
    cfg_path = resolve_config_path(config)
    cfg = _load_or_exit(cfg_path)
    if not foreground and is_service_installed(cfg):
        try:
            pid = restart_installed_service(cfg)
            typer.echo(f"Sentinel LaunchAgent restarted (pid={pid}).")
        except ServiceError as exc:
            typer.echo(str(exc), err=True)
            raise typer.Exit(code=1) from exc
        return

    stopped, msg = stop_daemon(
        cfg.resolved_data_dir, grace_seconds=cfg.daemon.stop_grace_seconds
    )
    if stopped:
        typer.echo(msg)
    if foreground:
        SentinelDaemon(cfg, config_path=cfg_path).run()
    else:
        pid = start_daemon_detached(cfg_path)
        typer.echo(f"Sentinel daemon started (pid={pid}).")


@app.command()
def status(
    history: bool = typer.Option(
        False, "--history", help="Show self-health metrics history from SQLite."
    ),
    profile: bool = typer.Option(
        False, "--profile", help="Show per-task CPU and wall time profile from SQLite."
    ),
    hours: float = typer.Option(24.0, "--hours", min=0.1, help="History/profile window in hours."),
    config: ConfigOption = None,
) -> None:
    """Show daemon status, collector health, loop lag, ring buffer, DB size, --history, or --profile."""
    cfg = _load_or_exit(config)
    data_dir = cfg.resolved_data_dir

    if profile:
        db_path = data_dir / "sentinel.db"
        if not db_path.exists():
            typer.echo("No SQLite database found.", err=True)
            raise typer.Exit(code=1)
        with SentinelStore(db_path) as store:
            tasks = store.fetch_task_profile(hours=hours)
        if not tasks:
            typer.echo(f"No task profile data in the last {hours:g}h.")
            return
        typer.echo(f"Sentinel Task Profile (last {hours:g}h, sorted by total CPU ms)")
        typer.echo(
            f"{'TASK':<28} {'COUNT':>7} {'CPU_MS':>10} {'WALL_MS':>10} {'MEAN_MS':>9} {'MAX_MS':>9}"
        )
        for t in tasks:
            typer.echo(
                f"{t['task']:<28} {t['count']:>7} {t['total_cpu_ms']:>10.2f} "
                f"{t['total_wall_ms']:>10.2f} {t['mean_ms']:>9.2f} {t['max_ms']:>9.2f}"
            )
        return

    if history:
        db_path = data_dir / "sentinel.db"
        if not db_path.exists():
            typer.echo("No SQLite database found.", err=True)
            raise typer.Exit(code=1)
        with SentinelStore(db_path) as store:
            hist = store.fetch_self_health_history(hours=hours)
        rss = hist["rss_bytes"]
        cpu = hist["cpu_percent"]
        lag = hist["loop_lag_ms"]
        db_s = hist["db_size_bytes"]
        typer.echo(f"Sentinel Self-Health History (last {hours:g}h)")
        typer.echo(
            f"  RSS (MB) : min={rss['min']/(1024**2):.2f} avg={rss['avg']/(1024**2):.2f} "
            f"max={rss['max']/(1024**2):.2f} trend={rss['delta']/(1024**2):+.2f}MB "
            f"(samples={rss['count']})"
        )
        typer.echo(f"  CPU (%)  : avg={cpu['avg']:.2f}% max={cpu['max']:.2f}%")
        typer.echo(f"  Loop Lag : avg={lag['avg']:.2f}ms max={lag['max']:.2f}ms")
        typer.echo(
            f"  DB Size  : last={_fmt_bytes(db_s['last'])} (delta={db_s['delta']/1024:+.1f}KB)"
        )
        typer.echo(
            f"  Events   : restarts={hist['restart_count']} sleep_gaps={hist['sleep_gaps']}"
        )
        return

    pid = read_live_pid(data_dir / "sentinel.pid")
    if pid is None:
        typer.echo("Sentinel daemon: STOPPED")
        raise typer.Exit(code=1)

    status_file = data_dir / "daemon.status.json"
    st: dict[str, Any] = {}
    if status_file.exists():
        try:
            st = json.loads(status_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            st = {}

    typer.echo(f"Sentinel daemon: RUNNING (pid={pid})")
    if st:
        uptime_s = float(st.get("uptime_seconds", 0.0))
        rss = _fmt_bytes(int(st.get("daemon_rss_bytes", 0)))
        cpu = float(st.get("daemon_cpu_percent", 0.0))
        db_sz = _fmt_bytes(int(st.get("db_size_bytes", 0)))
        rb = st.get("ring_buffer", {})
        sched = st.get("scheduler", {})
        oldest = rb.get("oldest")
        newest = rb.get("newest")
        age_span = (
            f"{(float(newest) - float(oldest)):.1f}s"
            if oldest is not None and newest is not None
            else "empty"
        )
        typer.echo(f"Uptime      : {uptime_s:.1f}s")
        typer.echo(f"Daemon Res  : CPU {cpu:.2f}% | RSS {rss} | Queue {st.get('queue_depth', 0)}")
        typer.echo(f"DB Size     : {db_sz}")
        typer.echo(
            f"Ring Buffer : {rb.get('size', 0)} snapshots (span={age_span}, "
            f"window={rb.get('window_seconds', cfg.ring_buffer.window_seconds)}s)"
        )
        bl = st.get("baselines")
        if isinstance(bl, dict):
            typer.echo(
                f"Baselines   : {bl.get('total_buckets', 0)} buckets, "
                f"{bl.get('total_values', 0)} units "
                f"(~{_fmt_bytes(int(bl.get('est_memory_bytes', 0)))})"
            )
        typer.echo(
            f"Loop Lag    : last={sched.get('last_loop_lag_ms', 0)}ms | "
            f"avg={sched.get('avg_loop_lag_ms', 0)}ms | "
            f"max={sched.get('max_loop_lag_ms', 0)}ms | "
            f"sleep_gaps={sched.get('sleep_gaps_detected', 0)}"
        )
        collectors = sched.get("collectors", {})
        if collectors:
            typer.echo("")
            typer.echo("Collectors:")
            typer.echo(
                f"  {'NAME':<15} {'INT':>4} {'LAST_OK':<19} {'FAILS':>5} {'BACKOFF':>8} {'SKIP':>5}"
            )
            for cname, cst in collectors.items():
                last_ok = cst.get("last_ok_ts")
                ok_str = (
                    time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(last_ok)))
                    if last_ok
                    else "never"
                )
                typer.echo(
                    f"  {cname:<15} {int(cst.get('interval_seconds', 0)):>3}s "
                    f"{ok_str:<19} {int(cst.get('consecutive_failures', 0)):>5} "
                    f"{float(cst.get('backoff_remaining_s', 0.0)):>7.1f}s "
                    f"{int(cst.get('skipped_ticks', 0)):>5}"
                )
                if cst.get("last_error"):
                    typer.echo(f"    last_error: {str(cst['last_error'])[:100]}")


@app.command()
def buffer(
    json_out: bool = typer.Option(False, "--json", help="Dump full ring buffer snapshots as JSON."),
    config: ConfigOption = None,
) -> None:
    """Inspect the persisted ring buffer snapshot file."""
    cfg = _load_or_exit(config)
    buf_path = cfg.resolved_data_dir / "buffer.snapshot.json.gz"
    if not buf_path.exists():
        typer.echo(f"No ring buffer snapshot found at {buf_path}")
        raise typer.Exit(code=1)

    try:
        with gzip.open(buf_path, "rb") as gz:
            payload = json.loads(gz.read().decode("utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        typer.echo(f"Failed to read ring buffer snapshot: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if json_out:
        typer.echo(json.dumps(payload, indent=2))
        return

    snapshots = payload.get("snapshots") or []
    flushed_at = payload.get("flushed_at")
    flushed_str = (
        time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(flushed_at)))
        if flushed_at
        else "unknown"
    )
    oldest = snapshots[0].get("ts") if snapshots else None
    newest = snapshots[-1].get("ts") if snapshots else None
    span_str = (
        f"{float(newest) - float(oldest):.1f}s"
        if oldest is not None and newest is not None
        else "0.0s"
    )
    collectors_present: set[str] = set()
    for snap in snapshots:
        collectors_present.update((snap.get("results") or {}).keys())

    typer.echo(f"Ring Buffer Snapshot ({buf_path})")
    typer.echo(f"  Flushed At : {flushed_str}")
    typer.echo(f"  Entries    : {len(snapshots)} (span={span_str})")
    typer.echo(f"  Collectors : {', '.join(sorted(collectors_present)) or 'none'}")


@incidents_app.command("list")
def incidents_list(
    status_filter: str = typer.Option("open", "--status", help="Filter: open | all | resolved | acknowledged."),
    limit: int = typer.Option(20, "--limit", min=1, help="Max incidents to show."),
    config: ConfigOption = None,
) -> None:
    """List Sentinel incidents."""
    cfg = _load_or_exit(config)
    db_path = cfg.resolved_data_dir / "sentinel.db"
    if not db_path.exists():
        typer.echo("No incidents database found.")
        return

    with SentinelStore(db_path) as store:
        rows = store.list_incidents(status=status_filter, limit=limit)

    if not rows:
        typer.echo(f"No incidents matching status='{status_filter}'.")
        return

    typer.echo(
        f"{'ID':<10} {'SEV':<9} {'STATUS':<12} {'EPISODES':>8} {'EVALS':>6} {'OPENED':<19} TITLE"
    )
    for r in rows:
        opened = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(r["opened_at"])))
        typer.echo(
            f"{str(r['id']):<10} {str(r['severity']):<9} {str(r['status']):<12} "
            f"{int(r.get('occurrences') or 1):>8} {int(r.get('eval_count') or 1):>6} "
            f"{opened:<19} {str(r['title'])[:44]}"
        )


def _load_bundle_artifacts(
    bundle_path: str | None,
) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any]]:
    if not bundle_path:
        return [], {}, {}
    bdir = Path(bundle_path)
    if not bdir.exists():
        return [], {}, {}
    snaps: list[dict[str, Any]] = []
    snaps_gz = bdir / "snapshots.json.gz"
    if snaps_gz.exists():
        try:
            with gzip.open(snaps_gz, "rb") as gz:
                snaps = json.loads(gz.read().decode("utf-8"))
        except (OSError, json.JSONDecodeError):
            snaps = []
    trig: dict[str, Any] = {}
    trig_path = bdir / "trigger.json"
    if trig_path.exists():
        try:
            trig = json.loads(trig_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            trig = {}
    ctx: dict[str, Any] = {}
    ctx_path = bdir / "context.json"
    if ctx_path.exists():
        try:
            ctx = json.loads(ctx_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            ctx = {}
    return snaps, trig, ctx


def _regenerate_bundle_postmortem(inc: dict[str, Any]) -> str:
    snaps, trig, _ctx = _load_bundle_artifacts(inc.get("bundle_path"))
    pm_text = generate_postmortem(
        incident=inc,
        snapshots=snaps,
        trigger_history=trig.get("history") if isinstance(trig, dict) else None,
        space_consumers=trig.get("space_consumers") if isinstance(trig, dict) else None,
    )
    bp = inc.get("bundle_path")
    if bp:
        bdir = Path(str(bp))
        if bdir.exists():
            (bdir / "postmortem.md").write_text(redact_text(pm_text), encoding="utf-8")
    return pm_text


@incidents_app.command("show")
def incidents_show(
    incident_id: str = typer.Argument(..., help="Incident ID."),
    config: ConfigOption = None,
) -> None:
    """Show incident summary, bundle stats, and up-to-date postmortem."""
    cfg = _load_or_exit(config)
    db_path = cfg.resolved_data_dir / "sentinel.db"
    if not db_path.exists():
        typer.echo("No incidents database found.", err=True)
        raise typer.Exit(code=1)

    with SentinelStore(db_path) as store:
        inc = store.get_incident(incident_id)
        if inc is None:
            typer.echo(f"Incident '{incident_id}' not found.", err=True)
            raise typer.Exit(code=1)

    opened = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(inc["opened_at"])))
    episodes = int(inc.get("occurrences") or 1)
    evals = int(inc.get("eval_count") or episodes)
    typer.echo(f"Incident {inc['id']} [{inc['severity']}] ({inc['status']})")
    typer.echo(f"  Title  : {inc['title']}")
    typer.echo(f"  Opened : {opened} | Episodes: {episodes} | Triggered evaluations: {evals}")
    typer.echo(f"  Bundle : {inc.get('bundle_path') or 'pending'}")

    snaps, _trig, ctx = _load_bundle_artifacts(inc.get("bundle_path"))
    b_stats = ctx.get("bundle") if isinstance(ctx, dict) else None
    if isinstance(b_stats, dict):
        comp_b = int(b_stats.get("snapshots_compressed_bytes") or 0)
        uncomp_b = int(b_stats.get("snapshots_uncompressed_bytes") or 0)
        typer.echo(
            f"  Stats  : snapshots={b_stats.get('snapshot_count', len(snaps))}, "
            f"span=-{b_stats.get('span_before_trigger_s', 0)}s/+"
            f"{b_stats.get('span_after_trigger_s', 0)}s, "
            f"compressed={_fmt_bytes(comp_b)}, uncompressed={_fmt_bytes(uncomp_b)}, "
            f"truncated={'yes' if b_stats.get('truncated') else 'no'}"
        )
    typer.echo("")
    typer.echo(_regenerate_bundle_postmortem(inc))


@incidents_app.command("ack")
def incidents_ack(
    incident_id: str = typer.Argument(..., help="Incident ID."),
    config: ConfigOption = None,
) -> None:
    """Acknowledge an incident and update its postmortem."""
    cfg = _load_or_exit(config)
    db_path = cfg.resolved_data_dir / "sentinel.db"
    with SentinelStore(db_path) as store:
        inc = store.get_incident(incident_id)
        if inc is None:
            typer.echo(f"Incident '{incident_id}' not found.", err=True)
            raise typer.Exit(code=1)
        inc["status"] = "acknowledged"
        store.upsert_incident(inc)
        store.insert_event(
            time.time(),
            "incidents",
            "info",
            f"Incident {incident_id} acknowledged via CLI",
            {"incident_id": incident_id},
        )
    _regenerate_bundle_postmortem(inc)
    typer.echo(f"Incident {incident_id} acknowledged.")


@incidents_app.command("resolve")
def incidents_resolve(
    incident_id: str = typer.Argument(..., help="Incident ID."),
    reason: str = typer.Option(..., "--reason", "-r", help="Resolution reason."),
    config: ConfigOption = None,
) -> None:
    """Resolve an incident and regenerate its postmortem."""
    cfg = _load_or_exit(config)
    db_path = cfg.resolved_data_dir / "sentinel.db"
    now_wall = time.time()
    with SentinelStore(db_path) as store:
        inc = store.get_incident(incident_id)
        if inc is None:
            typer.echo(f"Incident '{incident_id}' not found.", err=True)
            raise typer.Exit(code=1)
        inc["status"] = "resolved"
        inc["resolved_at"] = now_wall
        inc["resolved_reason"] = reason
        store.upsert_incident(inc)
        store.insert_event(
            now_wall,
            "incidents",
            "info",
            f"Incident {incident_id} resolved: {reason}",
            {"incident_id": incident_id},
        )

    _regenerate_bundle_postmortem(inc)
    typer.echo(f"Incident {incident_id} resolved.")


@incidents_app.command("create")
def incidents_create(
    title: str = typer.Option(..., "--title", "-t", help="Incident title."),
    severity: str = typer.Option("warning", "--severity", "-s", help="info | warning | critical."),
    config: ConfigOption = None,
) -> None:
    """Create a manual incident with a diagnostic bundle."""
    sev = severity.lower().strip()
    if sev not in ("info", "warning", "critical"):
        typer.echo("Severity must be one of: info, warning, critical.", err=True)
        raise typer.Exit(code=1)

    cfg = _load_or_exit(config)
    data_dir = cfg.resolved_data_dir
    db_path = data_dir / "sentinel.db"
    rb = RingBuffer(
        window_seconds=cfg.ring_buffer.window_seconds,
        max_entries=cfg.ring_buffer.max_entries,
    )
    rb.restore_from_file(data_dir / "buffer.snapshot.json.gz", max_age_seconds=3600.0)
    with SentinelStore(db_path) as store:
        inc = create_manual_incident(
            store=store,
            data_dir=data_dir,
            title=title,
            severity=sev,
            snapshots=rb.dump(),
            config=cfg,
        )
    typer.echo(f"Created manual incident {inc['id']} (bundle: {inc['bundle_path']})")


@incidents_app.command("open")
def incidents_open(
    incident_id: str = typer.Argument(..., help="Incident ID."),
    config: ConfigOption = None,
) -> None:
    """Open the incident bundle folder in Finder."""
    cfg = _load_or_exit(config)
    db_path = cfg.resolved_data_dir / "sentinel.db"
    with SentinelStore(db_path) as store:
        inc = store.get_incident(incident_id)
    if inc is None or not inc.get("bundle_path"):
        typer.echo(f"Bundle not found for incident '{incident_id}'.", err=True)
        raise typer.Exit(code=1)
    subprocess.run(["open", str(inc["bundle_path"])], check=False, shell=False)


@app.command("export")
def export_incident(
    incident_id: str = typer.Argument(..., help="Incident ID to export."),
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Output zip file path."),
    ] = None,
    sanitize: Annotated[
        bool,
        typer.Option(
            "--sanitize/--no-sanitize",
            help="Anonymize local username/home paths/hostname in addition to secret redaction.",
        ),
    ] = True,
    config: ConfigOption = None,
) -> None:
    """Export an incident bundle as a redacted/sanitized 0600 zip archive."""
    cfg = _load_or_exit(config)
    db_path = cfg.resolved_data_dir / "sentinel.db"
    with SentinelStore(db_path) as store:
        inc = store.get_incident(incident_id)
    if inc is None or not inc.get("bundle_path"):
        typer.echo(f"Bundle not found for incident '{incident_id}'.", err=True)
        raise typer.Exit(code=1)

    bdir = Path(str(inc["bundle_path"]))
    if not bdir.exists():
        typer.echo(f"Bundle directory missing: {bdir}", err=True)
        raise typer.Exit(code=1)

    zip_path = output or Path(f"sentinel-incident-{incident_id}.zip")
    export_incident_bundle(bdir, zip_path, sanitize=sanitize)
    typer.echo(f"Exported {'sanitized' if sanitize else 'redacted'} bundle to {zip_path}")


@app.command("export-db")
def export_db(
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Output SQLite file path."),
    ] = None,
    sanitize: Annotated[
        bool,
        typer.Option(
            "--sanitize/--no-sanitize",
            help="Anonymize local username/home paths/hostname in addition to secret redaction.",
        ),
    ] = True,
    config: ConfigOption = None,
) -> None:
    """Export a sanitized, VACUUMed copy of sentinel.db for safe sharing."""
    cfg = _load_or_exit(config)
    db_path = cfg.resolved_data_dir / "sentinel.db"
    if not db_path.exists():
        typer.echo(f"Database not found: {db_path}", err=True)
        raise typer.Exit(code=1)

    out_path = output or Path("sentinel-sanitized.db")
    export_sanitized_db(db_path, out_path, anonymize_host=sanitize)
    typer.echo(f"Exported sanitized database to {out_path}")


def _parse_window_seconds(window: str) -> int:
    w = window.strip().lower()
    if w.endswith("m") and w[:-1].isdigit():
        return int(w[:-1]) * 60
    if w.endswith("h") and w[:-1].isdigit():
        return int(w[:-1]) * 3600
    if w.endswith("s") and w[:-1].isdigit():
        return int(w[:-1])
    if w.isdigit():
        return int(w)
    raise ValueError(f"Invalid window '{window}' (expected e.g. 5m, 300s, 1h)")


def _parse_replay_ts(at: str, date_str: str | None) -> float:
    base_date = (
        datetime.date.fromisoformat(date_str) if date_str else datetime.date.today()
    )
    parts = [int(p) for p in at.strip().split(":")]
    if len(parts) == 2:
        t = datetime.time(parts[0], parts[1], 0)
    elif len(parts) == 3:
        t = datetime.time(parts[0], parts[1], parts[2])
    else:
        raise ValueError(f"Invalid --at time '{at}' (expected HH:MM or HH:MM:SS)")
    dt = datetime.datetime.combine(base_date, t)
    return dt.timestamp()


@app.command()
def replay(
    at: str = typer.Option(..., "--at", help="Target local time (HH:MM or HH:MM:SS)."),
    date: str | None = typer.Option(None, "--date", help="Date (YYYY-MM-DD, default today)."),
    window: str = typer.Option("5m", "--window", help="Window width (e.g. 5m, 10m)."),
    config: ConfigOption = None,
) -> None:
    """Reconstruct a per-minute timeline around a given timestamp from SQLite."""
    try:
        center_ts = _parse_replay_ts(at, date)
        win_s = _parse_window_seconds(window)
    except ValueError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc

    cfg = _load_or_exit(config)
    db_path = cfg.resolved_data_dir / "sentinel.db"
    if not db_path.exists():
        typer.echo("No SQLite database found.", err=True)
        raise typer.Exit(code=1)

    half = win_s / 2.0
    start_ts = center_ts - half
    end_ts = center_ts + half

    with SentinelStore(db_path) as store:
        metrics = store.fetch_metrics_window(start_ts, end_ts)
        procs = store.fetch_processes_window(start_ts, end_ts)
        incidents = store.list_incidents(status="all", limit=200)

    overlapping_bundles = [
        inc
        for inc in incidents
        if float(inc["opened_at"]) <= end_ts
        and (inc["resolved_at"] is None or float(inc["resolved_at"]) >= start_ts)
    ]

    typer.echo(
        f"Sentinel Replay: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(start_ts))} "
        f"-> {time.strftime('%H:%M:%S', time.localtime(end_ts))}"
    )
    if overlapping_bundles:
        for inc in overlapping_bundles:
            typer.echo(
                f"  [Bundle] {inc['id']} ({inc['severity']}, {inc['status']}): "
                f"{inc.get('bundle_path') or 'pending'}"
            )
    typer.echo("")

    buckets: dict[int, dict[str, list[float]]] = {}
    for m in metrics:
        mname = str(m["name"])
        if mname in ("disk.percent", "disk.free_bytes"):
            try:
                lbl = json.loads(str(m.get("labels") or "{}"))
            except json.JSONDecodeError:
                lbl = {}
            is_primary = lbl.get("primary") is True or lbl.get("mount") == "/System/Volumes/Data"
            if not is_primary and lbl:
                continue
        minute_key = int(float(m["ts"]) // 60) * 60
        b = buckets.setdefault(minute_key, {})
        b.setdefault(mname, []).append(float(m["value"]))

    proc_buckets: dict[int, dict[str, float]] = {}
    for p in procs:
        minute_key = int(float(p["ts"]) // 60) * 60
        pb = proc_buckets.setdefault(minute_key, {})
        name = str(p["name"])
        pb[name] = max(pb.get(name, 0.0), float(p["cpu"]))

    if not buckets:
        typer.echo("No metrics recorded in this window.")
        return

    typer.echo(
        f"{'MINUTE':<19} {'CPU%':>6} {'RAM%':>6} {'SWAP%':>6} {'DISK%':>6} {'FREE':>7}  TOP_PROCS"
    )
    last_disk_pct: float | None = None
    last_disk_free: float | None = None
    for mkey in sorted(buckets):
        b = buckets[mkey]

        def _avg(k: str, bucket: dict[str, list[float]] = b) -> str:
            vals = bucket.get(k)
            return f"{sum(vals)/len(vals):5.1f}%" if vals else "   N/A"

        dp_vals = b.get("disk.percent")
        if dp_vals:
            last_disk_pct = sum(dp_vals) / len(dp_vals)
        df_vals = b.get("disk.free_bytes")
        if df_vals:
            last_disk_free = sum(df_vals) / len(df_vals)

        disk_pct_str = f"{last_disk_pct:5.1f}%" if last_disk_pct is not None else "   N/A"
        disk_free_str = (
            f"{last_disk_free / (1024**3):5.1f}GB" if last_disk_free is not None else "    N/A"
        )

        top_p = sorted(proc_buckets.get(mkey, {}).items(), key=lambda x: x[1], reverse=True)[:3]
        top_str = ", ".join(f"{n}({c:.1f}%)" for n, c in top_p) or "-"
        t_str = time.strftime("%Y-%m-%d %H:%M", time.localtime(mkey))
        typer.echo(
            f"{t_str:<19} {_avg('cpu.total_percent'):>6} {_avg('ram.percent'):>6} "
            f"{_avg('swap.percent'):>6} {disk_pct_str:>6} {disk_free_str:>7}  {top_str}"
        )


@rules_app.command("list")
def rules_list(config: ConfigOption = None) -> None:
    """List configured detection rules, thresholds, and current state."""
    cfg = _load_or_exit(config)
    built = {r.name: r for r in build_rules(cfg)}

    active_by_rule: dict[str, dict[str, Any]] = {}
    db_path = cfg.resolved_data_dir / "sentinel.db"
    if db_path.exists():
        with SentinelStore(db_path) as store:
            for inc in store.load_unresolved_incidents():
                active_by_rule.setdefault(str(inc.get("rule") or ""), inc)

    typer.echo(f"{'RULE':<18} {'ENABLED':<8} {'STATE':<12} {'LAST_SEEN':<19} THRESHOLDS")
    for rname in sorted(RULE_REGISTRY):
        rc = cfg.detection.rules.get(rname)
        enabled = rc.enabled if rc else False
        rule_obj = built.get(rname)
        thresh = rule_obj.thresholds_summary if rule_obj else (rc.thresholds if rc else {})
        active_inc = active_by_rule.get(rname)
        state = f"{active_inc['severity']} ({active_inc['status']})" if active_inc else "ok"
        last_seen = (
            time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(active_inc["last_seen_at"])))
            if active_inc and active_inc.get("last_seen_at")
            else "-"
        )
        typer.echo(
            f"{rname:<18} {str(enabled):<8} {state:<12} {last_seen:<19} {json.dumps(thresh)}"
        )


def _load_baseline_engine(cfg: SentinelConfig) -> BaselineEngine:
    bc = cfg.detection.baselines
    eng = BaselineEngine(
        unit_seconds=bc.unit_seconds,
        eval_interval_seconds=bc.eval_interval_seconds,
        min_samples_bucket=bc.min_samples_bucket,
        min_samples_global=bc.min_samples_global,
        z_threshold=bc.z_threshold,
        consecutive_samples=bc.consecutive_samples,
        resolve_consecutive=bc.resolve_consecutive,
        max_bucket_values=bc.max_bucket_values,
        recompute_interval_seconds=bc.recompute_interval_seconds,
        contamination_pause_max_seconds=bc.contamination_pause_max_seconds,
    )
    db_path = cfg.resolved_data_dir / "sentinel.db"
    if db_path.exists():
        with SentinelStore(db_path) as store:
            eng.load_from_store(store)
    return eng


@baseline_app.command("status")
def baseline_status(config: ConfigOption = None) -> None:
    """Show per-metric baseline bucket counts and warm-up state."""
    cfg = _load_or_exit(config)
    eng = _load_baseline_engine(cfg)
    summary = eng.get_status_summary()
    typer.echo(
        f"Baselines: {summary['total_buckets']} buckets, {summary['total_values']} units "
        f"(~{_fmt_bytes(summary['est_memory_bytes'])})"
    )
    typer.echo(f"{'METRIC':<22} {'BUCKETS':>7} {'GLOBAL_N':>8} {'CUR_N':>6}  STATE")
    for mname, info in summary["metrics"].items():
        typer.echo(
            f"{mname:<22} {info['buckets_populated']:>7} {info['global_n']:>8} "
            f"{info['current_bucket_n']:>6}  {info['state']}"
        )


@baseline_app.command("show")
def baseline_show(
    metric: str = typer.Argument(..., help="Baselined metric name."),
    bucket: str = typer.Option("global", "--bucket", "-b", help="Bucket (e.g. weekday-14, global)."),
    config: ConfigOption = None,
) -> None:
    """Show statistics (median, MAD, p5/p95, n) for a metric bucket."""
    if metric not in METRIC_SPEC_MAP:
        typer.echo(f"Unknown metric '{metric}'. Valid: {', '.join(METRIC_SPEC_MAP)}", err=True)
        raise typer.Exit(code=1)
    cfg = _load_or_exit(config)
    eng = _load_baseline_engine(cfg)
    bs = eng._buckets.get((metric, bucket))  # noqa: SLF001
    if bs is None or bs.n == 0:
        typer.echo(f"No data for {metric} [{bucket}].")
        raise typer.Exit(code=1)
    med, mad, n = bs.ensure_stats(time.time(), eng.recompute_interval_seconds)
    p5, p95 = bs.percentiles()
    updated = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(bs.updated_at)) if bs.updated_at else "N/A"
    typer.echo(f"Baseline: {metric} [{bucket}]")
    typer.echo(f"  n          : {n}")
    typer.echo(f"  median     : {med:.3f}")
    typer.echo(f"  MAD (scaled): {mad:.3f}")
    typer.echo(f"  p5 / p95   : {p5:.3f} / {p95:.3f}")
    typer.echo(f"  updated_at : {updated}")


@baseline_app.command("explain")
def baseline_explain(config: ConfigOption = None) -> None:
    """Explain current z-scores and alert eligibility for all baselined metrics."""
    cfg = _load_or_exit(config)
    eng = _load_baseline_engine(cfg)
    db_path = cfg.resolved_data_dir / "sentinel.db"
    latest: dict[str, dict[str, Any]] = {}
    if db_path.exists():
        with SentinelStore(db_path) as store:
            latest = store.fetch_latest_metrics()

    now = time.time()
    typer.echo(
        f"{'METRIC':<22} {'CURRENT':>10} {'BUCKET':<12} {'MEDIAN':>10} {'Z':>7} {'ALERT':<6}"
    )
    for spec in BASELINED_METRICS:
        row = latest.get(spec.db_metric)
        if row is None:
            typer.echo(f"{spec.name:<22} {'N/A':>10} {'-':<12} {'-':>10} {'-':>7} {'no':<6}")
            continue
        val = float(row["value"]) if not spec.is_rate else 0.0
        scored = eng.score_value(spec.name, val, now)
        if scored["status"] != "ready":
            typer.echo(
                f"{spec.name:<22} {val:>10.2f} {'warming_up':<12} {'-':>10} {'-':>7} {'no':<6}"
            )
        else:
            typer.echo(
                f"{spec.name:<22} {scored['value']:>10.2f} {str(scored['bucket_used']):<12} "
                f"{scored['median']:>10.2f} {scored['z_score']:>7.2f} "
                f"{'YES' if scored['would_alert'] else 'no':<6}"
            )


@baseline_app.command("rebuild")
def baseline_rebuild(
    from_db: bool = typer.Option(True, "--from-db", help="Rebuild baselines from SQLite metrics."),
    config: ConfigOption = None,
) -> None:
    """Rebuild baseline buckets from stored SQLite metrics using Pandas."""
    if not from_db:
        typer.echo("Pass --from-db to rebuild from SQLite.", err=True)
        raise typer.Exit(code=1)
    cfg = _load_or_exit(config)
    db_path = cfg.resolved_data_dir / "sentinel.db"
    if not db_path.exists():
        typer.echo("No SQLite database found.", err=True)
        raise typer.Exit(code=1)
    bc = cfg.detection.baselines
    eng = BaselineEngine(
        unit_seconds=bc.unit_seconds,
        eval_interval_seconds=bc.eval_interval_seconds,
        min_samples_bucket=bc.min_samples_bucket,
        min_samples_global=bc.min_samples_global,
        z_threshold=bc.z_threshold,
        consecutive_samples=bc.consecutive_samples,
        resolve_consecutive=bc.resolve_consecutive,
        max_bucket_values=bc.max_bucket_values,
        recompute_interval_seconds=bc.recompute_interval_seconds,
        contamination_pause_max_seconds=bc.contamination_pause_max_seconds,
    )
    with SentinelStore(db_path) as store:
        units = eng.backfill_from_db(store)
        summary = eng.get_status_summary()
    typer.echo(
        f"Rebuilt baselines from DB: {units} 30s-units across {summary['total_buckets']} buckets."
    )


@service_app.command("install")
def service_install(
    dry_run: bool = typer.Option(False, "--dry-run", help="Render plist without installing."),
    config: ConfigOption = None,
) -> None:
    """Install and start Sentinel as a macOS LaunchAgent."""
    cfg_path = resolve_config_path(config)
    cfg = _load_or_exit(cfg_path)
    try:
        plist_path, plist_bytes, pid = install_service(cfg, cfg_path, dry_run=dry_run)
    except ServiceError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc

    if dry_run:
        typer.echo(f"# Dry run — would write {plist_path}")
        typer.echo(plist_bytes.decode("utf-8"), nl=False)
        return

    typer.echo(f"Installed LaunchAgent: {plist_path}")
    if pid is not None:
        typer.echo(f"Sentinel LaunchAgent running (pid={pid}).")
    else:
        typer.echo("LaunchAgent installed; daemon pid not yet observed.", err=True)
        raise typer.Exit(code=1)


@service_app.command("uninstall")
def service_uninstall(config: ConfigOption = None) -> None:
    """Bootout and remove the LaunchAgent plist (keeps all data and logs)."""
    cfg = _load_or_exit(config)
    plist_path, existed = uninstall_service(cfg)
    if existed:
        typer.echo(f"Uninstalled LaunchAgent: {plist_path} (data and logs preserved)")
    else:
        typer.echo(f"LaunchAgent plist was not present ({plist_path}); ran bootout.")


@service_app.command("status")
def service_status_cmd(config: ConfigOption = None) -> None:
    """Show LaunchAgent registration (`launchctl print`) and Sentinel daemon status."""
    cfg = _load_or_exit(config)
    info = get_service_status(cfg)
    typer.echo(
        f"LaunchAgent {info['label']}: installed={info['installed']} loaded={info['loaded']}"
    )
    typer.echo(f"Plist: {info['plist_path']}")
    out_lines = str(info["launchctl_print"]).splitlines()[:25]
    if out_lines:
        typer.echo("\n".join(out_lines))


@service_app.command("restart")
def service_restart_cmd(config: ConfigOption = None) -> None:
    """Restart the installed LaunchAgent via `launchctl kickstart -k`."""
    cfg = _load_or_exit(config)
    try:
        pid = restart_installed_service(cfg)
    except ServiceError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"Sentinel LaunchAgent restarted (pid={pid}).")


@service_app.command("logs")
def service_logs(
    tail: int = typer.Option(50, "--tail", "-n", min=1, help="Number of lines to show."),
    config: ConfigOption = None,
) -> None:
    """Show tail of Sentinel LaunchAgent and daemon logs."""
    cfg = _load_or_exit(config)
    log_dir = cfg.resolved_log_dir
    for fname in ("sentinel.log", "launchd.stderr.log", "launchd.stdout.log"):
        fpath = log_dir / fname
        if not fpath.exists():
            continue
        lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
        typer.echo(f"=== {fpath} (last {min(tail, len(lines))} lines) ===")
        for line in lines[-tail:]:
            typer.echo(line)


def _build_healer(cfg: SentinelConfig) -> tuple[RunbookRegistry, RunbookExecutor]:
    rb_dir = Path(cfg.healing.runbooks_dir).expanduser()
    reg = RunbookRegistry(rb_dir, mode_overrides=cfg.healing.runbook_modes)
    db_path = cfg.resolved_data_dir / "sentinel.db"
    with SentinelStore(db_path) as store:
        store.migrate()
    return reg, RunbookExecutor(config=cfg, registry=reg, db_path=db_path)


def _build_runbook_context(
    cfg: SentinelConfig,
    incident_id: str | None,
    port: int | None,
    pid: int | None,
) -> dict[str, Any]:
    trig: dict[str, Any] = {}
    if port is not None:
        trig["port"] = port
    if pid is not None:
        trig["pid"] = pid
    if incident_id:
        db_path = cfg.resolved_data_dir / "sentinel.db"
        if db_path.exists():
            with SentinelStore(db_path) as store:
                inc = store.get_incident(incident_id)
                if inc is not None:
                    raw_t = inc.get("trigger")
                    t_obj = json.loads(raw_t) if isinstance(raw_t, str) else (raw_t or {})
                    if isinstance(t_obj, dict):
                        trig = {**t_obj, **trig}
    return {"trigger": trig}


@runbooks_app.command("list")
def runbooks_list(config: ConfigOption = None) -> None:
    """List all loaded runbooks and their current mode."""
    cfg = _load_or_exit(config)
    reg, _ = _build_healer(cfg)
    if reg.last_errors:
        for err in reg.last_errors:
            typer.echo(f"Validation error: {err}", err=True)
    specs = reg.list_all()
    if not specs:
        typer.echo("No runbooks found.")
        return
    typer.echo(f"{'NAME':<18} {'MODE':<8} {'TRIGGER':<22} DESCRIPTION")
    for s in specs:
        trig_desc = f"{s.trigger.type}:{s.trigger.match.get('rule', '-')}"
        typer.echo(f"{s.name:<18} {s.mode:<8} {trig_desc:<22} {s.description}")


@runbooks_app.command("show")
def runbooks_show(
    name: Annotated[str, typer.Argument(help="Runbook name.")],
    config: ConfigOption = None,
) -> None:
    """Show full validated details of a runbook."""
    cfg = _load_or_exit(config)
    reg, _ = _build_healer(cfg)
    spec = reg.get(name)
    if spec is None:
        typer.echo(f"Runbook not found: {name}", err=True)
        raise typer.Exit(code=1)
    typer.echo(json.dumps(spec.model_dump(), indent=2))


@runbooks_app.command("validate")
def runbooks_validate(config: ConfigOption = None) -> None:
    """Validate all YAML runbooks in config.healing.runbooks_dir."""
    cfg = _load_or_exit(config)
    rb_dir = Path(cfg.healing.runbooks_dir).expanduser()
    valid, errors = load_runbooks_dir(rb_dir)
    if errors:
        for err in errors:
            typer.echo(f"ERROR: {err}", err=True)
        raise typer.Exit(code=1)
    typer.echo(f"Validated {len(valid)} runbook(s) in {rb_dir}.")


@runbooks_app.command("plan")
def runbooks_plan(
    name: Annotated[str, typer.Argument(help="Runbook name.")],
    incident: Annotated[str | None, typer.Option("--incident", help="Incident ID context.")] = None,
    port: Annotated[int | None, typer.Option("--port", help="Target TCP port.")] = None,
    pid: Annotated[int | None, typer.Option("--pid", help="Target PID.")] = None,
    config: ConfigOption = None,
) -> None:
    """Show the exact side-effect-free plan for a runbook."""
    cfg = _load_or_exit(config)
    reg, executor = _build_healer(cfg)
    spec = reg.get(name)
    if spec is None:
        typer.echo(f"Runbook not found: {name}", err=True)
        raise typer.Exit(code=1)
    ctx = _build_runbook_context(cfg, incident, port, pid)
    plans = executor.plan_runbook(spec, context=ctx)
    typer.echo(f"Plan for runbook '{spec.name}' (mode={spec.mode}):")
    for idx, p in enumerate(plans, start=1):
        typer.echo(f"  {idx}. [{p.status}] {p.action}: {p.summary}")
        if p.action == "clear_cache_dir" and p.details.get("entries"):
            for ent in p.details["entries"][:10]:
                typer.echo(f"     - {ent['path']} ({ent['size_bytes']} B)")


@runbooks_app.command("run")
def runbooks_run(
    name: Annotated[str, typer.Argument(help="Runbook name.")],
    incident: Annotated[str | None, typer.Option("--incident", help="Incident ID context.")] = None,
    port: Annotated[int | None, typer.Option("--port", help="Target TCP port.")] = None,
    pid: Annotated[int | None, typer.Option("--pid", help="Target PID.")] = None,
    execute: Annotated[bool, typer.Option("--execute", help="Execute real actions instead of dry-run.")] = False,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Skip confirmation prompt for --execute.")] = False,
    config: ConfigOption = None,
) -> None:
    """Dry-run (default) or execute a runbook."""
    cfg = _load_or_exit(config)
    reg, executor = _build_healer(cfg)
    spec = reg.get(name)
    if spec is None:
        typer.echo(f"Runbook not found: {name}", err=True)
        raise typer.Exit(code=1)
    ctx = _build_runbook_context(cfg, incident, port, pid)
    if not execute:
        report = executor.run_sync(spec, execute=False, mode_override="shadow", incident_id=incident, context=ctx)
        if report.skipped_reason:
            typer.echo(f"Skipped: {report.skipped_reason}")
            return
        typer.echo(f"Dry-run plan for '{spec.name}' (plan_id={report.plan_id}):")
        for idx, res in enumerate(report.results, start=1):
            typer.echo(f"  {idx}. [{res.status}] {res.action}: {res.summary}")
        return

    plans = executor.plan_runbook(spec, context=ctx, confirm_kill=yes)
    typer.echo(f"Planned execution for '{spec.name}':")
    for idx, p in enumerate(plans, start=1):
        typer.echo(f"  {idx}. [{p.status}] {p.action}: {p.summary}")
    if not yes and not typer.confirm("Execute these actions?", default=False):
        typer.echo("Aborted.")
        raise typer.Exit(code=1)

    report = executor.run_sync(
        spec,
        execute=True,
        mode_override="auto",
        incident_id=incident,
        context=ctx,
        confirm_kill=True,
    )
    if report.skipped_reason:
        typer.echo(f"Skipped: {report.skipped_reason}", err=True)
        raise typer.Exit(code=1)
    for idx, res in enumerate(report.results, start=1):
        typer.echo(f"  {idx}. [{res.status}] {res.action} ({res.duration_ms}ms): {res.summary}")
    for vr in report.verifications:
        typer.echo(f"  verify [{'PASS' if vr.passed else 'FAIL'}] {vr.verifier}: {vr.summary}")
    if report.circuit_breaker_tripped:
        typer.echo(
            f"CIRCUIT BREAKER TRIPPED: '{spec.name}' forced to shadow "
            f"(critical incident {report.critical_incident_id}).",
            err=True,
        )
    if report.verified is False:
        raise typer.Exit(code=1)


@runbooks_app.command("enable")
def runbooks_enable(
    name: Annotated[str, typer.Argument(help="Runbook name.")],
    mode: Annotated[str, typer.Option("--mode", help="Target mode: off | shadow | auto.")] = "shadow",
    config: ConfigOption = None,
) -> None:
    """Set a runbook's mode (off | shadow | auto)."""
    if mode not in ("off", "shadow", "auto"):
        typer.echo(f"Invalid mode '{mode}': must be off, shadow, or auto.", err=True)
        raise typer.Exit(code=1)
    cfg = _load_or_exit(config)
    reg, _ = _build_healer(cfg)
    try:
        typed_mode: RunbookMode = mode  # type: ignore[assignment]
        spec = reg.set_mode(name, typed_mode)
    except RunbookValidationError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"Runbook '{spec.name}' mode set to '{spec.mode}'.")


@runbooks_app.command("disable")
def runbooks_disable(
    name: Annotated[str, typer.Argument(help="Runbook name.")],
    config: ConfigOption = None,
) -> None:
    """Disable a runbook (sets mode to 'off')."""
    cfg = _load_or_exit(config)
    reg, _ = _build_healer(cfg)
    try:
        spec = reg.set_mode(name, "off")
    except RunbookValidationError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"Runbook '{spec.name}' disabled (mode='off').")


@actions_app.command("list")
def actions_list(
    incident: Annotated[str | None, typer.Option("--incident", help="Filter by incident ID.")] = None,
    limit: Annotated[int, typer.Option("--limit", "-n", min=1, help="Max rows to display.")] = 30,
    config: ConfigOption = None,
) -> None:
    """List recorded self-healing actions from the audit log."""
    cfg = _load_or_exit(config)
    db_path = cfg.resolved_data_dir / "sentinel.db"
    if not db_path.exists():
        typer.echo("No database found yet.")
        return
    with SentinelStore(db_path) as store:
        store.migrate()
        rows = store.fetch_actions(incident_id=incident, limit=limit)
    if not rows:
        typer.echo("No actions recorded.")
        return
    typer.echo(f"{'TIME':<20} {'RUNBOOK':<16} {'ACTION':<18} {'MODE':<8} {'STATUS':<14} {'VER':<4} DETAIL")
    for r in rows:
        ts_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(r["ts"])))
        ver = "-" if r["verified"] is None else ("yes" if r["verified"] else "no")
        det = r.get("detail") or {}
        summary = det.get("summary") or det.get("would_have_done") or det.get("reason") or ""
        typer.echo(
            f"{ts_str:<20} {r['runbook']:<16} {r['action']:<18} {r['mode']:<8} "
            f"{r['status']:<14} {ver:<4} {summary}"
        )


@heal_app.command("pause")
def heal_pause(config: ConfigOption = None) -> None:
    """Activate the global self-healing kill switch."""
    cfg = _load_or_exit(config)
    set_healing_paused(cfg, True)
    typer.echo("Global self-healing PAUSED (kill switch active).")


@heal_app.command("resume")
def heal_resume(config: ConfigOption = None) -> None:
    """Resume self-healing (clear the global kill switch)."""
    cfg = _load_or_exit(config)
    set_healing_paused(cfg, False)
    typer.echo("Global self-healing RESUMED.")


@heal_app.command("status")
def heal_status(config: ConfigOption = None) -> None:
    """Show global self-healing status and safety allowlists."""
    cfg = _load_or_exit(config)
    st = build_safety_summary(cfg)
    typer.echo(f"Healing config_enabled : {st['config_enabled']}")
    typer.echo(f"Healing paused         : {st['paused']}")
    typer.echo(f"Terminable allowlist   : {st['terminable_processes'] or '(empty)'}")
    typer.echo(f"Protected processes    : {st['protected_processes_count']}")
    typer.echo(f"Allowed cache roots    : {st['allowed_cache_roots']}")


@app.command("free-port")
def free_port_cmd(
    port: Annotated[int, typer.Argument(help="TCP port (1-65535) to inspect/free.")],
    execute: Annotated[bool, typer.Option("--execute", help="Terminate non-protected port owner.")] = False,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Skip confirmation prompt.")] = False,
    config: ConfigOption = None,
) -> None:
    """Inspect or free a local TCP port using the stuck-dev-port runbook."""
    cfg = _load_or_exit(config)
    reg, executor = _build_healer(cfg)
    spec = reg.get("stuck-dev-port")
    if spec is None:
        typer.echo("Built-in runbook 'stuck-dev-port' not found.", err=True)
        raise typer.Exit(code=1)
    ctx = {"trigger": {"port": port}}
    if not execute:
        report = executor.run_sync(spec, execute=False, mode_override="shadow", context=ctx)
        for res in report.results:
            typer.echo(f"[{res.status}] {res.summary}")
        return
    plans = executor.plan_runbook(spec, context=ctx, confirm_kill=True)
    for p in plans:
        typer.echo(f"[{p.status}] {p.summary}")
        if p.status == "refused":
            raise typer.Exit(code=1)
    if not yes and not typer.confirm(f"Proceed to free port {port}?", default=False):
        typer.echo("Aborted.")
        raise typer.Exit(code=1)
    report = executor.run_sync(
        spec, execute=True, mode_override="auto", context=ctx, confirm_kill=True
    )
    for res in report.results:
        typer.echo(f"[{res.status}] {res.summary}")
    for vr in report.verifications:
        typer.echo(f"verify [{'PASS' if vr.passed else 'FAIL'}]: {vr.summary}")
    if report.verified is False or any(r.status == "refused" for r in report.results):
        raise typer.Exit(code=1)


@disk_app.command("scan")
def disk_scan_cmd(config: ConfigOption = None) -> None:
    """Run an on-demand read-only space scan and preview low-disk runbook reclamation."""
    cfg = _load_or_exit(config)
    scan = scan_space_consumers()
    typer.echo(f"Space scan ({scan['scan_duration_ms']}ms, timed_out={scan['timed_out']}):")
    for ent in scan.get("entries", []):
        sz = ent.get("size_bytes")
        sz_str = f"{sz / (1024 * 1024):.1f} MB" if isinstance(sz, int) else "n/a"
        typer.echo(f"  {sz_str:>10}  {ent.get('path')}  [{ent.get('safety', '')}]")
    reg, executor = _build_healer(cfg)
    spec = reg.get("low-disk")
    if spec is not None:
        typer.echo("\nlow-disk runbook reclamation preview (read-only plan):")
        for idx, p in enumerate(executor.plan_runbook(spec), start=1):
            typer.echo(f"  {idx}. [{p.status}] {p.action}: {p.summary}")


def _build_service_manager(cfg: SentinelConfig) -> ServiceManager:
    db_path = cfg.resolved_data_dir / "sentinel.db"
    with SentinelStore(db_path) as store:
        store.migrate()
    return ServiceManager(config=cfg, db_path=db_path)


def _try_api_post(cfg: SentinelConfig, path: str) -> dict[str, Any] | None:
    """If local daemon API is running, forward a mutating CLI request through it."""
    import urllib.error
    import urllib.request

    tok_p = api_token_path(cfg.resolved_data_dir)
    if not cfg.api.enabled or not tok_p.exists():
        return None
    tok = tok_p.read_text(encoding="utf-8").strip()
    req = urllib.request.Request(
        f"http://127.0.0.1:{cfg.api.port}{path}",
        data=b"",
        method="POST",
        headers={"X-Sentinel-Token": tok},
    )
    try:
        with urllib.request.urlopen(req, timeout=20.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data if isinstance(data, dict) else {}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        typer.echo(f"API error ({exc.code}): {body}", err=True)
        raise typer.Exit(code=1) from exc
    except (urllib.error.URLError, OSError):
        return None


@app.command("up")
def up_cmd(
    project: Annotated[str, typer.Argument(help="Project name (config/services/<project>.yaml).")],
    only: Annotated[str | None, typer.Option("--only", help="Start only this service and its dependencies.")] = None,
    config: ConfigOption = None,
) -> None:
    """Start project services in dependency order."""
    cfg = _load_or_exit(config)
    if only is None:
        api_res = _try_api_post(cfg, f"/api/projects/{project}/up")
        if api_res is not None:
            for name in api_res.get("started", []):
                typer.echo(f"Started {name} (via daemon)")
            return
    mgr = _build_service_manager(cfg)
    try:
        started = mgr.up_project(project, only=only)
    except ServiceManagerError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc
    for name in started:
        rt = mgr.get_runtime(name)
        pid_s = f"pid={rt.pid}" if rt and rt.pid else "watch-only"
        typer.echo(f"Started {name} ({pid_s}, state={rt.state if rt else '?'})")


@app.command("down")
def down_cmd(
    project: Annotated[str, typer.Argument(help="Project name.")],
    config: ConfigOption = None,
) -> None:
    """Stop managed project services in reverse dependency order."""
    cfg = _load_or_exit(config)
    api_res = _try_api_post(cfg, f"/api/projects/{project}/down")
    if api_res is not None:
        for name in api_res.get("stopped", []):
            typer.echo(f"Stopped {name} (via daemon)")
        return
    mgr = _build_service_manager(cfg)
    try:
        stopped = mgr.down_project(project)
    except ServiceManagerError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc
    for name in stopped:
        typer.echo(f"Stopped {name}")


@app.command("restart")
def restart_cmd(
    service: Annotated[str, typer.Argument(help="Service name.")],
    config: ConfigOption = None,
) -> None:
    """Restart a service and verify health."""
    cfg = _load_or_exit(config)
    api_res = _try_api_post(cfg, f"/api/services/{service}/restart")
    if api_res is not None:
        typer.echo(f"Restarted {api_res.get('name')} (pid={api_res.get('pid')}, state={api_res.get('state')})")
        return
    mgr = _build_service_manager(cfg)
    try:
        rt = mgr.restart_service(service, force=True)
    except ServiceManagerError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"Restarted {rt.spec.name} (pid={rt.pid}, state={rt.state})")


@services_app.command("list")
def services_list_cmd(config: ConfigOption = None) -> None:
    """List configured project services."""
    cfg = _load_or_exit(config)
    mgr = _build_service_manager(cfg)
    rts = mgr.list_runtimes()
    if not rts:
        typer.echo("No services configured.")
        return
    typer.echo(f"{'PROJECT':<14} {'NAME':<16} {'MANAGED':<8} {'HEALTH':<10} DEPENDS_ON")
    for rt in rts:
        s = rt.spec
        deps = ",".join(s.depends_on) or "-"
        typer.echo(f"{s.project:<14} {s.name:<16} {str(s.managed):<8} {s.health.type:<10} {deps}")


@services_app.command("status")
def services_status_cmd(
    project: Annotated[str | None, typer.Option("--project", help="Filter by project.")] = None,
    config: ConfigOption = None,
) -> None:
    """Poll health and show live status of all configured services."""
    cfg = _load_or_exit(config)
    mgr = _build_service_manager(cfg)
    mgr.poll_all()
    rts = mgr.list_runtimes(project=project)
    if not rts:
        typer.echo("No services configured.")
        return
    typer.echo(
        f"{'PROJECT':<12} {'NAME':<14} {'STATE':<11} {'PID':<8} {'RESTARTS':<9} {'MANAGED':<8} LAST_ERROR"
    )
    for rt in rts:
        pid_s = str(rt.pid) if rt.pid else "-"
        err_s = rt.last_error or "-"
        typer.echo(
            f"{rt.spec.project:<12} {rt.spec.name:<14} {rt.state:<11} {pid_s:<8} "
            f"{rt.restarts:<9} {str(rt.spec.managed):<8} {err_s}"
        )


@services_app.command("logs")
def services_logs_cmd(
    name: Annotated[str, typer.Argument(help="Service name.")],
    tail: Annotated[int, typer.Option("--tail", "-n", min=1, help="Number of lines.")] = 50,
    config: ConfigOption = None,
) -> None:
    """Show tail of a service's log file."""
    cfg = _load_or_exit(config)
    mgr = _build_service_manager(cfg)
    rt = mgr.get_runtime(name)
    if rt is None:
        typer.echo(f"Unknown service: {name}", err=True)
        raise typer.Exit(code=1)
    lp = mgr.log_path_for(rt.spec)
    lines = tail_log_lines(lp, lines=tail)
    typer.echo(f"=== {lp} ({len(lines)} lines) ===")
    for line in lines:
        typer.echo(line)


@services_app.command("validate")
def services_validate_cmd(config: ConfigOption = None) -> None:
    """Validate all project YAML files in config.services.services_dir."""
    cfg = _load_or_exit(config)
    s_dir = Path(cfg.services.services_dir).expanduser()
    projects, errors = load_services_dir(s_dir)
    if errors:
        for err in errors:
            typer.echo(f"ERROR: {err}", err=True)
        raise typer.Exit(code=1)
    total_svcs = sum(len(p.services) for p in projects.values())
    typer.echo(f"Validated {len(projects)} project(s), {total_svcs} service(s) in {s_dir}.")


@api_app.command("token")
def api_token_cmd(config: ConfigOption = None) -> None:
    """Ensure API token exists (0600) and print its file path (never prints the secret)."""
    cfg = _load_or_exit(config)
    ensure_api_token(cfg.resolved_data_dir)
    typer.echo(str(api_token_path(cfg.resolved_data_dir)))


@api_app.command("status")
def api_status_cmd(config: ConfigOption = None) -> None:
    """Check whether the local FastAPI server responds on /api/ping."""
    import urllib.request

    cfg = _load_or_exit(config)
    url = f"http://127.0.0.1:{cfg.api.port}/api/ping"
    try:
        with urllib.request.urlopen(url, timeout=2.0) as resp:
            typer.echo(f"API {url}: UP (status={resp.status})")
    except Exception as exc:  # noqa: BLE001
        typer.echo(f"API {url}: DOWN ({exc})", err=True)
        raise typer.Exit(code=1) from exc


@app.command("dashboard")
def dashboard_cmd(
    incident: Annotated[str | None, typer.Option("--incident", help="Open specific incident detail.")] = None,
    page: Annotated[str | None, typer.Option("--page", help="Open specific page (overview|incidents|services|runbooks|health).")] = None,
    foreground: Annotated[bool, typer.Option("--foreground", help="Run window in foreground instead of detaching.")] = False,
    config: ConfigOption = None,
) -> None:
    """Open the native Sentinel dashboard window (WKWebView)."""
    try:
        build_hash_fragment(page=page, incident_id=incident)
    except ValueError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc
    cfg_resolved = str(resolve_config_path(config)) if config else None
    if foreground:
        raise typer.Exit(code=run_window(config_path=cfg_resolved, page=page, incident_id=incident))
    cmd = [sys.executable, "-m", "sentinel.gui.window"]
    if cfg_resolved:
        cmd.extend(["--config", cfg_resolved])
    if page:
        cmd.extend(["--page", page])
    if incident:
        cmd.extend(["--incident", incident])
    proc = subprocess.Popen(cmd, start_new_session=True, shell=False)
    typer.echo(f"Launched Sentinel dashboard window (pid={proc.pid}).")


@gui_app.callback()
def gui_callback(
    ctx: typer.Context,
    foreground: Annotated[bool, typer.Option("--foreground", help="Run menu bar app in foreground.")] = False,
    config: ConfigOption = None,
) -> None:
    """Launch the Sentinel macOS menu bar app (or use subcommands install|uninstall|status)."""
    if ctx.invoked_subcommand is not None:
        return
    cfg_resolved = str(resolve_config_path(config)) if config else None
    if foreground:
        from sentinel.gui.menubar import main as menubar_main

        args = ["--config", cfg_resolved] if cfg_resolved else []
        raise typer.Exit(code=menubar_main(args))
    cmd = [sys.executable, "-m", "sentinel.gui.menubar"]
    if cfg_resolved:
        cmd.extend(["--config", cfg_resolved])
    proc = subprocess.Popen(cmd, start_new_session=True, shell=False)
    typer.echo(f"Launched Sentinel menu bar app (pid={proc.pid}).")


@gui_app.command("install")
def gui_install_cmd(config: ConfigOption = None) -> None:
    """Install and start the com.sentinel.menubar LaunchAgent (runs at login)."""
    cfg = _load_or_exit(config)
    cfg_path = resolve_config_path(config)
    target = install_menubar_service(cfg, config_path=cfg_path if cfg_path.exists() else None)
    typer.echo(f"Installed menu bar LaunchAgent: {target}")


@gui_app.command("uninstall")
def gui_uninstall_cmd() -> None:
    """Bootout and remove the com.sentinel.menubar LaunchAgent."""
    target, existed = uninstall_menubar_service()
    if existed:
        typer.echo(f"Uninstalled menu bar LaunchAgent: {target}")
    else:
        typer.echo(f"Menu bar LaunchAgent was not installed ({target}); ran bootout.")


@gui_app.command("status")
def gui_status_cmd() -> None:
    """Show LaunchAgent status for com.sentinel.menubar."""
    info = get_menubar_service_status()
    typer.echo(
        f"LaunchAgent {info['label']}: installed={info['installed']} loaded={info['loaded']}"
    )
    typer.echo(f"Plist: {info['plist_path']}")
    for line in str(info["launchctl_print"]).splitlines()[:20]:
        typer.echo(line)


def main() -> None:
    """Console script entry point."""
    app()


if __name__ == "__main__":
    main()
