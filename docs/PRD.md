# Sentinel: Product Requirements Document (PRD)

**Version:** 1.0 | **Owner:** Ayush | **Status:** Ready to build
**One-liner:** Sentinel is a personal SRE for a developer's laptop. It monitors the machine and the services running on it, records what happened around every problem (a "flight recorder"), explains incidents automatically, and safely fixes known problems on its own.

> **How to use this file:** Save as `docs/PRD.md` in the repo. The AI agent must read it fully at the start of every session. It is the source of truth for scope, architecture, and conventions. If a request conflicts with this file, ask before deviating.

---

## 1. Background and goals

### 1.1 Problem
A developer's laptop behaves like a small production system: Docker containers, databases, dev servers, background tools. When something goes wrong (freeze, memory blow-up, stuck port, Wi-Fi drop), the evidence is gone by the time the developer looks, the cause is unknown, and the fix is manual and repeated.

### 1.2 Goals
1. **Observe**: continuously collect health data about the machine and the user's services.
2. **Remember**: keep a rolling window of recent state; freeze it into an *incident bundle* when something is wrong.
3. **Explain**: auto-generate a readable postmortem for every incident.
4. **Fix**: run safe, auditable, rule-based remediation ("runbooks as code").
5. **Manage services**: define a project's services in YAML, start/stop in dependency order, health-check, restart with limits.
6. **Automate chores**: backups (with verification), one-command environment switching, and similar daily tasks.
7. **Be a portfolio piece** for Operations/SRE roles: Python, Bash, Linux, monitoring, automation, troubleshooting, Pandas/NumPy, deployment hygiene.

### 1.3 Non-goals (v1)
- Not a replacement for Prometheus/Kubernetes/systemd. It borrows their ideas at laptop scale.
- No cloud backend, accounts, or multi-user support.
- No LLM or ML in the core loop. Detection and postmortems are deterministic and explainable.
- No native Windows support in v1 (Linux and WSL2 are the targets; see 3.1).
- No root-level actions by default (see 9.3).

### 1.4 Success criteria
- Daemon uses **< 2% CPU average and < 150 MB RAM** on a typical laptop.
- Detects an injected memory hog, stuck port, and CPU burner within **30 seconds**.
- Every incident produces a bundle and a postmortem with no manual work.
- A crashed service is restarted and verified healthy automatically, with limits.
- Fresh install takes **one command**; uninstall takes one command.
- Test suite passes; core logic (detection, runbooks, service manager) has unit tests.

---

## 2. Users and key scenarios

**Primary user:** a student/developer running local projects (Docker, DBs, Node/Python servers).

| # | Scenario | Expected behavior |
|---|---|---|
| S1 | A Docker build eats RAM, laptop slows | Sentinel flags memory as abnormal, saves a bundle, names the offending process/container, notifies |
| S2 | `port 3000 already in use` | Runbook identifies the stale process, kills it (if allowed), logs the action |
| S3 | Backend crashes at night | Service manager restarts it (with retry limits), verifies health, records the incident |
| S4 | "What happened at 3:42pm?" | `sentinel incidents show` or dashboard gives timeline and postmortem |
| S5 | Starting work | `sentinel up <project>` starts all services in dependency order |
| S6 | Wi-Fi flaky | Network probes show whether it's local, DNS, or upstream, with history |
| S7 | Backups | Scheduled backup runs and a periodic test-restore verifies integrity |

---

## 3. Platform and technology

### 3.1 Platform
- **Primary:** macOS (Apple Silicon / Darwin, `zsh`/`bash` 3.2). **Supported:** Linux (Ubuntu/Debian-like) and WSL2 on Windows.
- Platform-specific collectors (`lsof`/`log show` on macOS, `ss`/`journalctl` on Linux) must degrade gracefully: if unavailable, the collector reports `ok=false` or `available=false` with a reason and the daemon continues.
- The agent must detect the OS in setup and record it in `docs/ENVIRONMENT.md`.

### 3.1.1 macOS notes
- **Memory:** macOS aggressively uses free RAM for file cache; 80%+ RAM utilization is normal. Detection uses `pressure_level` (`memory_pressure` / `vm_stat`) and swap I/O (`sin`/`sout`) rather than raw RAM %.
- **APFS disks:** `/` (sealed system) and `/System/Volumes/Data` (user `$HOME`) share one APFS container via firmlinks. Sentinel marks `/System/Volumes/Data` as `primary: true`, hides internal system volumes (`Preboot`, `Update`, `xarts`, `iSCPreboot`, `Hardware`, `Recovery`), labels `/System/Volumes/VM` as `swap`, and deduplicates container totals.
- **Thermals & ports:** `pmset -g therm` is not exposed on Apple Silicon without `sudo` (`thermal.available=false`). `lsof -nP -iTCP -sTCP:LISTEN` runs without `sudo` and reports `limited_visibility: true`.
- **Shell:** macOS ships Bash 3.2; all `.sh` scripts avoid Bash 4+ features (`declare -A`, `mapfile`, `${var,,}`).

### 3.2 Stack
| Layer | Choice |
|---|---|
| Language | Python 3.11+ (type hints everywhere) |
| System metrics | `psutil` |
| Shell collectors/scripts | Bash 3.2+ (POSIX/BSD-friendly, `set -euo pipefail`, shellcheck-clean) |
| Data | SQLite (WAL mode) via stdlib `sqlite3` |
| Analysis | `pandas`, `numpy` |
| Config/validation | YAML (`PyYAML`) + `pydantic` v2 |
| API | `FastAPI` + `uvicorn` |
| CLI | `typer` |
| Dashboard / UI | Menu bar app (Python `rumps`) + native macOS window (`pywebview`, `WKWebView`) around local static HTML/JS/Chart.js served by the API |
| Tests/quality | `pytest`, `pytest-cov`, `ruff`, `mypy` (lenient), `shellcheck` |
| Packaging | `pyproject.toml`, installable as `sentinel` command; virtualenv |
| Service mgmt | `launchd` user agent (macOS); `systemd` **user** unit (Linux); fallback to plain background process |

> Bash is a first-class citizen here: several collectors, the installer, backup, and chaos scripts are real Bash, and Python wraps them.

---

## 4. Architecture

```
                 +--------------------- Sentinel daemon ---------------------+
                 |                                                          |
 Collectors ---> |  Scheduler --> Ring Buffer (last N min, in memory)        |
 (Python+Bash)   |      |                |                                   |
                 |      v                v                                   |
                 |   SQLite store    Detection engine --> Incident Manager   |
                 |  (metrics, events)  (baseline+rules)     |       |        |
                 |                                          v       v        |
                 |                              Bundle+Postmortem  Healer    |
                 |                                                (runbooks) |
                 |  Service Manager (health, deps, restart)                  |
                 |  Notifier (desktop/log/webhook)                           |
                 +---------------------------+------------------------------+
                                             |
                         FastAPI (127.0.0.1) +--> Web dashboard
                                             +--> CLI (`sentinel ...`)
```

**Principles**
- **Isolation:** one failing collector must never crash the daemon. Every collector call has a timeout and try/except.
- **Determinism:** same input, same detection result. No hidden randomness.
- **Safety first:** remediation is dry-run by default, allowlisted, rate-limited, and audited.
- **Observability of itself:** Sentinel exposes its own health (loop lag, collector failures, DB size).
- **Local only:** API binds to `127.0.0.1`.

### 4.1 Collector contract
Every collector (Python class or Bash script) returns one record:

```json
{"name": "ports", "ts": 1733750000.12, "ok": true, "duration_ms": 14,
 "data": {"listening": [{"port": 3000, "pid": 4121, "proc": "node"}]},
 "error": null}
```
- Bash collectors print **one JSON object** to stdout and exit 0 (non-zero = failure). The Python runner enforces a timeout (default 5s), captures stderr, and validates JSON.
- Collectors are registered in config with an interval; adding one must not require editing the scheduler.

### 4.2 Collectors (v1)
| Name | Impl | Interval | Data |
|---|---|---|---|
| `cpu_mem` | Python | 5s | CPU % (total/per-core), load avg, RAM, swap |
| `processes` | Python | 5s | Top N by CPU and RSS: pid, name, cmdline (truncated), cpu, rss, threads, open fds |
| `disk` | Python | 30s | Usage per mount, I/O counters |
| `network_probe` | Bash | 30s | Ping gateway, ping 1.1.1.1, DNS resolve time, optional HTTP check |
| `ports` | Bash (`lsof` / `ss`) | 15s | Listening TCP ports with pid/process (`limited_visibility` without root) |
| `docker` | Bash/Python | 15s | Containers: state, CPU, mem (skip if Docker absent) |
| `journal_tail` | Bash | 30s | Recent warnings/errors from macOS `log show` or Linux `journalctl`/`dmesg` |
| `battery_temp` | Python | 30s | Battery %, plugged, temperatures if available |

### 4.3 Ring buffer (the "flight recorder")
- In-memory deque holding the last **N seconds** (default 300) of *full* snapshots (all collector outputs per tick).
- On incident open, the buffer plus a short post-trigger capture window (default 30s) is written to an **incident bundle**.
- Optional periodic flush (default every 60s) to `~/.local/share/sentinel/buffer.snapshot.json.gz` so a daemon crash does not lose everything.

### 4.4 Incident bundle
Directory `~/.local/share/sentinel/incidents/<YYYYmmdd-HHMMSS>-<id>/` containing:
- `snapshots.json.gz`: ring buffer contents
- `trigger.json`: which detector/rule fired, values, baseline
- `context.json`: host info, uptime, running services, recent actions
- `postmortem.md`: generated report
- `logs/`: relevant journal/service log excerpts

### 4.5 Postmortem generator (deterministic, rule-based)
Sections: **Summary** (what, when, how long, severity) | **Timeline** (key events with timestamps) | **Top offenders** (processes/containers whose resource use deviated most from baseline during the window) | **Likely cause** (ranked heuristics, e.g., "single process RSS grew X MB in Y min", "port bound by pid P", "service health check failed after Z") | **Actions taken** (healer log) | **Outcome** (resolved/ongoing, time to detect, time to recover) | **Follow-ups** (suggested runbook or limit, templated).

---

## 5. Detection

### 5.1 Two layers
1. **Static rules** (hard limits): e.g., disk > 90%, RAM > 92% for 30s, swap thrashing, port conflicts, service down.
2. **Learned baselines** (Pandas/NumPy): per metric and **per hour-of-day (and weekday/weekend bucket)** and per process name:
   - Maintain rolling stats (median + MAD, or EWMA mean/variance) so outliers don't poison the baseline.
   - Anomaly = robust z-score > threshold (default 3.5) for K consecutive samples.
   - **Warm-up:** no baseline alerts until at least `min_samples` (default 200) exist for that bucket; static rules still apply.
   - **Hysteresis:** open at threshold, resolve only after M consecutive normal samples (prevents flapping).
3. **Trend detection:** linear-regression slope on per-process RSS over a window to catch leaks (e.g., > 30 MB/hour sustained).

### 5.2 Severities
`info` | `warning` | `critical`. Each rule defines severity; incidents inherit the max severity.

### 5.3 Incident lifecycle
`open` -> `captured` (bundle written) -> `healing` (optional) -> `resolved` or `acknowledged`. Auto-resolve after sustained normal. Duplicate triggers within a cooldown merge into the existing incident.

---

## 6. Self-healing (runbooks as code)

### 6.1 Runbook schema (`config/runbooks/*.yaml`)
```yaml
name: stuck-dev-port
description: Free a dev port held by a stale process
trigger:
  type: manual               # rule | anomaly | service_down | manual
  match: {rule: port_conflict, ports: [3000, 5000, 8000, 8080]}
conditions:
  - process_age_minutes_gt: 10
  - process_not_in: [sshd, systemd, dockerd]
actions:
  - kill_process: {target: port_owner, signal: TERM, grace_seconds: 5, then: KILL}
verify:
  - port_free: {port: "{{trigger.port}}"}
safety:
  cooldown_seconds: 300
  max_per_hour: 3
  require_confirmation: false
mode: shadow                 # off | shadow | auto (default: shadow)
```
- Template placeholders (`{{trigger.*}}`) use simple, safe substitution (no `eval`) with strict type validation: PIDs are integers, ports are `1..65535`, and paths must resolve inside an allowlisted root.
- `sentinel runbooks validate` and daemon load/`SIGHUP` validate all runbooks; invalid runbooks are rejected with a clear error and the last good set is preserved.

### 6.2 Built-in actions (allowlist; no arbitrary shell, no `shell=True`)
`kill_process` (SIGTERM -> grace -> optional SIGKILL; re-verifies PID name + `create_time` before signaling; requires process name in `terminable_processes`, default empty), `renice_process` (increase niceness only, no sudo), `restart_launchd_service` (`launchctl kickstart -k`), `docker_restart` (only if Docker reachable), `docker_prune` (dry-run only via `docker system df` in P5), `tool_cleanup` (`npm cache clean --force`, `brew cleanup -s`), `clear_cache_dir` (allowlisted roots only, no symlinks, never deletes root, max-bytes-per-run cap), `run_script` (only inside `config/scripts/`), `notify` (records event in P5; desktop/webhook in P9), `analysis` (writes diagnostic into incident). Each action implements `plan()` (side-effect-free) and `execute()`.

### 6.3 Safety rails (non-negotiable)
- **Shadow mode is the default** (`off | shadow | auto`); shadow mode plans and logs `"would have done: ..."` without side effects.
- **Protected list:** PID 1, `launchd`, `kernel_task`, `WindowServer`, `loginwindow`, `Finder`, `Dock`, `SystemUIServer`, Sentinel itself, `Terminal`, `iTerm2`, IDE (`Antigravity`, `VS Code`, `Xcode`), and `Claude`. Any action targeting a protected process is refused and logged.
- **Cooldowns and `max_per_hour`** per runbook; exceeding them skips the action and logs why.
- **Circuit breaker:** two verification failures within 1 hour force the runbook to `shadow` and open a `critical` `"runbook failing"` incident.
- **Global kill switch:** `sentinel heal pause|resume|status` and `healing.enabled`.
- **Audit log:** every planned, shadow, dry-run, executed, skipped, refused, or failed step is written to the `actions` table (`plan_id`, `step`, `duration_ms`, `verified`, `detail`) with the reason.
- **Execution isolation:** per-step timeouts; runs in a worker thread (never the scheduler thread); a runbook never runs concurrently with itself.
- **No `shell=True`** and **no privilege escalation** in v1.

### 6.4 Built-in runbooks (v1, all default `mode: shadow`)
1. `low-disk` (`disk_low` warning/critical): `tool_cleanup` (npm, brew), `clear_cache_dir` (Xcode DerivedData, `~/Library/Logs` > 30d), `docker_prune` dry-run report; verify free space increased.
2. `memory-hog` (`memory_pressure` warn/critical): top non-protected RSS process; if in `terminable_processes`, `renice_process` then (critical only) `kill_process`; otherwise record recommendation.
3. `stuck-dev-port` (`manual`): inspect port owner via `lsof`; refuse protected/system listeners (explaining macOS `ControlCenter` on ports 5000/7000); kill only if allowlisted or `--execute` confirmed; verify port free.
4. `network-flap` (`network_down`): `analysis` diagnostic only (no restart actions).
5. `service-crashed`: placeholder (`mode: off`) to be implemented in P6.

---

## 7. Service manager

### 7.1 Project definition (`config/services/<project>.yaml`)
```yaml
project: my-app
services:
  - name: postgres
    start: "docker start pg"
    stop: "docker stop pg"
    health: {type: tcp, host: 127.0.0.1, port: 5432, timeout: 2}
    startup_grace_seconds: 20
  - name: backend
    cwd: ~/projects/my-app/backend
    start: "npm run start"
    health: {type: http, url: "http://127.0.0.1:4000/health", expect_status: 200, timeout: 2}
    depends_on: [postgres]
    restart: {policy: on_failure, max_retries: 3, backoff_seconds: [2, 5, 15]}
    env: {NODE_ENV: development}
    log_file: ~/.local/share/sentinel/logs/my-app/backend.log
```

### 7.2 Requirements
- Health check types: `tcp`, `http`, `process` (by name/pidfile), `command` (exit code 0).
- Start in **topological order**, wait for each service's health before starting dependents; stop in reverse order.
- Detect circular dependencies at config-validation time.
- Restart policy with backoff and a retry cap; after the cap, mark `failed`, raise `critical`, stop retrying.
- Capture stdout/stderr to per-service log files with simple size-based rotation.
- Track per-service resource usage (CPU/RSS over time) and surface memory-leak trends.
- On service failure: create an incident (bundle includes the service's last log lines).

---

## 8. Daily automations (v1 scope kept small)
| Feature | Description |
|---|---|
| **Backup + verify** (Bash) | `rsync` configured dirs to a backup target with checksums; weekly **test-restore** into a temp dir and verify file hashes; report result as an event |
| **Context switcher** | `sentinel up <profile>` / `sentinel down <profile>`: starts/stops a named group of services and optionally opens apps/URLs |
| **Stale repo reminder** | Scan configured git repos for uncommitted/unpushed work older than X days; daily summary |
| **Downloads organizer** (optional) | Rule-based sorting of `~/Downloads` by extension, dry-run default |

All automations are scheduled via Sentinel's own scheduler, run through the same safe-execution layer (timeouts, logging, audit), and have a dead-man's-switch: "job didn't run within 2x its interval" raises an event.

---

## 9. Interfaces

### 9.1 CLI (`sentinel`)
```
sentinel start | stop | restart | status        # daemon control
sentinel doctor                                 # environment + config + permissions check
sentinel top                                    # live view of key metrics
sentinel incidents list | show <id> | open <id> # browse incidents/postmortems
sentinel replay --at "15:42" [--window 5m]      # show state around a time
sentinel up <project|profile> | down <...>      # service orchestration
sentinel services status
sentinel runbooks list | enable <n> | disable <n> | run <n> [--dry-run]
sentinel config validate | show
sentinel export <incident-id>                   # zip bundle for sharing
sentinel dashboard                              # open the web UI
```

### 9.2 REST API (FastAPI, `127.0.0.1:8765`)
`GET /api/health` (self-health) | `GET /api/metrics/latest` | `GET /api/metrics/series?metric=&from=&to=` | `GET /api/processes` | `GET /api/incidents` | `GET /api/incidents/{id}` | `GET /api/incidents/{id}/postmortem` | `GET /api/services` | `POST /api/services/{name}/{start|stop|restart}` | `GET /api/runbooks` | `POST /api/runbooks/{name}/run?dry_run=` | `GET /api/actions` (audit log) | `GET /api/stream` (SSE for live updates)

State-changing endpoints require a local random token (generated at install, stored with 0600 permissions) sent as a header, to prevent other local web pages from triggering actions.

### 9.3 Desktop UI (Menu bar app + native Mac window)
- **Menu bar app (`rumps`, P8a):** lives in the macOS menu bar, shows live Sentinel health status icon and a dropdown of active incidents, managed services, and quick actions, and launches the dashboard window as a **separate process** (since both `rumps` and `pywebview` require the main thread).
- **Native Mac window (`pywebview` / `WKWebView`, P8b):** wraps the local dashboard pages served by the `127.0.0.1` FastAPI backend (never a browser tab):
1. **Overview:** live gauges/sparklines (CPU, RAM, disk, network latency), active incidents, service status tiles
2. **Incidents:** list and detail with timeline, top offenders chart, postmortem, bundle download
3. **Services:** per-service health, uptime, restarts, start/stop/restart buttons, logs tail
4. **Runbooks and Actions:** enabled state, mode (`off`/`shadow`/`auto`), "Run fix" button, audit log
5. **Network:** latency/loss history, diagnosis summary
6. **Settings (read-only v1):** current config, collector status, Sentinel self-health

---

## 10. Data model (SQLite)

| Table | Key columns |
|---|---|
| `metrics` | ts, name, labels (json), value |
| `process_samples` | ts, pid, name, cpu, rss, threads, fds |
| `events` | ts, source, level, message, data (json) |
| `incidents` | id, opened_at, resolved_at, severity, status, title, trigger (json), bundle_path |
| `actions` | id, ts, incident_id, runbook, action, mode (dry/real), status, detail (json) |
| `services` | name, project, state, last_health_ts, restarts, last_error |
| `baselines` | metric, bucket, median, mad, n, updated_at |
| `collector_status` | name, last_ok_ts, consecutive_failures, last_error |

- **Retention:** raw samples 7 days; downsample to 1-minute aggregates kept 90 days; incidents and actions kept until manually pruned.
- WAL mode, batched inserts, schema migrations via a simple `schema_version` table.
- Data directory: `~/.local/share/sentinel/`; config: `~/.config/sentinel/` (with `config/` in the repo as defaults/examples).

---

## 11. Non-functional requirements
- **Performance:** idle overhead targets in 1.4; sampling loop must not drift (report loop lag in self-health).
- **Reliability:** collector timeouts; exponential backoff for repeatedly failing collectors; daemon survives bad config reload (keeps last good config).
- **Security:** localhost bind; token for mutating endpoints; allowlisted actions; command args as lists; secrets (webhooks) read from env vars, never committed.
- **Logging:** structured JSON logs with rotation; levels configurable.
- **Config:** YAML validated by pydantic with clear error messages; `sentinel config validate` must pass before daemon accepts a reload.
- **Testing:** unit tests for baseline math, rule evaluation, hysteresis, runbook safety, dependency ordering, and config validation; integration tests using fake collectors and temporary DBs; chaos scripts for end-to-end demos.
- **Quality gates:** `ruff`, `pytest`, `shellcheck` pass before each milestone is considered done.

---

## 12. Repository layout

```
sentinel/
├── README.md
├── pyproject.toml
├── docs/
│   ├── PRD.md
│   ├── ENVIRONMENT.md          # detected OS/tools (written during setup)
│   ├── ARCHITECTURE.md
│   └── DECISIONS.md            # short log of design decisions
├── config/
│   ├── sentinel.yaml           # global config (intervals, thresholds, paths)
│   ├── runbooks/               # *.yaml
│   ├── services/               # *.yaml per project
│   └── scripts/                # allowlisted scripts for run_script
├── collectors/                 # Bash collectors (ports.sh, net_probe.sh, journal_tail.sh, docker_stats.sh)
├── scripts/
│   ├── install.sh
│   ├── uninstall.sh
│   ├── backup.sh
│   └── chaos/                  # mem_hog.sh, cpu_burn.sh, port_squat.sh, disk_fill_sandbox.sh, kill_service.sh
├── src/sentinel/
│   ├── cli.py  config.py  daemon.py  scheduler.py
│   ├── collectors/             # base.py, cpu_mem.py, processes.py, disk.py, shell_runner.py, ...
│   ├── store/                  # db.py, schema.sql, ring_buffer.py, retention.py
│   ├── detect/                 # baseline.py, rules.py, trend.py, engine.py
│   ├── incidents/              # manager.py, bundle.py, postmortem.py
│   ├── heal/                   # runbook.py, actions.py, safety.py
│   ├── services/               # manager.py, health.py, graph.py
│   ├── automations/            # backup.py, repos.py, downloads.py
│   ├── alerts/                 # notifier.py
│   └── api/                    # app.py, routes/, auth.py
├── web/                        # index.html, app.js, styles.css (static dashboard)
└── tests/                      # unit/, integration/, fixtures/
```

---

## 13. Build roadmap (one prompt per milestone)

| ID | Milestone | Outcome |
|---|---|---|
| **P0** | Setup | Repo, environment check, packaging, config skeleton, CLI hello, CI-style checks |
| **P1** | Collectors and storage | Python + Bash collectors, runner with timeouts, SQLite store, `sentinel top` snapshot |
| **P2** | Daemon, scheduler, ring buffer | Background loop with intervals, ring buffer, `start/stop/status` |
| **P3** | Incidents, bundles, postmortems | Manual and rule-triggered incidents, bundle writer, postmortem generator, `incidents` CLI |
| **P4** | Detection | Static rules, robust baselines (Pandas/NumPy), trend detection, hysteresis |
| **P5** | Runbooks and healer | YAML engine, allowlisted actions, safety rails, audit log, built-in runbooks |
| **P6** | Service manager | Project YAML, dependency graph, health checks, restarts, logs, `up/down` |
| **P7** | Local API | FastAPI on `127.0.0.1`, SSE stream, random auth token for mutating endpoints |
| **P8a** | Menu bar app | Python `rumps` status icon, dropdown of incidents/services, quick actions |
| **P8b** | Native Mac window | `pywebview` (`WKWebView`) around local dashboard, launched as a separate process by the menu bar app |
| **P9** | Notifications and automations | Desktop/webhook alerts, backup+verify, repo reminder, dead-man's-switch |
| **P10** | Install and ops hygiene | `install.sh`, `launchd` user agent / `systemd` user unit, self-health, versioned install and rollback |
| **P11** | Chaos and hardening | Chaos scripts, end-to-end demos, coverage, overhead measurement |
| **P12** | Polish | README, architecture doc, demo GIF, real incident write-ups, resume bullets |

Each milestone ends with: tests passing, linters clean, `docs/DECISIONS.md` updated, a short demo command list, and a summary report.

---

## 14. Working agreement for the AI agent
1. **Read this PRD first**, every session. Do not add features outside the current milestone; list ideas under "Future ideas" in `docs/DECISIONS.md` instead.
2. **Small, verifiable steps.** After each step, run the relevant tests/commands and show the real output. Never claim something works without running it.
3. **Honest reporting.** If something fails, can't be tested in this environment, or deviates from the PRD, say so plainly in the final report.
4. **Code standards:** type hints, docstrings on public functions, no bare `except`, no `shell=True` with interpolated input, Bash with `set -euo pipefail`, no secrets in code.
5. **Safety:** never run destructive commands (kill, delete, prune) against the real system during development. Use temp dirs, fake processes, and dry-run. Chaos scripts must only affect processes/files they create.
6. **Ask when ambiguous.** Prefer one clear question over a guess that changes architecture.
7. **End every milestone with a report** in this format: *Summary | Files created/changed (tree) | Commands run and their output | Test results | Deviations from PRD | Open questions | Suggested next step*.

---

## 15. Demo scenarios (acceptance tests for the whole project)
1. **Memory hog:** `chaos/mem_hog.sh` -> anomaly detected < 30s -> bundle + postmortem naming the process -> runbook (dry-run, then real) handles it.
2. **Port squat:** `chaos/port_squat.sh 3000` -> conflict detected -> `stuck-dev-port` frees it -> verified.
3. **Service crash loop:** kill a sample service repeatedly -> restarts with backoff -> after cap, `failed` + critical alert.
4. **Dependency order:** `sentinel up demo` starts DB then backend; `down` reverses.
5. **Replay:** `sentinel replay --at <time>` reconstructs state around an incident.
6. **Backup verify:** corrupt a backup file in a sandbox -> verification fails and raises an event.
7. **Self-health:** stop a collector -> Sentinel reports degraded health but keeps running.

## 16. Future ideas (out of scope for v1)
Remote agent for a VPS, Prometheus-compatible `/metrics` endpoint, drift detection for dotfiles/packages, log clustering, per-project resource budgets with cgroups, chat-ops notifications, a TUI dashboard.