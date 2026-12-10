# Sentinel — Complete Plain-English Project Guide

> **How to use this file:** This is your complete, plain-English reference for every folder, file, architecture flow, safety rail, CLI command, and hard-won lesson in Sentinel.

---

## 1. What Is Sentinel?

Think of Sentinel as a **flight recorder + personal SRE (Site Reliability Engineer)** for your Mac.

When a developer's laptop slows down, fills up its disk, leaks memory, or drops a local dev server, the evidence usually vanishes before you look. Sentinel runs quietly in the background as a macOS `launchd` service to:
1. **Observe:** Continuously collect CPU, macOS memory pressure, swap I/O, APFS disk usage, top processes, listening TCP ports, network latency/DNS, system logs, Docker stats, battery, and your own project services.
2. **Remember:** Keep the last 5 minutes of full snapshots in an in-memory **Ring Buffer** (redacted at ingestion so secrets never hit disk) and persist time-series metrics and process samples in **SQLite (WAL mode)**.
3. **Detect:** Trigger incidents using **8 deterministic static rules** (`disk_low`, `memory_pressure`, `swap_thrash`, `cpu_sustained`, `network_down`, `collector_down`, `battery_low`, `sentinel_self`) plus **learned statistical baselines** (per-hour weekday/weekend median + MAD z-scores).
4. **Explain:** Automatically freeze a diagnostic **incident bundle** (`snapshots.json.gz`, `trigger.json`, `context.json`, `logs/`, `postmortem.md`) and generate a deterministic, readable postmortem.
5. **Heal Safely:** Run YAML **runbooks as code** (`shadow` mode by default, allowlisted actions only, no `shell=True`, no `sudo`, protected process list, rate limits, and a 2-failure circuit breaker).
6. **Manage & Visualize:** Start/stop local project services in dependency order with health checks and backoff restarts, served over a **token-protected local FastAPI API** (`127.0.0.1:8765`), a **Dock-hidden macOS menu bar app** (`rumps`), and a **native macOS dashboard window** (`pywebview` / `WKWebView`).

---

## 2. Complete File-by-File Map

### Top-Level & Configuration (`config/`)
| File | What It Does |
|---|---|
| `pyproject.toml` | Python packaging (`sentinel` console script), dependencies (`psutil`, `pandas`, `numpy`, `pyyaml`, `pydantic`, `fastapi`, `uvicorn`, `typer`, `markdown-it-py`, `rumps`, `pywebview`, `pyobjc-framework-Cocoa`), and `ruff`/`mypy`/`pytest` config. |
| `README.md` | Short project overview. |
| `guide.md` | **This file** — complete plain-English guide to every component and file. |
| `config/sentinel.yaml` | Global defaults: data/log dirs, ring buffer window, daemon intervals, retention (`raw_days: 3`, `max_db_mb: 300`), `launchd` settings, detection thresholds, healing allowlists, service manager settings, and collector schedules. |
| `config/runbooks/low-disk.yaml` | Built-in `shadow` runbook for `disk_low`: `tool_cleanup` (npm, brew), `clear_cache_dir` (DerivedData, `~/Library/Logs` > 30d), `docker_prune` (dry-run report only). |
| `config/runbooks/memory-hog.yaml` | Built-in `shadow` runbook for `memory_pressure`: renices (and at critical severity, kills if in `terminable_processes`) the top non-protected RSS consumer. |
| `config/runbooks/stuck-dev-port.yaml` | Built-in `shadow` manual runbook: inspects port owner via `lsof`, refuses protected processes and macOS `ControlCenter` (ports 5000/7000 AirPlay), kills only if allowlisted or `--execute` confirmed. |
| `config/runbooks/network-flap.yaml` | Built-in `shadow` runbook for `network_down`: records a read-only gateway/DNS/upstream `analysis` without restarting network interfaces. |
| `config/runbooks/service-crashed.yaml` | Disabled (`mode: "off"`) runbook superseded in F2 by `ServiceManager`'s explicit per-service restart policy. |
| `config/services/demo.yaml` | Sample two-service project (`db` TCP listener + `backend` HTTP `/health` server depending on `db`) for testing and demos. |
| `config/services/local-dev.yaml` | Watch-only (`managed: false`) health monitors for local `mongod` (`27017`) and `redis` (`6379`). |
| `config/scripts/` | Allowlisted directory for `run_script` runbook actions (no scripts outside this root can be run). |

### Bash Collectors (`collectors/` — all Bash 3.2 & `shellcheck`-clean)
| File | What It Does |
|---|---|
| `collectors/ports.sh` | Runs `lsof -nP -iTCP -sTCP:LISTEN` (no `sudo`, sets `limited_visibility: true`) and outputs JSON listening ports + PIDs. |
| `collectors/net_probe.sh` | Pings default gateway and `1.1.1.1`, and times DNS resolution via a 1-line Python `socket.getaddrinfo` timer. |
| `collectors/journal_tail.sh` | Tails recent macOS errors/warnings via `/usr/bin/log show --last 2m --style compact`. |
| `collectors/docker_stats.sh` | Collects Docker container CPU/RAM if Docker is running; degrades gracefully (`available: false`) if Docker is off/missing. |

### Documentation (`docs/`)
| File | What It Does |
|---|---|
| `docs/PRD.md` | Source-of-truth Product Requirements Document (architecture, roadmap, safety rules, working agreement). |
| `docs/DECISIONS.md` | Chronological log of technical decisions (macOS quirks, APFS, thresholds, P5/F2/F3 choices). |
| `docs/ENVIRONMENT.md` | OS and tool availability detected on this Mac. |
| `docs/OPERATIONS.md` | How to install, inspect, troubleshoot, and uninstall both LaunchAgents (`com.sentinel.daemon` and `com.sentinel.menubar`). |
| `docs/PERFORMANCE.md` | `TaskProfiler` & `cProfile` methodology, before/after optimization results, and steady-state soak scorecards. |
| `docs/RUNBOOKS.md` | Schema reference, allowlisted actions/verifiers, safety rails, and how to promote/add runbooks. |
| `docs/EVALUATION.md` | Measured detection evaluation (Gaussian & Student-$t$ false positives, step latency), overhead/soak, API latency, and bugs fixed. |
| `docs/PORTFOLIO.md` | Resume bullets and key engineering stories grounded in measured results. |

### Core Python Package (`src/sentinel/`)
| File | What It Does |
|---|---|
| `src/sentinel/config.py` | Pydantic v2 config models (`SentinelConfig`, `HealingConfig`, `ServicesManagerConfig`, `ApiConfig`, `DetectionConfig`, `CollectorConfig`) and config path resolution (`--config` -> `SENTINEL_CONFIG` -> `~/.config/sentinel/sentinel.yaml` -> `config/sentinel.yaml`). |
| `src/sentinel/cli.py` | Full Typer CLI (`start`, `stop`, `restart`, `status`, `doctor`, `top`, `incidents`, `replay`, `export`, `export-db`, `rules`, `baseline`, `service`, `runbooks`, `actions`, `heal`, `free-port`, `disk`, `up`, `down`, `services`, `api`, `dashboard`, `gui`). |
| `src/sentinel/export.py` | Sanitized incident bundle zip & `VACUUM`-cleaned SQLite DB export (`sanitize_text`, `export_incident_bundle`, `export_sanitized_db`). |
| `src/sentinel/daemon.py` | Main daemon (`SentinelDaemon`): `fcntl` pidfile lock, `SIGHUP`/`SIGTERM`/`SIGINT` handlers, `TaskProfiler`, `RingBuffer`, `StorageWriter`, `CollectorScheduler`, `RuleEngine`, `BaselineEngine`, `IncidentManager`, `RunbookRegistry`/`RunbookExecutor`, `ServiceManager`, `DaemonCommandQueue`, and `LocalApiServer`. |
| `src/sentinel/scheduler.py` | Non-overlapping interval scheduler (`CollectorScheduler`) with worker thread pool, exponential backoff for failing collectors, and macOS sleep/wake jump detection. |
| `src/sentinel/profiler.py` | Lightweight `TaskProfiler` context manager (`time.perf_counter` + `time.process_time`) flushing `sentinel_task_*` metrics to SQLite every 60s. |
| `src/sentinel/service.py` | macOS `launchd` controller for `com.sentinel.daemon` using modern `launchctl bootstrap` / `kickstart -k` / `bootout` / `print`. |

### Collectors (`src/sentinel/collectors/`)
| File | What It Does |
|---|---|
| `base.py` | `Collector` base class, `CollectorResult` Pydantic model, and `run_collector_safely()` exception/timing wrapper. |
| `shell_runner.py` | Executes Bash collectors (`shell=False`, timeout, stdout JSON validation). |
| `registry.py` | Maps collector names in `sentinel.yaml` to Python/Bash collector instances. |
| `cpu_mem.py` | Non-blocking `psutil.cpu_percent`, load average, RAM, 15s-cached `memory_pressure`, and `vm_stat` `Swapins`/`Swapouts` parsing. |
| `processes.py` | Top N processes by CPU & RSS with `(pid, create_time)` caching, deferred `cmdline`/`num_fds`, and regex secret redaction (`redact_cmdline`). |
| `disk.py` | APFS-aware disk usage: marks `/System/Volumes/Data` as `primary`, deduplicates APFS container totals via 300s-cached `diskutil info -plist`, and excludes virtual `.dmg` images by default. |
| `battery_temp.py` | Battery %/charging state and graceful Apple Silicon thermal handling. |
| `services.py` | `ServicesCollector` wrapper calling `ServiceManager.poll_all()` every 10s inside the scheduler. |

### Storage & Flight Recorder (`src/sentinel/store/`)
| File | What It Does |
|---|---|
| `schema.sql` | SQLite schema (`schema_version`, `metrics`, `process_samples`, `events`, `incidents`, `actions`, `services`, `baselines`, `collector_status`). |
| `db.py` | `SentinelStore`: WAL mode, idempotent migrations (`v1` -> `v6`), batched inserts, action/service/incident queries, retention pruning, and `max_db_mb` safety valve. |
| `writer.py` | `StorageWriter`: single background writer thread draining a queue in batches to avoid SQLite write contention. |
| `ring_buffer.py` | Thread-safe 300s `RingBuffer`: recursively redacts all secrets at `append()` ingestion and atomically flushes/restores `.json.gz` (`compresslevel=1`). |

### Detection (`src/sentinel/detect/`)
| File | What It Does |
|---|---|
| `rules.py` | `RULE_REGISTRY` + 8 static rules (`DiskLowRule` with configurable `mountpoint`, `MemoryPressureRule`, `SwapThrashRule`, `CpuSustainedRule`, `NetworkDownRule`, `CollectorDownRule`, `BatteryLowRule`, `SentinelSelfRule`). |
| `engine.py` | `RuleEngine`: evaluates rules per snapshot with hysteresis (`open_consecutive`, `resolve_consecutive`) and restart state restoration. |
| `baseline.py` | `BaselineEngine`: 30s unit aggregation into `(weekday|weekend)-HH` + `global` buckets, MAD robust z-scores, contamination protection (winsorizing + 6h pause cap), and SQLite persistence/backfill. |

### Incidents & Postmortems (`src/sentinel/incidents/`)
| File | What It Does |
|---|---|
| `manager.py` | `IncidentManager`: dedupe, episodes (`occurrences`) vs evaluations (`eval_count`), cooldowns, restart re-attachment, `healing` state, `open_service_down_incident`, and async bundle capture. |
| `bundle.py` | Atomic, `0600`, secret-redacted incident bundle writer (`snapshots.json.gz`, `trigger.json`, `context.json`, `postmortem.md`, `logs/journal_tail.log`, `logs/<service>.log`) with size caps and retention. |
| `postmortem.py` | Deterministic 7-section Markdown postmortem generator (`Summary`, `Timeline`, rule evidence / `Space consumers` / `Service failure details`, `Likely cause`, `Actions taken`, `Outcome`, `Follow-ups`). |
| `space_scan.py` | Read-only `du -sk` and `tmutil` scanner for `disk_low` incidents and `sentinel disk scan`. |

### Self-Healing Engine (`src/sentinel/heal/`)
| File | What It Does |
|---|---|
| `runbook.py` | Pydantic `RunbookSpec` (`mode="shadow"` default, YAML `off`->`False` coercion), safe `{{trigger.*}}` template substitution (port/pid/path validation, no `eval`), and `RunbookRegistry` (keeps last good set on `SIGHUP` error). |
| `safety.py` | Protected process list, empty-by-default `terminable_processes`, PID+`create_time` reuse verification, cooldown/`max_per_hour` checks, 2-failure circuit breaker, and persistent `healing.paused` kill switch. |
| `actions.py` | Side-effect-free `plan_action()` and `execute_action()` (`shell=False`, argv lists only) for all 10 actions (`kill_process`, `renice_process`, `restart_launchd_service`, `docker_restart`, `docker_prune` dry-run only, `tool_cleanup`, `clear_cache_dir`, `run_script`, `notify`, `analysis`). |
| `executor.py` | `RunbookExecutor`: condition checks, per-runbook lock + worker thread execution, 5 verifiers (`port_free`, `process_gone`, `bytes_freed`, `pressure_level`, `free_space_increased`), circuit breaker escalation, and `actions` audit logging. |

### Service Manager (`src/sentinel/services/`)
| File | What It Does |
|---|---|
| `schema.py` | Pydantic `ProjectSpec`, `ServiceSpec`, `HealthCheckSpec`, `RestartPolicySpec`, and `shlex` command parsing (never `shell=True`). |
| `graph.py` | Topological start/stop ordering, `subgraph_for` (`--only`), and cycle detection. |
| `health.py` | `tcp`, `http`, `process` (`pid`/`pidfile`/`name`), and `command` health probes. |
| `manager.py` | `ServiceManager`: detached spawning (`start_new_session=True`), SQLite PID+`create_time` re-adoption, process-group `stop`, log rotation (`max_log_mb`), process-tree CPU/RSS, backoff restarts, and `service_down` incidents. |

### Local API (`src/sentinel/api/`) & Web Dashboard (`web/`)
| File | What It Does |
|---|---|
| `auth.py` | `0600` random `api.token`, `Host` header validation (`127.0.0.1`/`localhost` only), safe ID regex, `X-Sentinel-Token` / `HttpOnly; SameSite=Strict` cookie auth, `Origin` check, and double-submit `X-Sentinel-CSRF`. |
| `queue.py` | `DaemonCommandQueue` bridging FastAPI thread mutations to the daemon loop safely. |
| `app.py` | FastAPI app serving `/` (`?launch=<token>` -> 302 redirect), `/static/*`, `/api/ping`, `/api/csrf`, `/api/status`, `/api/metrics/*`, `/api/processes`, `/api/incidents/*` (incl. `?format=html` sanitized Markdown), `/api/services/*`, `/api/projects/*`, `/api/runbooks/*`, `/api/actions`, `/api/rules`, `/api/baselines/status`, `/api/heal/*`, and `/api/stream` SSE, with strict CSP/security headers and RO SQLite context manager. |
| `server.py` | `LocalApiServer`: runs `uvicorn` in a daemon thread on `127.0.0.1` with `uvicorn.access` disabled. |
| `web/index.html`, `styles.css`, `app.js`, `vendor/chart.umd.min.js` | Zero-build static dashboard (hash routing `#overview`, `#incidents`, `#incident/<id>`, `#services`, `#runbooks`, `#health`; system dark/light mode; Chart.js 4.4.7; `textContent`-only DOM rendering; SSE + polling fallback). |

### macOS GUI (`src/sentinel/gui/`)
| File | What It Does |
|---|---|
| `model.py` | Pure-logic `compute_status_color()` (`⚪`/`🟢`/`🟡`/`🔴`, ignoring acknowledged incidents) and `build_menu_model()` (zero GUI imports). |
| `notifications.py` | `NotificationTracker` (persisted dedup in `notified.json`, 30s rate limit, mute toggle) and safe `osascript` `ARGV` notification sender. |
| `menubar.py` | `rumps` menu bar app (`NSApplicationActivationPolicyAccessory` = no Dock icon), 5s background API poll + 1s main-thread `rumps.Timer`, quick actions, and Quit (leaves daemon running). |
| `window.py` | Single-instance `pywebview` (`WKWebView`) window (`sentinel dashboard`), `/?launch=<token>` exchange, deep-link `--page` / `--incident`, and offline error page. |
| `service.py` | `com.sentinel.menubar` LaunchAgent installer (`RunAtLoad`, crash-only `KeepAlive`, `ThrottleInterval=30`). |

### Scripts (`scripts/`) & Tests (`tests/`)
| File | What It Does |
|---|---|
| `scripts/profile_daemon.py` | 120s offline `cProfile` runner against isolated `/tmp` config/data. |
| `scripts/eval_detection.py` | 20-seed 24h false-positive (Gaussian & Student-$t$), step-latency, and warm-up fallback evaluator. |
| `scripts/seed_demo.py` | Isolated demo data & config seeder (`/tmp/sentinel-demo`) for screenshots and walkthroughs. |
| `scripts/build_app.sh` | Optional minimal `~/Applications/Sentinel.app` bundle builder (`LSUIElement=true`). |
| `scripts/demo/db.py`, `backend.py` | Tiny Python TCP & HTTP `/health` demo servers for `config/services/demo.yaml`. |
| `scripts/chaos/preflight.sh`, `cpu_burn.sh`, `port_squat.sh`, `disk_fill_sandbox.sh`, `run_all.py` | Isolated Bash 3.2 chaos scripts and orchestrator with preflight safety checks, traps, and `docs/chaos_results.json` output. |
| `tests/conftest.py` | Global `autouse` hermetic fixture isolating `HOME`/`TMPDIR`/`XDG_*` (with space & non-ASCII `café`) and blocking `builtins.open`/`io.open` on real home. |
| `tests/unit/*` & `tests/integration/*` | Unit and integration tests covering collectors, store, P2, P3, P3.1, P4a, P5, P10a, P10b, F2, F3, F4, F4b. |

### Live Runtime Files on Your Mac
* **Data (`0700` dir, `0600` files):** `~/Library/Application Support/Sentinel/` (`sentinel.db`, `api.token`, `buffer.snapshot.json.gz`, `daemon.status.json`, `sentinel.pid`, `notified.json`, `incidents/`)
* **Logs (`0700` dir):** `~/Library/Logs/Sentinel/` (`sentinel.log`, `launchd.stdout.log`, `launchd.stderr.log`, `menubar.stdout.log`, `menubar.stderr.log`, `services/`)
* **LaunchAgents:** `~/Library/LaunchAgents/com.sentinel.daemon.plist` and `~/Library/LaunchAgents/com.sentinel.menubar.plist`

---

## 3. Milestones Built So Far

| Milestone | Summary |
|---|---|
| **P0 – P4a** | Repo setup, Python/Bash collectors, SQLite WAL + single writer, 5-min ring buffer, incident bundles + 7-section postmortems, 7 static rules + NumPy/Pandas MAD baselines. |
| **P10a – P10b** | `com.sentinel.daemon` LaunchAgent, `status --history`, `max_db_mb` safety valve, `TaskProfiler` (`status --profile`), `sentinel_self` rule, CPU/RSS optimizations (`0.94%` idle CPU). |
| **P5 (F1)** | Runbooks as code (`config/runbooks/*.yaml`, default `shadow`), safe `{{trigger.*}}` validation, 10 allowlisted actions, protected list, circuit breaker, ingestion-time redaction across all collectors. |
| **F2** | Project service manager (`up`/`down`/`restart`, dependency graph, 4 health check types, detached re-adoption, backoff restarts, log rotation, `service_down` bundles) + local FastAPI API (`127.0.0.1:8765`, token + cookie auth, SSE). |
| **F3** | API security hardening (302 redirect on `?launch=`, double-submit CSRF + Origin check, CSP/security headers, access-log suppression), zero-build Chart.js dashboard (`web/`), `pywebview` window (`sentinel dashboard`), and Dock-hidden `rumps` menu bar app (`com.sentinel.menubar`). |
| **F4 / F4b** | Hermetic `tests/conftest.py` (spaces + non-ASCII + real-home guard), configurable `disk_low` mountpoint, Bash 3.2 chaos scripts + `run_all.py`, `eval_detection.py`, SQLite RO FD-leak & space-URI fix, 500-request leak test, `docs/EVALUATION.md`. |
| **F5** | Sanitized `0600` bundle & `VACUUM`-cleaned DB export (`export`, `export-db`), isolated `scripts/seed_demo.py`, final `README.md`, and `docs/PORTFOLIO.md`. |

---

## 4. Quick Command Cheat Sheet

```bash
# Daemon & LaunchAgent
sentinel service install|uninstall|status|restart|logs
sentinel start | stop | restart | status [--history] [--profile]
sentinel top [--watch]

# Incidents, Replay & Detection
sentinel incidents list|show <id>|ack <id>|resolve <id>|new <title>
sentinel export <id> [--sanitize/--no-sanitize]
sentinel export-db [--output PATH] [--sanitize/--no-sanitize]
sentinel replay --at "15:42" --window 5m
sentinel rules list
sentinel baseline status|show|explain|rebuild

# Runbooks & Self-Healing
sentinel runbooks list|show <n>|validate|plan <n>|run <n> [--execute]|enable <n> --mode off|shadow|auto|disable <n>
sentinel actions list [--incident ID]
sentinel heal pause|resume|status
sentinel free-port <port> [--execute]
sentinel disk scan

# Services & Local API
sentinel up <project> [--only NAME] | down <project> | restart <service>
sentinel services list|status|logs <name>|validate
sentinel api token | status

# macOS GUI
sentinel dashboard [--page overview|incidents|services|runbooks|health] [--incident ID]
sentinel gui [install|uninstall|status]
```

---

## 5. Status
All planned milestones (**P0–P10b**, **P5/F1**, **F2**, **F3**, **F4/F4b**, **F5**) are implemented.

---

## 6. Update Log
* **2026-12-09 (P0 -> P10b):** Initial guide, macOS-first collectors, daemon/scheduler/ring buffer, incidents/postmortems, baselines, LaunchAgent, and `TaskProfiler` optimizations.
* **2026-12-10 (P5 / F2 / F3 / F4 / F4b / F5):** Expanded `guide.md` into a complete file-by-file reference covering `heal/`, `services/`, `api/`, `gui/`, `web/`, `scripts/chaos/`, `eval_detection.py`, hermetic `tests/conftest.py`, sanitized exports (`export.py`), `seed_demo.py`, `README.md`, and `docs/PORTFOLIO.md`.
