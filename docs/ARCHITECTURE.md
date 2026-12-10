# Sentinel System Architecture

Sentinel is a macOS-first personal Site Reliability Engineer (SRE) and workstation flight recorder. It runs as a background `launchd` service (`com.sentinel.daemon`) alongside an optional Dock-hidden menu bar client (`com.sentinel.menubar`), retaining high-resolution telemetry in memory and SQLite, detecting anomalies with deterministic rules and robust statistical baselines, capturing diagnostic incident bundles, and executing allowlisted self-healing runbooks.

---

## 1. System Overview and Data Flow

```text
+-------------------------------------------------------------------------+
| SentinelDaemon (src/sentinel/daemon.py)                                 |
|                                                                         |
|  +--------------------+     +--------------------+     +-------------+  |
|  | CollectorScheduler | --> | RingBuffer (300s)  | --> | RuleEngine  |  |
|  | (ThreadPool)       |     | (ingestion-redacted|     | (8 static)  |  |
|  +--------------------+     +--------------------+     +-------------+  |
|           |                          |                        |         |
|           v                          |                        v         |
|  +--------------------+              |                 +-------------+  |
|  | StorageWriter      | <------------+                 | Baseline    |  |
|  | (single writer)    |                                | Engine (MAD)|  |
|  +--------------------+                                +-------------+  |
|           |                                                   |         |
|           v                                                   v         |
|  +--------------------+     +--------------------+     +-------------+  |
|  | SQLite WAL DB      | <-- | IncidentManager    | --> | Runbook     |  |
|  | (sentinel.db)      |     | (bundles + PM)     |     | Executor    |  |
|  +--------------------+     +--------------------+     +-------------+  |
|           ^                                                   ^         |
|           | (read-only URI)                                   |         |
|  +--------------------+     +--------------------+            |         |
|  | LocalApiServer     | --> | DaemonCommandQueue | -----------+         |
|  | (127.0.0.1:8765)   |     | (thread-safe bridge|                      |
|  +--------------------+     +--------------------+                      |
+-------------------------------------------------------------------------+
            |                           |
            v                           v
  +--------------------+     +--------------------+
  | Web Dashboard      |     | macOS GUI          |
  | (web/, Chart.js)   |     | (rumps + pywebview)|
  +--------------------+     +--------------------+
```

### Design Principles

1. **Local-only and zero-trust:** Telemetry, incident bundles, and API tokens stay on the local machine under `0700` directories and `0600` files. The HTTP API binds exclusively to `127.0.0.1` with no CORS headers.
2. **Secret redaction at ingestion:** Command lines, logs, and probe outputs are scrubbed via regex before entering the in-memory `RingBuffer`, SQLite, or incident bundles.
3. **Graceful degradation on macOS:** Collectors handle Apple Silicon thermal limitations, APFS container space sharing, `memory_pressure` semantics, and missing optional tools (such as Docker) without crashing the daemon.
4. **Shadow-by-default healing:** Self-healing runbooks default to `mode: "shadow"`, recording dry-run action plans unless explicitly promoted to `auto` or confirmed with `--execute`.

---

## 2. Process and Concurrency Model

Sentinel separates background collection, database writes, HTTP serving, and macOS UI into distinct execution contexts so slow I/O or UI events never block telemetry sampling.

### 2.1 Daemon (`src/sentinel/daemon.py`)

- **Pidfile locking:** Acquires an exclusive non-blocking `fcntl.flock` lock on `sentinel.pid` in `data_dir` so only one daemon instance can run per data directory.
- **Signal handling:** `SIGTERM` and `SIGINT` trigger a clean shutdown (`request_stop()`), flushing the ring buffer and draining the `StorageWriter` queue. `SIGHUP` reloads `sentinel.yaml`, runbook definitions, and service specs without restarting the process (retaining the last valid configuration if validation fails).
- **Main loop:** Runs a 1-second control loop that dispatches scheduled collector ticks, evaluates detection rules and baselines, checks `DaemonCommandQueue` mutations, and triggers periodic ring buffer snapshots (every 120 seconds) and retention pruning.

### 2.2 Non-Overlapping Scheduler (`src/sentinel/scheduler.py`)

- `CollectorScheduler` executes collectors in a bounded `ThreadPoolExecutor`.
- Each collector tracks its own `next_run` timestamp and an `in_flight` guard so a slow collector never queues overlapping runs.
- Failing collectors back off exponentially (`min(max_backoff, base * 2^failures)`) while recording `collector_status` health.
- **Sleep/wake detection:** Compares monotonic elapsed time against wall-clock elapsed time between ticks. When a macOS sleep jump is detected, it logs a `sentinel_sleep_gaps` metric and avoids false `collector_down` or `network_down` alerts during wake transitions.

### 2.3 Single-Writer Persistence (`src/sentinel/store/writer.py`)

- SQLite in WAL mode still permits only one writer at a time. Rather than letting collector threads contend on database locks, `StorageWriter` owns a single background thread draining a thread-safe queue in batches.
- Read paths (the FastAPI server and CLI queries) open `sentinel.db` using read-only SQLite URIs (`file://...?mode=ro`), eliminating write-lock contention.

### 2.4 LaunchAgent Integration (`src/sentinel/service.py`, `src/sentinel/gui/service.py`)

- Both `com.sentinel.daemon` and `com.sentinel.menubar` install into `~/Library/LaunchAgents/` using modern `launchctl bootstrap`, `kickstart -k`, `bootout`, and `print` subcommands against `gui/<uid>/<label>`.
- `ProcessType: Background` is intentionally omitted from the daemon plist so macOS does not aggressively throttle the 1-second scheduler loop; `Nice: 5` and `LowPriorityIO: true` keep background impact minimal.

---

## 3. Telemetry Collection Layer

All collectors return a `CollectorResult` Pydantic model (`name`, `ts`, `ok`, `duration_ms`, `data`, `error`) wrapped by `run_collector_safely()` in `src/sentinel/collectors/base.py`.

### 3.1 Python Collectors (`src/sentinel/collectors/`)

| Collector | Interval | Key Signals & macOS Notes |
|---|---|---|
| `cpu_mem` | 5s | Non-blocking `psutil.cpu_percent(interval=None, percpu=True)` after initial prime, load averages, RAM breakdown, 15s-cached `memory_pressure` (`normal`/`warn`/`critical`), and `vm_stat` `Swapins`/`Swapouts` parsed into bytes (avoiding `psutil.swap_memory()` which reports file-backed pageins/pageouts on macOS). |
| `processes` | 10s | Top N processes by CPU and RSS. Caches `psutil.Process` handles by `(pid, create_time)` across ticks and defers `cmdline()`, `num_fds()`, and regex redaction (`redact_cmdline()`) solely to the top N winners. |
| `disk` | 30s | APFS-aware usage. Marks `/System/Volumes/Data` as `primary`, deduplicates container totals via 300s-cached `diskutil info -plist`, and excludes virtual `.dmg` mounts by default (`include_disk_images: false`). |
| `battery_temp` | 30s | Battery percentage, charging state, and graceful Apple Silicon thermal handling when hardware sensors are unavailable. |
| `services` | 10s | Delegates to `ServiceManager.poll_all()` to update service health, CPU/RSS trees, and restart policies inside the scheduler. |

### 3.2 Bash 3.2 Collectors (`collectors/` and `shell_runner.py`)

macOS ships Bash 3.2, so all shell collectors avoid Bash 4+ features (such as associative arrays) and external JSON tools (`jq`), emitting escaped JSON via `printf` and `json_escape`. `shell_runner.py` invokes them with `shell=False` and strict timeouts:

- `collectors/ports.sh`: Runs `lsof -nP -iTCP -sTCP:LISTEN` without `sudo` (`limited_visibility: true`) to map listening TCP ports to PIDs and commands.
- `collectors/net_probe.sh`: Pings the default gateway and `1.1.1.1`, and measures DNS resolution latency using a 1-line Python `socket.getaddrinfo` timer (because BSD `date` lacks `%N`).
- `collectors/journal_tail.sh`: Tails recent system errors via `/usr/bin/log show --last 2m --style compact` with line and byte caps.
- `collectors/docker_stats.sh`: Collects Docker container CPU/RAM when Docker is running and degrades gracefully (`available: false`) when Docker is stopped or absent.

---

## 4. Flight Recorder and Storage

### 4.1 In-Memory Ring Buffer (`src/sentinel/store/ring_buffer.py`)

- Retains the most recent 300 seconds (configurable via `ring_buffer_seconds`) of full collector snapshots in a thread-safe `collections.deque`.
- **Ingestion redaction:** `RingBuffer.append()` recursively redacts string fields across all collector payloads (`redact_obj()`) so secrets never reside in memory snapshots or reach disk.
- Flushes atomically to `buffer.snapshot.json.gz` every 120 seconds (`compresslevel=1`) and on clean shutdown, restoring context on daemon restart.

### 4.2 SQLite Schema and Retention (`src/sentinel/store/schema.sql`, `db.py`)

- WAL mode (`PRAGMA journal_mode=WAL`) with idempotent schema migrations (`v1` through `v6`).
- Core tables:
  - `metrics`: `(ts, name, labels, value)` indexed by `(name, ts)` and `(ts)`.
  - `process_samples`: `(ts, pid, name, cpu, rss, threads, fds)`.
  - `events`: `(ts, source, level, message, data)`.
  - `incidents`: episode tracking (`id`, `rule`, `dedupe_key`, `first_seen_at`, `opened_at`, `captured_at`, `resolved_at`, `last_seen_at`, `occurrences`, `eval_count`, `peak_value`, `severity`, `status`, `title`, `trigger`, `resolved_reason`, `manual`, `bundle_path`).
  - `actions`: audit trail for runbook executions (`id`, `ts`, `incident_id`, `plan_id`, `step`, `runbook`, `action`, `mode`, `status`, `duration_ms`, `verified`, `detail`).
  - `services`: persistent PID, `create_time`, state, restarts, and backoff timestamps for `ServiceManager` re-adoption.
  - `baselines`: per-metric, per-bucket `(median, mad, n, updated_at, values_blob)`.
  - `collector_status`: last success timestamp, consecutive failures, and last error per collector.
- **Retention & `max_db_mb` safety valve:** `SentinelStore` prunes raw `metrics`, `process_samples`, and `events` older than `retention.raw_days` (default `3`), and enforces a `max_db_mb` cap (default `300` MB) by deleting oldest raw rows if the database approaches the limit.

### 4.3 Sanitized Exports (`src/sentinel/export.py`)

- `sentinel export <incident_id>` packages an incident bundle into a `0600` zip archive, decompressing `.gz` files while preserving relative directory paths, redacting secrets, and optionally anonymizing `/Users/<name>`, `/home/<name>`, usernames, and hostnames (`--sanitize`).
- `sentinel export-db` creates an online SQLite backup via `sqlite3.Connection.backup()` from a read-only URI, sanitizes text columns across `events`, `incidents`, `actions`, `services`, and `collector_status`, runs `VACUUM` so unredacted bytes do not remain in SQLite free pages, and sets `0600` permissions.

---

## 5. Anomaly Detection Engine

### 5.1 Deterministic Static Rules (`src/sentinel/detect/rules.py`, `engine.py`)

`RuleEngine` evaluates 8 built-in rules on incoming snapshots with configurable hysteresis (`open_consecutive` and `resolve_consecutive` ticks) and restores open rule state from SQLite on daemon restart:

1. `disk_low`: Checks `disk_used_percent` on the configured `mountpoint` (default `/System/Volumes/Data` or primary APFS volume).
2. `memory_pressure`: Uses macOS `memory_pressure` levels (`warn` / `critical`) rather than raw RAM utilization.
3. `swap_thrash`: Tracks `swap_out_rate_bps` (`vm_stat` `Swapouts` delta per second) with conservative default thresholds (`25 MB/s` warning, `75 MB/s` critical).
4. `cpu_sustained`: Detects sustained high total CPU utilization across consecutive samples.
5. `network_down`: Triggers when gateway/upstream ping and DNS probes fail consecutively.
6. `collector_down`: Triggers when a scheduled collector accumulates consecutive failures outside sleep/wake gaps.
7. `battery_low`: Triggers on low battery percentage while discharging.
8. `sentinel_self`: Self-monitoring rule guarding Sentinel's own RSS and CPU footprint.

### 5.2 Learned Statistical Baselines (`src/sentinel/detect/baseline.py`)

- **Bucketing:** Aggregates telemetry into 30-second units and updates time-of-week buckets (`weekday-HH` and `weekend-HH`) alongside a `global` fallback bucket.
- **Robust z-score:** Uses Median and Median Absolute Deviation (`MAD`), scaled for consistency (`1.4826 * MAD`), avoiding sensitivity to heavy-tailed outliers.
- **Warm-up fallback:** Falls back to the `global` bucket (`n >= 60`) until a specific hourly bucket reaches `min_samples` (`200`).
- **Contamination protection:** Winsorizes incoming values at `median +/- 5 * scale` and pauses baseline ingestion during active anomalies up to `contamination_pause_max_seconds` (6 hours) so genuine workload shifts are eventually learned.

---

## 6. Incidents, Bundles, and Postmortems

- **Lifecycle (`src/sentinel/incidents/manager.py`):** Distinguishes distinct episodes (`occurrences`) from repeated rule evaluations (`eval_count`), applies per-rule cooldowns, transitions incidents through `open -> healing -> resolved` (or `acknowledged`), and re-attaches to open incidents across daemon restarts.
- **Bundles (`src/sentinel/incidents/bundle.py`):** Writes atomically to a temporary directory and renames into `incidents/<id>/` with `0700`/`0600` permissions, capping total bundle size (`5 MB` default). Contents include `snapshots.json.gz`, `trigger.json`, `context.json`, `logs/journal_tail.log` (and service logs when applicable), and `postmortem.md`.
- **Postmortems (`src/sentinel/incidents/postmortem.py`):** Deterministically renders a 7-section Markdown report (`Summary`, `Timeline`, rule evidence / `Space consumers` / `Service failure details`, `Likely cause`, `Actions taken`, `Outcome`, `Follow-ups`). For `disk_low` incidents, `space_scan.py` performs a bounded, read-only `du -sk` and `tmutil` scan.

---

## 7. Self-Healing Engine and Safety Rails

- **Runbooks as code (`src/sentinel/heal/runbook.py`):** YAML specifications in `config/runbooks/` validated by Pydantic (`RunbookSpec`). `mode` defaults to `"shadow"`, and unquoted YAML `off` (`False`) is coerced safely to `"off"`. Trigger placeholders (`{{trigger.*}}`) are validated strictly by type (port, PID, path) with no `eval`.
- **Safety rails (`src/sentinel/heal/safety.py`):**
  - Protected process list (`kernel_task`, `launchd`, `WindowServer`, `ControlCenter`, `loginwindow`, `sentinel`, etc.) cannot be killed or reniced.
  - `terminable_processes` is empty by default (opt-in allowlist in `sentinel.yaml`).
  - PID reuse guard verifies `(pid, create_time)` before signaling any process.
  - Per-runbook cooldowns, `max_per_hour` rate limits, a 2-failure circuit breaker (`auto` pauses automatically after 2 consecutive verification failures), and a persistent `healing.paused` kill-switch file in `data_dir`.
- **Allowlisted actions & verifiers (`actions.py`, `executor.py`):**
  - Every action implements a side-effect-free `plan_action()` and a `shell=False` `execute_action()` (`kill_process`, `renice_process`, `restart_launchd_service`, `docker_restart`, `docker_prune` dry-run only, `tool_cleanup`, `clear_cache_dir`, `run_script` restricted to `config/scripts/`, `notify`, `analysis`).
  - `RunbookExecutor` runs actions on worker threads under per-runbook locks, checks 5 post-action verifiers (`port_free`, `process_gone`, `bytes_freed`, `pressure_level`, `free_space_increased`), and logs every step to the `actions` table.

---

## 8. Project Service Manager

`ServiceManager` (`src/sentinel/services/manager.py`) manages local development services defined in `config/services/*.yaml`:

- **Dependency graph (`graph.py`):** Performs topological sorting for `sentinel up` and reverse topological ordering for `sentinel down`, supporting `--only <service>` subgraphs and rejecting cycles.
- **Health probes (`health.py`):** Supports `tcp`, `http` (status code check), `process` (`pid`/`pidfile`/`name`), and `command` (`shell=False` argv) probes.
- **Process lifecycle:** Parses commands via `shlex.split` (never `shell=True`), spawns detached sessions (`start_new_session=True`), rotates service stdout/stderr logs (`max_log_mb`), tracks process-tree CPU/RSS, and re-adopts running processes after daemon restarts by matching `(pid, create_time)` stored in SQLite.
- **Backoff & incidents:** Failed managed services restart with exponential backoff up to `max_restarts`; exhausting the restart budget opens a `service_down` incident with tail logs attached to the bundle.

---

## 9. Local API, Security Model, and macOS GUI

### 9.1 FastAPI Server (`src/sentinel/api/`)

Runs `uvicorn` in a daemon thread bound to `127.0.0.1:8765` with `uvicorn.access` logging disabled:

- **Transport & header hardening:** Middleware rejects non-loopback `Host` headers and attaches strict `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Cache-Control: no-store` headers.
- **Authentication & CSRF:**
  - `api.token` is generated with `0600` permissions in `data_dir`.
  - CLI and native clients authenticate via `X-Sentinel-Token`.
  - Browser sessions exchange `/?launch=<token>` via a `302` redirect that sets an `HttpOnly; SameSite=Strict` session cookie, stripping the token from the URL bar.
  - State-mutating requests (`POST`/`PUT`/`DELETE`) verify `Origin` against loopback origins and enforce a double-submit `X-Sentinel-CSRF` token fetched from `/api/csrf`.
- **Command bridge (`queue.py`):** API mutations submit commands to `DaemonCommandQueue`, which executes them synchronously on the daemon loop thread so state transitions remain serialized.
- **Real-time updates (`/api/stream`):** Server-Sent Events (SSE) stream status ticks, new/updated incidents, and service state changes.

### 9.2 Web Dashboard (`web/`) and Native macOS GUI (`src/sentinel/gui/`)

- **Web UI (`web/`):** Zero-build static HTML/CSS/JS using Chart.js 4.4.7, hash routing (`#overview`, `#incidents`, `#incident/<id>`, `#services`, `#runbooks`, `#health`), system dark/light theme support, `textContent`-only DOM rendering, and SSE with automatic polling fallback.
- **Menu bar (`menubar.py`, `model.py`):** Pure-logic state model (`compute_status_color`, `build_menu_model`) decoupled from `rumps`. Runs with `NSApplicationActivationPolicyAccessory` (no Dock icon), polling `/api/status` on a background thread and updating UI via a 1-second `rumps.Timer`.
- **Native window (`window.py`):** Single-instance `pywebview` (`WKWebView`) window (`sentinel dashboard`) supporting `--page` and `--incident` deep links and an offline fallback screen.

---

## 10. Performance Instrumentation and Testing

- **`TaskProfiler` (`src/sentinel/profiler.py`):** Lightweight context manager measuring wall time (`time.perf_counter`) and CPU time (`time.process_time`) across collector ticks, rule/baseline evaluation, API requests, and SSE ticks, flushing `sentinel_task_*` metrics to SQLite every 60 seconds (`sentinel status --profile`).
- **Hermetic test isolation (`tests/conftest.py`):** An `autouse` fixture isolates `HOME`, `TMPDIR`, and `XDG_*` to per-test temporary paths containing spaces and non-ASCII characters (`hermetic home café`), and blocks `builtins.open`/`io.open` calls targeting the real user home directory.
- **Evaluation & chaos tooling:** `scripts/eval_detection.py` evaluates 20-seed 24-hour false-positive rates and step-change latency; `scripts/chaos/run_all.py` orchestrates isolated fault injection (`cpu_burn`, `port_squat`, `disk_fill_sandbox`, `service_crash`, `collector_failure`, `daemon_crash`) behind `preflight.sh` safety checks.
