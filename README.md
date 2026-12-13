# macOS Monitoring and Recovery Tool

**macOS Monitoring and Recovery Tool** is a macOS-first personal SRE and "flight recorder" for your workstation. It runs as a lightweight `launchd` background service to continuously observe system and project health, retain a secret-redacted 5-minute rolling flight recorder, detect anomalies via deterministic rules and robust MAD baselines, capture diagnostic incident bundles with 7-section postmortems, and safely execute allowlisted self-healing runbooks.

---

## Architecture

```text
Collectors (Python + Bash 3.2) ──▶ RingBuffer (300s, ingestion-redacted)
        │                                    │
        ▼                                    ▼
  StorageWriter ──▶ SQLite (WAL) ◀── RuleEngine (8 static) + BaselineEngine (MAD)
                                             │
                                             ▼
  Local FastAPI (127.0.0.1:8765) ◀── IncidentManager ──▶ Bundles + Postmortems
        │                                    │
        ├──▶ Web Dashboard (Chart.js)        └──▶ RunbookExecutor (shadow-by-default)
        ├──▶ Native Window (pywebview)
        └──▶ Menu Bar App (rumps, Dock-hidden)
```

## Key Capabilities

- **macOS-First Telemetry:** Non-blocking CPU/load, `memory_pressure` + `vm_stat` swap rates, APFS container-deduplicated disk usage, top processes with `(pid, create_time)` caching, listening TCP ports (`lsof`), gateway/DNS latency, system logs, Docker stats, and battery/thermals.
- **Flight Recorder & SQLite WAL:** 5-minute in-memory ring buffer (redacted at ingestion, atomic `.json.gz` persistence) backed by batched single-writer SQLite with retention pruning and a `max_db_mb` safety valve.
- **Deterministic Rules + Learned Baselines:** 8 static rules (`disk_low`, `memory_pressure`, `swap_thrash`, `cpu_sustained`, `network_down`, `collector_down`, `battery_low`, `sentinel_self`) with hysteresis, plus per-hour weekday/weekend Median/MAD z-score baselines with winsorizing and contamination-pause protection.
- **Incident Bundles & Postmortems:** Automatic atomic `0600` bundles (`snapshots.json.gz`, `trigger.json`, `context.json`, `logs/`, `postmortem.md`) and sanitized sharing via `sentinel export` / `sentinel export-db`.
- **Safe Self-Healing Runbooks:** YAML runbooks (`shadow` mode by default), allowlisted actions only (`shell=False`, no `sudo`), protected system process list, PID reuse checks, rate limits, 2-failure circuit breaker, and persistent `healing.paused` kill switch.
- **Project Service Manager:** Dependency-ordered `up`/`down`/`restart`, 4 health check types (`tcp`, `http`, `process`, `command`), detached process-group management, log rotation, and `service_down` incidents.
- **Local API & macOS GUI:** Token + `HttpOnly; SameSite=Strict` cookie + CSRF-protected FastAPI server (`127.0.0.1:8765`), zero-build Chart.js dashboard, `pywebview` native window, and Dock-hidden `rumps` menu bar app.

---

## Dashboard Walkthrough

The local web and native dashboard provides five sequential views across the top navigation bar (`Overview` → `Incidents` → `Services` → `Runbooks` → `Health`):

### 1. Overview
Displays live daemon status (PID, CPU, RSS), memory pressure, open incidents, and managed service counts alongside real-time telemetry panels (`CPU Total (%)`, `Swap-out Rate (B/s)`, `Primary Disk Free (%)`, `Network Latency (ms)`), `Top Processes`, and `Recent Incidents`.

![Overview Dashboard](docs/screenshots/01-overview.jpg)

### 2. Incidents
Lists captured and resolved incidents with `Severity` and `Status` filters, timestamps, and diagnostic titles covering both static rule triggers and MAD baseline anomaly detections.

![Incidents Dashboard](docs/screenshots/02-incidents.jpg)

### 3. Services
Monitors managed project services (`Start`, `Stop`, `Restart`, `Logs`) and watch-only dependencies (`Logs`), with PID tracking, restart counts, error reporting, and an inline log inspection pane.

![Services Dashboard](docs/screenshots/03-services.png)

### 4. Runbooks & Self-Healing
Provides global healing controls (`Pause Healing` kill switch), runbook status (`shadow` / `off`), interactive `Plan` (dry-run) and `Run` actions, and a chronological `Audit Log` of executed, shadow-simulated, skipped, and refused actions.

![Runbooks Dashboard](docs/screenshots/04-runbooks.jpg)

### 5. Self-Health
Reports internal collector intervals, failure counts, and last errors across all 9 telemetry collectors, alongside learned `Baselines` statistics (enabled state, buckets, samples) and the 8 active `Detection Rules`.

![Self-Health Dashboard](docs/screenshots/05-health.png)

---

## Install (Development)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Quick Start

```bash
# Verify environment and config
sentinel doctor
sentinel config validate

# Install and start background LaunchAgents (daemon + menu bar)
sentinel service install
sentinel gui install

# Inspect live status, top processes, and incidents
sentinel status --history --profile
sentinel top
sentinel incidents list

# Open the native dashboard window
sentinel dashboard
```

## Demo Data & Sanitized Export

Spin up an isolated demo environment (for screenshots or walkthroughs without touching your real data):

```bash
python scripts/seed_demo.py --dir /tmp/sentinel-demo --port 8777
sentinel --config /tmp/sentinel-demo/sentinel.demo.yaml incidents list
sentinel --config /tmp/sentinel-demo/sentinel.demo.yaml api serve
```

Share incidents or a full database safely (secret redaction + username/home-path/hostname anonymization + `VACUUM`):

```bash
sentinel export inc-demo-mem-01 --output /tmp/inc-demo.zip
sentinel export-db --output /tmp/sentinel-sanitized.db
```

---

## Measured Evaluation Highlights

Full methodology and scorecards are in [docs/EVALUATION.md](docs/EVALUATION.md) and [docs/PERFORMANCE.md](docs/PERFORMANCE.md):

- **Idle Daemon Overhead (P10b):** `0.94%` average CPU, `29.73 MB` RSS.
- **Menu Bar & Native Window:** `0.30%` CPU / `35.81 MB` RSS (`rumps`), `0.78%` CPU / `24.49 MB` RSS (`pywebview`).
- **Local API Latency (200 reqs):** `p95 = 1.19 ms` (`/api/status`), `p95 = 1.53 ms` (`/api/incidents`), `0` FD/RSS leaks over 500-request + SSE stress tests.
- **Detection (20 seeds, 24h):** `0.0` Gaussian false positives/day, `0.2` mean Student-$t$ ($\text{df}=3$) false positives/day, `100%` detection in `30.0s` for `+6σ` step shifts.

---

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) : Detailed system architecture, concurrency model, storage, detection, healing safety, and API security
- [guide.md](guide.md) : Complete file-by-file reference and command cheat sheet
- [docs/PRD.md](docs/PRD.md) : Product requirements and architecture
- [docs/OPERATIONS.md](docs/OPERATIONS.md) : `launchd` installation and troubleshooting
- [docs/RUNBOOKS.md](docs/RUNBOOKS.md) : Runbook schema, actions, and safety rails
- [docs/EVALUATION.md](docs/EVALUATION.md) : Chaos and detection evaluation report
- [docs/PERFORMANCE.md](docs/PERFORMANCE.md) : Profiling and optimization report
- [docs/PORTFOLIO.md](docs/PORTFOLIO.md) : Resume and interview talking points
