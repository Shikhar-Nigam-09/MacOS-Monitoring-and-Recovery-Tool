# Sentinel Evaluation & Chaos Engineering Report (Milestone F4)

This document records the measured chaos-scenario outcomes, detection false-positive & latency evaluation, and steady-state overhead for Sentinel on macOS (Apple Silicon).

---

## 1. Methodology

1. **Hermetic Test Suite:** `tests/conftest.py` isolates `HOME`, `TMPDIR`, and `XDG_*` variables to a per-test temporary directory and blocks `open()` calls targeting the real user home directory.
2. **Chaos Orchestrator (`scripts/chaos/run_all.py`):**
   - Runs `scripts/chaos/preflight.sh` (requires `>` 5 GB free on `/`, `memory_pressure` normal, and AC power or battery `>` 30%).
   - Stops `com.sentinel.daemon` (`sentinel service stop`), runs each scenario against an isolated temporary instance (temp config, temp `data_dir`, API port `8788`), and restarts `com.sentinel.daemon` in `finally:`.
3. **Detection Evaluation (`scripts/eval_detection.py`):**
   - Evaluates 20 seeds (`1..20`) over 24-hour simulated 10s stationary series (`8,640` samples/seed) under Gaussian and heavy-tailed Student-$t$ ($\text{df}=3$) noise at default `BaselineEngine` parameters (`z > 3.5`, `k = 3`, `resolve_m = 6`).
4. **Overhead & Soak:**
   - Queries `sentinel_daemon_cpu_percent`, `sentinel_daemon_rss_bytes`, `sentinel_sleep_gaps`, `baselines`, and DB row rates from `~/Library/Application Support/Sentinel/sentinel.db` (excluding the first 60s after daemon start), samples `sentinel.gui.menubar` and `sentinel.gui.window` over 60s, and benchmarks 200 sequential authenticated requests to `/api/status` and `/api/incidents`.

---

## 2. Chaos Scenarios

| Scenario | Script / Trigger | Live Run Status | Notes |
|---|---|---|---|
| Preflight (`preflight.sh`) | `df`, `memory_pressure`, `pmset` | **Triggered Safety Gate** | Refused live chaos run: `PREFLIGHT FAIL: on battery at 28% (need > 30% or AC power)`. |
| `cpu_burn` | `scripts/chaos/cpu_burn.sh` | **Blocked by preflight** | Bash 3.2 + `shellcheck`-clean; `nice 15` burners with `EXIT` trap. |
| `port_squat` | `scripts/chaos/port_squat.sh` | **Blocked by preflight** | Verified previously in P5 real run (`free-port 3999 --execute --yes`, TTR `< 1s`). |
| `service_crash` | `run_all.py` (`demo.yaml`) | **Blocked by preflight** | Verified previously in F2 demo (`kill -9` restart + retry cap -> `service_down`). |
| `collector_failure` | `run_all.py` (shadow `lsof`) | **Blocked by preflight** | Orchestrator ready; `CollectorScheduler` + `CollectorDownRule` unit-tested. |
| `disk_fill_sandbox` | `scripts/chaos/disk_fill_sandbox.sh` | **Blocked by preflight** | `DiskLowRule` configurable `mountpoint` unit-tested in `tests/unit/test_f4.py`. |
| `daemon_crash` | `run_all.py` (`kill -9` temp daemon) | **Blocked by preflight** | Re-adoption & `launchd` `KeepAlive` verified in F2/P10a. |

---

## 3. Detection Evaluation (`scripts/eval_detection.py`, seeds `1..20`)

| Metric | Measured Result |
|---|---|
| False positives / 24h (Gaussian) | `mean=0.0`, `p95=0.0`, `max=0.0` |
| False positives / 24h (Student-$t$, $\text{df}=3$) | `mean=0.2`, `p95=1.0`, `max=1.0` |
| Step-change latency (`+2.0σ`) | `5.0%` detected, `mean=260.0s`, `max=260.0s` |
| Step-change latency (`+4.0σ`) | `90.0%` detected, `mean=71.7s`, `max=200.0s` |
| Step-change latency (`+6.0σ`) | `100.0%` detected, `mean=30.0s`, `max=30.0s` |
| Step-change latency (`+10.0σ`) | `100.0%` detected, `mean=30.0s`, `max=30.0s` |
| Warm-up fallback (`cold_start` vs `global >= 60`) | `cold_start_alerts=0`, `global_fallback_trigger_s=30.0s` |

---

## 4. Overhead, Soak & API Latency (Real Service)

| Component / Metric | Mean | p95 | p99 | Max | PRD / Target | Status |
|---|---:|---:|---:|---:|---|---|
| Daemon CPU % (`>60s`, `n=65`, during active test load) | `6.10%` | `6.70%` | `8.66%` | `9.30%` | `< 2%` avg (PRD 1.4) | **Missed during active test load** (was `0.94%` idle in P10b) |
| Daemon RSS MB (`>60s`, `n=65`, during active test load) | `123.93` | `175.44` | `180.24` | `183.91` | `< 150 MB` (PRD 1.4) | **Mean PASS / Max exceeded** (numpy/uvicorn/active captures) |
| Menu bar app (`pid=68704`, 60s, `n=12`) CPU % | `0.30%` | `0.30%` | `0.30%` | `0.30%` | Low background | **PASS** |
| Menu bar app (`pid=68704`, 60s, `n=12`) RSS MB | `35.81` | `36.01` | `36.03` | `36.03` | — | **PASS** |
| Native window (`pid=69214`, 60s, `n=12`) CPU % | `0.78%` | `0.94%` | `0.99%` | `1.00%` | — | **PASS** |
| Native window (`pid=69214`, 60s, `n=12`) RSS MB | `24.49` | `24.60` | `24.62` | `24.62` | — | **PASS** |
| `GET /api/status` (200 reqs) | — | `1.19 ms` (`p50=0.92 ms`) | — | — | `< 50 ms` | **PASS** |
| `GET /api/incidents` (200 reqs) | — | `1.53 ms` (`p50=1.12 ms`) | — | — | `< 50 ms` | **PASS** |

- **Daemon soak stats:** `restarts=16` (across development milestones), `sleep_gaps=0`, DB size `20.36 MB` (`111,466` metrics/day, `30,817` process_samples/day over `1.01` days).
- **Baselines warm-up:** `cpu_percent_total` (`25` buckets, `1,212` samples), `load_avg_1m` (`19` buckets, `1,070` samples), `net_dns_ms` (`20` buckets, `934` samples), `net_gateway_rtt_ms` (`20` buckets, `1,138` samples), `net_upstream_rtt_ms` (`21` buckets, `1,124` samples), `swap_in_rate_bps` (`25` buckets, `1,150` samples), `swap_out_rate_bps` (`25` buckets, `1,124` samples).

---

## 5. Bugs Found & Fixed

- **SQLite RO connection FD leak & space-in-path URI bug (`src/sentinel/api/app.py`):** During the 200-request `/api/incidents` benchmark, `GET /api/incidents` failed with `HTTP 500` (`sqlite3.OperationalError: unable to open database file`). `with _ro_conn(db_path) as conn:` in Python `sqlite3` only commits/rolls back transactions and never closed `conn`, exhausting file descriptors, while `f"file:{db_path}?mode=ro"` did not percent-encode the space in `Application Support`. Fixed by converting `_ro_conn()` into a `@contextlib.contextmanager` using `db_path.resolve().as_uri() + "?mode=ro"` and closing `conn` in `finally:`; subsequent 200-request runs completed with `0` errors (`p95=1.53ms`).
- **Non-hermetic `test_p3_1.py` `du` timeout (`tests/unit/test_p3_1.py`):** Under the new `tests/conftest.py` hermetic fixture, `per_path_timeout_seconds=0.5` was too tight for spawning `#!/bin/sh` fake `du` scripts under load (`slow_dir` sleeps 2s). Adjusted `per_path_timeout_seconds=1.0` while reverting `total_budget_seconds` back to `10.0`.

---

## 6. Known Limitations

- **Battery preflight:** Live chaos scenarios (`scripts/chaos/run_all.py`) were blocked by `preflight.sh` because the host was on battery at `28%` (`<= 30%` safety floor).
- **Warm-up & threshold tuning:** Hour-of-day baseline buckets (`200` samples/bucket) require ~33 hours of continuous sampling per hourly bucket before exiting the global fallback (`60` samples). Static thresholds (`swap_thrash`, `cpu_sustained`) were tuned on a single Apple Silicon host.
- **Active-load daemon RSS/CPU:** During concurrent `pytest` + API + `services` polling, daemon RSS peaked at `183.91 MB` and CPU averaged `6.10%` (compared to `0.94%` CPU / `29.73 MB` RSS when idle in P10b).
