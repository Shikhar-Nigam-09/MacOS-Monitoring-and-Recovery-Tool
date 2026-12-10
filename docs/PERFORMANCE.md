# Sentinel Performance & Self-Profiling

This document records the measurement methodology, before/after profiling results, optimizations applied in Milestone P10b, and remaining known costs on macOS (Apple Silicon).

---

## 1. Measurement Methodology

1. **In-Daemon Task Profiler (`TaskProfiler`):**
   - Lightweight context manager in `src/sentinel/profiler.py` using `time.perf_counter()` (wall time) and `time.process_time()` (process CPU time).
   - Negligible overhead: `< 0.1 ms` per call (1,000 measured no-op calls complete in `< 100 ms`).
   - Aggregated in memory and flushed every 60 seconds to SQLite as `sentinel_task_ms`, `sentinel_task_cpu_ms`, `sentinel_task_count`, and `sentinel_task_max_ms` (label `{"task": "<name>"}`).
   - Inspected via `sentinel status --profile [--hours N]`.

2. **Offline `cProfile` Runner (`scripts/profile_daemon.py`):**
   - Runs `SentinelDaemon` in foreground mode for 120 seconds against an isolated `/tmp` config and data directory with real collectors enabled.
   - Prints both the `TaskProfiler` summary from the temp SQLite DB and the top 25 `cProfile` functions by cumulative and self time.

3. **Steady-State LaunchAgent Soak (`com.sentinel.daemon`):**
   - Queries `sentinel_daemon_cpu_percent` and `sentinel_daemon_rss_bytes` (recorded every 10s) from `~/Library/Application Support/Sentinel/sentinel.db`, reporting `avg`, `p95`, `p99`, and `max` outside the first 60 seconds after startup.

---

## 2. Historical Spike Diagnosis

Querying `sentinel_daemon_cpu_percent > 20%` or `sentinel_daemon_rss_bytes > 70 MB` prior to P10b (`64` matching rows):
- **CPU spikes (`71.50%`–`100.20%`, 8 samples):** All occurred at `+0.0s` to `+0.1s` of daemon startup/restarts due to Python/NumPy import, SQLite baseline backfill, and initial `psutil` priming. Steady-state CPU before P10b was `1.1%`–`4.3%`.
- **RSS > 70 MB (`73–85 MB`):** Occurred during steady-state operation correlated with `network_probe`/`journal_tail` timeouts and incident bundle captures.

---

## 3. Before vs. After Optimization Results

### 3.1 120-Second Offline `cProfile` (`scripts/profile_daemon.py`)

| Task / Metric | Before (120s) | After (120s) | Change |
|---|---:|---:|---|
| `collector.cpu_mem` CPU / call | 59.76 ms (12 calls, 717.16 ms) | 26.37 ms (24 calls, 632.85 ms) | **-55.9% CPU/call** |
| `collector.cpu_mem` mean wall | 114.79 ms | 37.82 ms | **-67.1% wall/call** |
| `collector.processes` interval & calls | 5s (13 calls, 644.18 ms CPU) | 10s (12 calls, 546.77 ms CPU) | **2x interval**, cmdline/fds deferred |
| `collector.disk` mean wall | 1064.47 ms (2 calls) | 304.31 ms (4 calls) | **-71.4% wall/call** |
| `ring_buffer.flush_redact` | 28.21 ms CPU (1 call) | 0.00 ms | **Eliminated** |
| `cProfile` `proc_cmdline` calls | 17,050 (0.240s self) | 5,396 (0.074s self) | **-68.4% calls** |

### 3.2 LaunchAgent Steady-State Soak (After Fixes)

| Window | Metric | Samples | Avg | p95 | p99 | Max | Target | Status |
|---|---|---:|---:|---:|---:|---:|---|---|
| Last 10m | Daemon CPU % | 20 | 0.97% | 1.40% | 1.40% | 1.40% | avg < 1.5%, p99 < 10%, max < 25% | **PASS** |
| >60s since start | Daemon CPU % | 148 | 0.94% | 1.40% | 1.50% | 2.20% | avg < 1.5%, p99 < 10%, max < 25% | **PASS** |
| Last 10m | Daemon RSS (MB) | 20 | 27.96 | 36.56 | 36.72 | 36.72 | max < 80 MB | **PASS** |
| >60s since start | Daemon RSS (MB) | 148 | 29.73 | 39.88 | 74.64 | 79.39 | max < 80 MB | **PASS** |

---

## 4. What Was Fixed & Why

1. **`processes` collector (`src/sentinel/collectors/processes.py` & `config/sentinel.yaml`):**
   - Deferred `cached.cmdline()`, `cached.num_fds()`, and `redact_cmdline()` to only the top `N` by CPU and top `N` by RSS (`<= 20` processes instead of ~450).
   - Increased default interval from `5s` to `10s` (`cpu_sustained` relies on `cpu_mem` at `5s`, so detection latency is unchanged).
2. **`cpu_mem` collector (`src/sentinel/collectors/cpu_mem.py`):**
   - Switched from blocking `psutil.cpu_percent(interval=0.1, percpu=True)` to non-blocking `interval=None` after initial prime, eliminating 100 ms sleeps per 5s tick.
   - Cached `memory_pressure` subprocess output for 15 seconds (`_MP_CACHE`).
3. **`disk` collector (`src/sentinel/collectors/disk.py`):**
   - Cached `diskutil info -plist` static volume metadata (`APFSContainerReference`, `ParentWholeDisk`, `Virtual`) by `(device, mountpoint)` for 300 seconds (`_DISK_INFO_CACHE`).
4. **Ring buffer flush (`src/sentinel/store/ring_buffer.py`, `src/sentinel/daemon.py`, `config/sentinel.yaml`):**
   - Disabled redundant re-redaction on periodic daemon flushes (`redact=False`, since collectors redact at ingestion), lowered gzip `compresslevel` to `1`, and increased `flush_interval_seconds` from `60s` to `120s`.

---

## 5. Remaining Known Costs

- **Startup burst:** Python + NumPy/Pandas import and initial SQLite baseline backfill still cause a brief 1-tick CPU spike (`~89%` at `t=0s`) and initial RSS (`~92 MB` before macOS memory compression/reclaim).
- **macOS `psutil.Process.name()`:** On macOS, `psutil` internally falls back to `proc_cmdline` for process names longer than 16 characters.
- **External subprocess collectors:** `network_probe` (`ping`), `ports` (`lsof`), `docker` (`docker stats`), and `journal_tail` (`log show`) fork external binaries on their 15s–60s intervals; wall time is dominated by subprocess wait, though daemon CPU remains low.
