# Sentinel Portfolio and Resume Highlights

Concise, factual engineering bullets and interview talking points grounded in Sentinel's measured implementation and evaluation.

---

## Resume Bullets

- **Built Sentinel**, a macOS-first workstation SRE daemon and flight recorder in Python/Bash (`launchd`, SQLite WAL, FastAPI, `rumps`, `pywebview`) that captures 5-minute rolling diagnostics, detects anomalies, and generates deterministic 7-section postmortems.
- **Reduced daemon idle CPU to `0.94%` (`29.73 MB` RSS)** via `TaskProfiler`/`cProfile` instrumentation, `(pid, create_time)` process caching, 15s/300s `memory_pressure`/`diskutil` caching, deferred regex secret redaction, and single-writer batched SQLite ingestion.
- **Designed robust anomaly detection** combining 8 hysteresis-guarded static rules (APFS container-deduplicated disk, `vm_stat` swap thrash, macOS memory pressure) with weekday/weekend hourly Median+MAD baselines (`0.0` Gaussian FP/24h, `30.0s` `+6σ` step detection across 20 seeds).
- **Implemented a safety-hardened self-healing engine** with YAML runbooks (`shadow` default), `shell=False` allowlisted actions, protected system process guards, PID-reuse verification, 2-failure circuit breakers, and a persistent kill switch.
- **Hardened local web/API & export surfaces** with `0600` token auth, `HttpOnly; SameSite=Strict` cookies, double-submit CSRF + `Origin`/`Host` validation, strict CSP headers, and `VACUUM`-cleaned sanitized SQLite/bundle exports (`p95 = 1.19 to 1.53 ms`).

---

## Key Engineering Stories (For Interviews)

1. **macOS Telemetry Pitfalls Solved:** `psutil.swap_memory().sin/sout` reports `vm_stat` `Pageins`/`Pageouts` (file-backed I/O, TB-scale) rather than swap activity; APFS snapshots/volumes share container free space; `ControlCenter` owns ports `5000`/`7000` (AirPlay Receiver).
2. **SQLite RO FD Leak Under Load:** Python's `with sqlite3.connect(...) as conn:` commits/rolls back transactions without closing the connection; combined with unencoded spaces in `file:` URIs (`Application Support`), this caused `HTTP 500` under 200-request benchmarks until fixed with a `@contextlib.contextmanager` + `Path.resolve().as_uri()`.
3. **Forensic-Clean DB Sanitization:** Running `UPDATE` on SQLite leaves unredacted strings in SQLite free pages until `VACUUM` is executed on the backed-up copy.
