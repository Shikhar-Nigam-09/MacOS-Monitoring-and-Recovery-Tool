# Design Decisions

## Decisions

### P0 — Setup
- **macOS best-effort host handling:** Local development is on macOS 26.0.1 (Darwin arm64), where `ss`, `journalctl`, `systemctl`, `shellcheck`, and `notify-send` are absent. Linux-specific collectors and service integration will degrade gracefully (`ok=false` / background fallback) as specified in PRD 3.1.
- **Config path resolution order:** `load_config()` checks an explicit `--config` path first, then `SENTINEL_CONFIG`, then `~/.config/sentinel/sentinel.yaml`, and finally falls back to `config/sentinel.yaml` in the repository so development works out of the box without global install.
- **Strict config schema (`extra="forbid"`):** Pydantic models reject unknown keys in `sentinel.yaml` to catch typos early during `sentinel config validate`.
- **Console script entry point (`sentinel.cli:main`):** Registered `main()` calling the Typer app so `sentinel` can be invoked cleanly from `.venv/bin/sentinel`.

### P1 — Collectors and storage
- **Bash 3.2 compatibility & no `jq`:** macOS ships Bash 3.2 (`declare -A` is unsupported). All Bash collectors in `collectors/` avoid Bash 4+ associative arrays and format JSON directly using `printf` + a `json_escape` helper without requiring `jq`.
- **Portable DNS timing in `net_probe.sh`:** BSD `date` on macOS lacks `%N` (nanoseconds), so `net_probe.sh` uses a 1-line `python3` `socket.getaddrinfo` timer for accurate millisecond DNS resolution timing across Linux and macOS.
- **macOS `psutil.disk_io_counters()` guard:** `psutil.disk_io_counters()` can raise `RuntimeError: unable to get disk name` on macOS/sandboxed hosts; `DiskCollector` catches `(OSError, RuntimeError)` and reports `io_counters: null` instead of failing.
- **Graceful degradation vs failure:** `ports.sh` exits non-zero when `ss` is missing (producing `ok=false` in `collector_status` and an `events` row), while `docker_stats.sh`, `journal_tail.sh`, and `battery_temp` report `ok=true` with `available: false` and a clear reason when sensors/daemons are absent.

### P1.2 — macOS-first collectors & fixes
- **Detection (P4) memory signal:** Detection (P4) will use `pressure_level` (`normal`/`warn`/`critical` from `memory_pressure` with `vm_stat` fallback) and swap activity (`sin_bytes`/`sout_bytes`), **not** raw RAM percent, because macOS intentionally keeps RAM >80% utilized with file cache.
- **APFS container deduplication:** `compute_disk_totals()` groups APFS volumes by physical container (`diskutil info -plist` `APFSContainerReference`/`ParentWholeDisk` or stripping `sNsM` slice suffixes), counts `total_bytes` and `free_bytes` once per container, and caps `used_bytes <= total_bytes`.
- **macOS `ports.sh` & `journal_tail.sh`:** `ports.sh` uses `lsof -nP -iTCP -sTCP:LISTEN` (with `limited_visibility: true`, no `sudo`). `journal_tail.sh` uses `/usr/bin/log show --last 2m --style compact --predicate 'messageType >= 16'` with line and byte caps.
- **Process CPU% caching:** `ProcessesCollector` caches `psutil.Process` objects by `(pid, create_time)` across daemon ticks (`warming_up: true` on first tick), and performs a brief prime+sleep+sample pass in `one_shot=True` mode (`collect --once`, `top`).
- **macOS swap counters (`vm_stat` vs `psutil.swap_memory()`):** On macOS, `psutil.swap_memory().sin/sout` actually reports `vm_stat` `Pageins`/`Pageouts` (which includes file-backed I/O, e.g. 4.5 TB since boot). `CpuMemCollector` parses `vm_stat` `Swapins:`/`Swapouts:` * page size into `swapins_bytes`/`swapouts_bytes`, and renames the `psutil` values to `pageins_bytes`/`pageouts_bytes`.
- **Disk images excluded by default:** Mounted `.dmg` disk images (via `hdiutil info -plist` and `diskutil info -plist` `VirtualOrPhysical == "Virtual"`) are excluded by default (`disk.include_disk_images: false`) so `sentinel top` and disk totals reflect physical disks.

### P3 — Incidents, bundles, postmortems
- **macOS Application Support data path:** Default `data_dir` moved from `~/.local/share/sentinel` to `~/Library/Application Support/Sentinel` to match PRD; existing DB and buffer snapshot files were migrated without deleting `~/.local/share/sentinel`.
- **Retention & pending downsampling:** Default raw-sample retention reduced from 7 to 3 days (`retention.raw_days: 3`) to conserve disk space. Downsampling raw metrics to 1-minute aggregates (`retention.aggregate_days: 90`) is still pending and deferred to the hardening milestone.

### P4a — Static rules & learned baselines
- **`swap_thrash` default thresholds:** Measured `swap.swapouts_bytes` rate on this Mac's DB (`samples=133, valid_rates=129`): `p50=0.0 B/s`, `p95=0.0 B/s`, `p99=18.1 MB/s`, `max=21.9 MB/s`. Selected conservative defaults `warning >= 25 MB/s` and `critical >= 75 MB/s` over 3 consecutive ticks (15s) to avoid false positives on brief bursts.
- **Rolling baseline evaluation & contamination cap:** `BaselineEngine` learns 30s non-overlapping units into `(weekday|weekend)-HH` + `global` buckets, but evaluates rolling 30s means every 10s (`consecutive_samples=3` -> ~30s detection latency <= 45s target). Contamination protection winsorizes at `median +/- 5 * scale` and pauses ingestion during active anomalies up to a 6-hour cap (`contamination_pause_max_seconds=21600`) so a genuine new normal is eventually learned.

### P10a — LaunchAgent & correctness fixes
- **No `ProcessType: Background` in LaunchAgent plist:** Omitted `ProcessType: Background` so macOS does not throttle Sentinel's 1s scheduler loop and increase loop lag; instead uses `Nice: 5` and `LowPriorityIO: true`.
- **Modern `launchctl` subcommands:** Uses `bootstrap`, `kickstart -k`, `bootout`, and `print` against `gui/<uid>/<label>`, never deprecated `load`/`unload`. `sentinel stop` uses `bootout` when installed so `launchd` does not respawn a user-stopped daemon.

### P10b — Performance optimizations & self-monitoring
- **`processes` collector interval `5s -> 10s` + deferred `cmdline`/`open_fds`/redaction:** Fetching `cmdline()`, `open_fds`, and running 4 regexes across ~450 processes every 5s was a top CPU cost (`644ms` CPU / 120s). Sampling every 10s and resolving `cmdline`/`open_fds`/redaction only for the top N by CPU + top N by RSS keeps identical output at a fraction of the CPU cost. `cpu_sustained` uses `cpu_mem` (5s), so detection latency is unaffected.
- **`cpu_mem` `memory_pressure` 15s cache + non-blocking `cpu_percent`:** Spawning `memory_pressure` every 5s and sleeping 0.1s in `psutil.cpu_percent` dominated `cpu_mem` (`717ms` CPU / 120s). Caching `memory_pressure` for 15s and using `cpu_percent(interval=None, percpu=True)` after initial prime keeps pressure detection accurate while eliminating the 100ms sleep and redundant subprocesses.
- **`disk` `diskutil info -plist` 300s cache:** Caching static volume metadata (`APFSContainerReference`, `ParentWholeDisk`, `Virtual`) per `(device, mountpoint)` for 300s avoids spawning `diskutil` per mount every 30s.
- **Ring buffer flush `60s -> 120s`, `compresslevel=1`, `redact=False`:** Collectors already redact secrets at ingestion; re-redacting and re-compressing 300 snapshots with gzip level 9 every 60s was redundant work.

### P5 — Runbooks & self-healing
- **Ingestion redaction across all collectors:** Updated `RingBuffer.append()` to recursively redact all string values (including `journal_tail`, `docker`, `ports`, `network_probe`, and `Authorization:` headers) at ingestion so `flush_to_file(..., redact=False)` never leaks secrets.
- **Unquoted YAML `off` coercion:** PyYAML 1.1 parses unquoted `mode: off` as `False`; `RunbookSpec` coerces `False -> "off"` and `service-crashed.yaml` quotes `mode: "off"`.
- **SQLite schema v5 (`actions` audit columns):** Added `plan_id`, `step`, `duration_ms`, and `verified` to `actions` with indexes on `(ts)`, `(incident_id)`, and `(runbook, ts)`.
- **Persistent global kill switch (`healing.paused`):** `sentinel heal pause|resume` writes/removes `healing.paused` in `data_dir` alongside `healing.enabled` in `sentinel.yaml`, so CLI kill-switch toggles take effect immediately for both CLI and daemon without editing config YAML.
- **macOS ControlCenter ports 5000/7000:** `stuck-dev-port` explicitly refuses `ControlCenter` on ports 5000/7000 and explains AirPlay Receiver instead of attempting to kill a system process.
- **`network-flap` analysis-only:** `network-flap` records a read-only gateway/DNS/upstream diagnostic without restarting Wi-Fi/network interfaces, avoiding disconnections during transient blips.

### F5 — Sanitized Export, Demo Seeder & Final Polish
- **`VACUUM` after SQLite sanitization:** `export_sanitized_db()` uses `sqlite3.Connection.backup()` from a read-only URI, sanitizes text columns (`events`, `incidents`, `actions`, `services`, `collector_status`), and runs `VACUUM` so unredacted strings do not remain in SQLite free pages.
- **Relative `.gz` zip paths in bundle export:** Fixed `sentinel export` to preserve subdirectory structure via `rel.with_suffix("")` (instead of `rel.stem`) and enforce `0600` permissions on exported zip and DB files.
- **Isolated demo seeder (`scripts/seed_demo.py`):** Generates realistic 30-minute metrics, services, baselines, and 3 incident bundles under `/tmp/sentinel-demo` (never touching `~/Library/Application Support/Sentinel`).

## Future ideas
- Add `brew install shellcheck` note or CI Linux runner for `.sh` linting when Bash collectors are introduced in P1.
- Consider macOS-native notification fallback (`osascript`) in P9 alongside Linux `notify-send`.
