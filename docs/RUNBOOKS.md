# Sentinel Self-Healing Runbooks

Sentinel uses deterministic, YAML-defined **runbooks as code** (`config/runbooks/*.yaml`) to plan and safely execute remediation for known laptop issues.

---

## 1. Runbook Schema Reference

Every runbook YAML file in `config/runbooks/` is validated by Pydantic (`extra="forbid"`):

```yaml
name: stuck-dev-port
description: Free a dev port held by a stale process
trigger:
  type: manual               # rule | anomaly | service_down | manual
  match:
    ports: [3000, 5000, 8000, 8080]
conditions:
  - severity_in: [warning, critical]
  - process_age_minutes_gt: 10
  - process_not_in: [sshd, systemd, dockerd]
actions:
  - kill_process:
      target: port_owner
      port: "{{trigger.port}}"
      grace_seconds: 5
      then: KILL
verify:
  - port_free:
      port: "{{trigger.port}}"
safety:
  cooldown_seconds: 300
  max_per_hour: 3
  require_confirmation: false
mode: shadow                 # off | shadow | auto (default: shadow)
```

### Modes
- **`shadow` (default):** Evaluates conditions and computes the exact plan, logging `"would have done: ..."` into the `actions` audit table without executing side effects.
- **`off`:** Disabled; never triggered automatically.
- **`auto`:** Executes planned steps in a worker thread when triggered, runs post-action verification, and logs every step.

### Safe Template Substitution
Placeholders like `{{trigger.port}}` use simple dotted-key lookup (never `eval`) with strict type & path validation:
- `port` / `ports`: integer in `1..65535`.
- `pid` / `pids`: positive integer `>= 1`.
- `path` / `dir` / `root` / `script`: rejects `..` traversal, shell metacharacters, and symlink escapes; must resolve inside `healing.allowed_cache_roots` (for `clear_cache_dir`) or `healing.scripts_dir` (for `run_script`).

---

## 2. Allowlisted Actions & Verifiers

### Actions (`src/sentinel/heal/actions.py`)
No action ever uses `shell=True`; all subprocesses use fixed `argv` lists with per-step timeouts.
- `kill_process`: `SIGTERM`, wait `grace_seconds` (default 5s), optional `SIGKILL` (`then: KILL`). Re-verifies target PID **name and `create_time`** before any signal (PID-reuse protection). Requires process name in `healing.terminable_processes` (default empty) for automatic runs.
- `renice_process`: Increases niceness only (never decreases, never uses `sudo`).
- `restart_launchd_service`: `launchctl kickstart -k gui/<uid>/<label>`.
- `docker_restart`: Restarts a container if Docker is reachable.
- `docker_prune`: **Dry-run only** in P5 (`docker system df` reclaimable report; never prunes).
- `tool_cleanup`: Fixed commands `npm cache clean --force` or `brew cleanup -s`.
- `clear_cache_dir`: Clears entries inside `healing.allowed_cache_roots` only; never follows symlinks, never deletes the root directory itself, supports `min_age_days`, and enforces `max_cache_delete_bytes_per_run`.
- `run_script`: Runs scripts strictly inside `config/scripts/`.
- `notify`: Records a notification event in SQLite (desktop/webhook delivery arrives in P9).
- `analysis`: Writes a read-only diagnostic (e.g., gateway vs DNS vs upstream) into the incident.

### Verifiers
- `port_free`, `process_gone`, `bytes_freed`, `pressure_level`, `free_space_increased`.

---

## 3. Safety Model

1. **Protected Process List (`healing.protected_processes`):** PID `<= 1`, `launchd`, `kernel_task`, `WindowServer`, `loginwindow`, `Finder`, `Dock`, `SystemUIServer`, `sentinel` itself, `Terminal`, `iTerm2`, `Antigravity`, `Code`, `Visual Studio Code`, `Xcode`, and `Claude` are always refused. On macOS, `ControlCenter` holding ports `5000`/`7000` (AirPlay Receiver) is also refused with an explanation.
2. **Terminable Allowlist (`healing.terminable_processes`):** Empty by default; non-allowlisted processes plan as `"recommend only"`.
3. **Cooldown & `max_per_hour`:** Enforced per runbook; exceeding limits skips execution and logs the reason.
4. **Circuit Breaker:** If verification fails **twice within 1 hour**, the runbook is automatically forced to `shadow`, a `critical` `"runbook failing"` incident is opened, and a critical event is logged.
5. **Global Kill Switch:** `sentinel heal pause` / `sentinel heal resume` / `sentinel heal status` (or `healing.enabled: false` in `sentinel.yaml`).
6. **Audit Log:** Every planned, shadow, dry-run, executed, skipped, refused, or failed step is recorded in SQLite `actions` (`plan_id`, `step`, `duration_ms`, `verified`, `detail`) and rendered in `postmortem.md` under `## Actions taken`.
7. **No Privilege Escalation:** Anything requiring `sudo` is out of scope and refused.

---

## 4. Promoting a Runbook (`shadow` -> `auto`)

1. Inspect the dry-run plan against your system:
   ```bash
   sentinel runbooks plan low-disk
   ```
2. Review `"would have done"` entries in `sentinel actions list` or incident postmortems after running in `shadow` mode.
3. Test an explicit one-off execution (dry-run first, then `--execute`):
   ```bash
   sentinel runbooks run low-disk
   sentinel runbooks run low-disk --execute
   ```
4. Promote to automatic mode:
   ```bash
   sentinel runbooks enable low-disk --mode auto
   ```

---

## 5. Adding Your Own Runbook

1. Create `config/runbooks/my-runbook.yaml` with `mode: shadow`.
2. Validate all runbooks before reloading:
   ```bash
   sentinel runbooks validate
   ```
3. Reload the running daemon via `SIGHUP` (if any runbook is invalid, the daemon rejects the reload and keeps the last good set).
