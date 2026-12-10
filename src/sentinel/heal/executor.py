"""Runbook execution engine: planning, shadow mode, verification, circuit breaker, audit logging."""

from __future__ import annotations

import shutil
import threading
import time
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import psutil

from sentinel.config import SentinelConfig
from sentinel.heal.actions import (
    ActionPlan,
    ActionResult,
    execute_action,
    find_port_owner,
    plan_action,
)
from sentinel.heal.runbook import (
    RunbookMode,
    RunbookRegistry,
    RunbookSpec,
    RunbookValidationError,
    render_params,
    validate_port_value,
)
from sentinel.heal.safety import (
    check_rate_limits,
    inspect_process,
    is_healing_paused,
    should_trip_circuit_breaker,
)
from sentinel.store.db import SentinelStore
from sentinel.store.writer import StorageWriter


@dataclass
class VerifyResult:
    """Outcome of a post-action verification step."""

    verifier: str
    passed: bool
    summary: str
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class RunbookRunReport:
    """Full report for a planned, shadow, dry-run, or executed runbook run."""

    plan_id: str
    runbook: str
    mode: str  # off | shadow | dry_run | auto
    executed: bool
    skipped_reason: str | None = None
    plans: list[ActionPlan] = field(default_factory=list)
    results: list[ActionResult] = field(default_factory=list)
    verifications: list[VerifyResult] = field(default_factory=list)
    verified: bool | None = None
    circuit_breaker_tripped: bool = False
    critical_incident_id: str | None = None


def _disk_free_bytes(path: str = "/") -> int:
    try:
        return int(shutil.disk_usage(path).free)
    except OSError:
        return 0


def evaluate_verifier(
    verifier_name: str,
    params: dict[str, Any],
    results: list[ActionResult],
    pre_free_bytes: int,
    context: dict[str, Any],
) -> VerifyResult:
    """Evaluate a single allowlisted verify step."""
    if verifier_name == "port_free":
        raw_port = params.get("port") or (context.get("trigger") or {}).get("port")
        if raw_port is None:
            return VerifyResult(verifier_name, False, "No port provided for port_free")
        port = validate_port_value(raw_port)
        owner = find_port_owner(port)
        if owner is None:
            return VerifyResult(verifier_name, True, f"Port {port} is free", {"port": port})
        return VerifyResult(
            verifier_name,
            False,
            f"Port {port} is still held by {owner.name} (pid={owner.pid})",
            {"port": port, "pid": owner.pid, "name": owner.name},
        )

    if verifier_name == "process_gone":
        target_pid: int | None = None
        if "pid" in params and params["pid"] not in (None, "", "target"):
            target_pid = int(params["pid"])
        else:
            for r in results:
                if r.action == "kill_process" and "pid" in r.details:
                    target_pid = int(r.details["pid"])
                    break
        if target_pid is None:
            return VerifyResult(verifier_name, False, "No PID available for process_gone")
        info = inspect_process(target_pid)
        if info is None:
            return VerifyResult(
                verifier_name, True, f"Process PID {target_pid} is gone", {"pid": target_pid}
            )
        return VerifyResult(
            verifier_name,
            False,
            f"Process PID {target_pid} ({info.name}) is still running",
            {"pid": target_pid, "name": info.name},
        )

    if verifier_name == "bytes_freed":
        min_bytes = int(params.get("min_bytes", 1))
        total_freed = sum(r.bytes_freed for r in results)
        passed = total_freed >= min_bytes
        return VerifyResult(
            verifier_name,
            passed,
            f"Bytes freed: {total_freed} (required >= {min_bytes})",
            {"bytes_freed": total_freed, "min_bytes": min_bytes},
        )

    if verifier_name == "free_space_increased":
        path = str(params.get("path") or "/")
        post_free = _disk_free_bytes(path)
        total_freed = sum(r.bytes_freed for r in results)
        delta = post_free - pre_free_bytes
        min_bytes = int(params.get("min_bytes", 1))
        passed = (delta >= min_bytes) or (total_freed >= min_bytes)
        return VerifyResult(
            verifier_name,
            passed,
            f"Disk free delta={delta}B, reported freed={total_freed}B",
            {"delta_bytes": delta, "bytes_freed": total_freed, "path": path},
        )

    if verifier_name == "pressure_level":
        snap = context.get("snapshot") or {}
        cm = ((snap.get("results") or {}).get("cpu_mem") or {}).get("data") or {}
        level = str(cm.get("pressure_level") or "normal").lower()
        ok_levels = {str(x).lower() for x in (params.get("allowed") or ["normal"])}
        if level in ok_levels:
            return VerifyResult(
                verifier_name, True, f"Memory pressure level is '{level}'", {"level": level}
            )
        # Also pass if a kill_process/renice_process step succeeded
        if any(r.action in ("kill_process", "renice_process") and r.status == "executed" for r in results):
            return VerifyResult(
                verifier_name,
                True,
                f"Mitigation applied (pressure currently '{level}')",
                {"level": level},
            )
        return VerifyResult(
            verifier_name,
            False,
            f"Memory pressure remains '{level}' (expected {sorted(ok_levels)})",
            {"level": level},
        )

    return VerifyResult(verifier_name, False, f"Unknown verifier '{verifier_name}'")


class RunbookExecutor:
    """Thread-safe runbook planner/executor with safety rails, verification, and audit logging."""

    def __init__(
        self,
        config: SentinelConfig,
        registry: RunbookRegistry,
        db_path: Path,
        writer: StorageWriter | None = None,
    ) -> None:
        self.config = config
        self.registry = registry
        self.db_path = db_path
        self.writer = writer
        self._pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="sentinel-heal")
        self._locks_guard = threading.Lock()
        self._runbook_locks: dict[str, threading.Lock] = {}
        self._inflight: dict[str, Future[RunbookRunReport]] = {}

    def _lock_for(self, name: str) -> threading.Lock:
        with self._locks_guard:
            if name not in self._runbook_locks:
                self._runbook_locks[name] = threading.Lock()
            return self._runbook_locks[name]

    def _record_action(self, row: dict[str, Any]) -> None:
        if self.writer is not None:
            self.writer.enqueue_action(row)
        else:
            with SentinelStore(self.db_path) as store:
                store.insert_action(row)

    def _emit_event(
        self, ts: float, level: str, message: str, data: dict[str, Any] | None = None
    ) -> None:
        if self.writer is not None:
            self.writer.enqueue_event(ts, "heal", level, message, data)
        else:
            with SentinelStore(self.db_path) as store:
                store.insert_event(ts, "heal", level, message, data)

    def _allowed_roots_for_action(self, action_name: str) -> list[Path] | None:
        if action_name == "clear_cache_dir":
            return [Path(r).expanduser().resolve() for r in self.config.healing.allowed_cache_roots]
        if action_name == "run_script":
            return [Path(self.config.healing.scripts_dir).expanduser().resolve()]
        return None

    def _check_conditions(
        self, spec: RunbookSpec, context: dict[str, Any]
    ) -> tuple[bool, str | None]:
        trig = context.get("trigger") or {}
        for cond in spec.conditions:
            if "severity_in" in cond:
                allowed = [str(s).lower() for s in cond["severity_in"]]
                sev = str(trig.get("severity") or "").lower()
                if sev and sev not in allowed:
                    return False, f"Severity '{sev}' not in {allowed}"
            if "process_not_in" in cond:
                disallowed = {str(p).lower() for p in cond["process_not_in"]}
                pname = str(trig.get("process_name") or "").lower()
                if pname and pname in disallowed:
                    return False, f"Process '{pname}' excluded by condition"
            if "process_age_minutes_gt" in cond and trig.get("pid") is not None:
                min_age = float(cond["process_age_minutes_gt"])
                try:
                    ct = psutil.Process(int(trig["pid"])).create_time()
                    age_min = (time.time() - ct) / 60.0
                    if age_min <= min_age:
                        return False, f"Process age {age_min:.1f}m <= {min_age:.1f}m"
                except (psutil.NoSuchProcess, psutil.AccessDenied, ValueError):
                    pass
        return True, None

    def plan_runbook(
        self,
        spec: RunbookSpec,
        context: dict[str, Any] | None = None,
        confirm_kill: bool = False,
    ) -> list[ActionPlan]:
        """Produce side-effect-free ActionPlans for every step in spec."""
        ctx = context or {}
        plans: list[ActionPlan] = []
        for step_dict in spec.actions:
            action_name, raw_params = next(iter(step_dict.items()))
            try:
                rendered = render_params(
                    raw_params,
                    ctx,
                    allowed_roots=self._allowed_roots_for_action(action_name),
                )
            except RunbookValidationError as exc:
                plans.append(
                    ActionPlan(
                        action=action_name,
                        params=raw_params,
                        summary=f"Refused {action_name}: {exc}",
                        will_execute=False,
                        status="refused",
                        reason=str(exc),
                    )
                )
                continue
            plans.append(
                plan_action(
                    action_name,
                    rendered,
                    self.config,
                    context=ctx,
                    confirm_kill=confirm_kill,
                )
            )
        return plans

    def run_sync(
        self,
        spec: RunbookSpec,
        *,
        execute: bool = False,
        mode_override: RunbookMode | None = None,
        incident_id: str | None = None,
        context: dict[str, Any] | None = None,
        confirm_kill: bool = False,
    ) -> RunbookRunReport:
        """Plan or execute a runbook synchronously (runs inside worker thread when async)."""
        lock = self._lock_for(spec.name)
        if not lock.acquire(blocking=False):
            return RunbookRunReport(
                plan_id=uuid.uuid4().hex[:10],
                runbook=spec.name,
                mode="skipped",
                executed=False,
                skipped_reason=f"Runbook '{spec.name}' is already running",
            )
        try:
            return self._run_locked(
                spec,
                execute=execute,
                mode_override=mode_override,
                incident_id=incident_id,
                context=context or {},
                confirm_kill=confirm_kill,
            )
        finally:
            lock.release()

    def _run_locked(
        self,
        spec: RunbookSpec,
        *,
        execute: bool,
        mode_override: RunbookMode | None,
        incident_id: str | None,
        context: dict[str, Any],
        confirm_kill: bool,
    ) -> RunbookRunReport:
        now_wall = time.time()
        plan_id = uuid.uuid4().hex[:10]
        eff_mode: RunbookMode = mode_override or spec.mode

        if eff_mode == "off" and not execute:
            return RunbookRunReport(
                plan_id=plan_id,
                runbook=spec.name,
                mode="off",
                executed=False,
                skipped_reason=f"Runbook '{spec.name}' is disabled (mode=off)",
            )

        if is_healing_paused(self.config):
            reason = "Global healing is paused (kill switch active)"
            self._record_action(
                {
                    "id": uuid.uuid4().hex[:12],
                    "ts": now_wall,
                    "incident_id": incident_id,
                    "plan_id": plan_id,
                    "step": 0,
                    "runbook": spec.name,
                    "action": "runbook",
                    "mode": "auto" if execute else eff_mode,
                    "status": "skipped",
                    "duration_ms": 0,
                    "verified": None,
                    "detail": {"reason": reason},
                }
            )
            return RunbookRunReport(
                plan_id=plan_id,
                runbook=spec.name,
                mode="skipped",
                executed=False,
                skipped_reason=reason,
            )

        cond_ok, cond_reason = self._check_conditions(spec, context)
        if not cond_ok:
            self._record_action(
                {
                    "id": uuid.uuid4().hex[:12],
                    "ts": now_wall,
                    "incident_id": incident_id,
                    "plan_id": plan_id,
                    "step": 0,
                    "runbook": spec.name,
                    "action": "runbook",
                    "mode": eff_mode,
                    "status": "skipped",
                    "duration_ms": 0,
                    "verified": None,
                    "detail": {"reason": cond_reason},
                }
            )
            return RunbookRunReport(
                plan_id=plan_id,
                runbook=spec.name,
                mode=eff_mode,
                executed=False,
                skipped_reason=cond_reason,
            )

        want_execute = bool(execute or eff_mode == "auto")
        if want_execute and eff_mode == "auto":
            with SentinelStore(self.db_path) as store:
                rate_ok, rate_reason = check_rate_limits(
                    store,
                    spec.name,
                    cooldown_seconds=spec.safety.cooldown_seconds,
                    max_per_hour=spec.safety.max_per_hour,
                    now_ts=now_wall,
                )
            if not rate_ok:
                self._record_action(
                    {
                        "id": uuid.uuid4().hex[:12],
                        "ts": now_wall,
                        "incident_id": incident_id,
                        "plan_id": plan_id,
                        "step": 0,
                        "runbook": spec.name,
                        "action": "runbook",
                        "mode": "auto",
                        "status": "skipped",
                        "duration_ms": 0,
                        "verified": None,
                        "detail": {"reason": rate_reason},
                    }
                )
                self._emit_event(now_wall, "warning", rate_reason or "Rate limit exceeded", {"runbook": spec.name})
                return RunbookRunReport(
                    plan_id=plan_id,
                    runbook=spec.name,
                    mode="auto",
                    executed=False,
                    skipped_reason=rate_reason,
                )

        plans = self.plan_runbook(spec, context=context, confirm_kill=confirm_kill)

        # Shadow or dry-run: record exact plan without executing side effects
        if not want_execute:
            audit_mode = "shadow" if eff_mode == "shadow" else "dry_run"
            results: list[ActionResult] = []
            for idx, p in enumerate(plans, start=1):
                would_msg = f"would have done: {p.summary}"
                status = audit_mode if p.will_execute else p.status
                res = ActionResult(
                    action=p.action,
                    status=status,
                    summary=would_msg if p.will_execute else p.summary,
                    details=dict(p.details),
                    error=p.reason,
                )
                results.append(res)
                self._record_action(
                    {
                        "id": uuid.uuid4().hex[:12],
                        "ts": time.time(),
                        "incident_id": incident_id,
                        "plan_id": plan_id,
                        "step": idx,
                        "runbook": spec.name,
                        "action": p.action,
                        "mode": audit_mode,
                        "status": status,
                        "duration_ms": 0,
                        "verified": None,
                        "detail": {
                            "summary": res.summary,
                            "would_have_done": p.summary,
                            "reason": p.reason,
                            "details": p.details,
                        },
                    }
                )
            return RunbookRunReport(
                plan_id=plan_id,
                runbook=spec.name,
                mode=audit_mode,
                executed=False,
                plans=plans,
                results=results,
            )

        # Real execution
        pre_free = _disk_free_bytes("/")
        results = []
        for idx, p in enumerate(plans, start=1):
            res = execute_action(
                p,
                self.config,
                context=context,
                timeout_seconds=self.config.healing.step_timeout_seconds,
            )
            results.append(res)
            self._record_action(
                {
                    "id": uuid.uuid4().hex[:12],
                    "ts": time.time(),
                    "incident_id": incident_id,
                    "plan_id": plan_id,
                    "step": idx,
                    "runbook": spec.name,
                    "action": p.action,
                    "mode": "auto",
                    "status": res.status,
                    "duration_ms": res.duration_ms,
                    "verified": None,
                    "detail": {
                        "summary": res.summary,
                        "bytes_freed": res.bytes_freed,
                        "error": res.error,
                        "details": res.details,
                    },
                }
            )

        # Verification phase
        verifications: list[VerifyResult] = []
        all_verified = True
        if spec.verify:
            for v_step in spec.verify:
                v_name, v_raw = next(iter(v_step.items()))
                try:
                    v_params = render_params(v_raw, context)
                    vr = evaluate_verifier(v_name, v_params, results, pre_free, context)
                except RunbookValidationError as exc:
                    vr = VerifyResult(v_name, False, f"Verifier parameter error: {exc}")
                verifications.append(vr)
                if not vr.passed:
                    all_verified = False

        # Record verification outcome
        self._record_action(
            {
                "id": uuid.uuid4().hex[:12],
                "ts": time.time(),
                "incident_id": incident_id,
                "plan_id": plan_id,
                "step": len(plans) + 1,
                "runbook": spec.name,
                "action": "verify",
                "mode": "auto",
                "status": "verified" if all_verified else "verify_failed",
                "duration_ms": 0,
                "verified": all_verified,
                "detail": {
                    "checks": [
                        {"verifier": v.verifier, "passed": v.passed, "summary": v.summary}
                        for v in verifications
                    ]
                },
            }
        )

        tripped = False
        crit_inc_id: str | None = None
        if not all_verified:
            self._emit_event(
                time.time(),
                "warning",
                f"Runbook '{spec.name}' verification failed",
                {"runbook": spec.name, "plan_id": plan_id, "incident_id": incident_id},
            )
            with SentinelStore(self.db_path) as store:
                tripped, fail_count = should_trip_circuit_breaker(store, spec.name)
                if tripped:
                    self.registry.set_mode(spec.name, "shadow")
                    crit_inc_id = uuid.uuid4().hex[:8]
                    now_cb = time.time()
                    store.upsert_incident(
                        {
                            "id": crit_inc_id,
                            "rule": "runbook_failing",
                            "dedupe_key": spec.name,
                            "first_seen_at": now_cb,
                            "opened_at": now_cb,
                            "captured_at": now_cb,
                            "resolved_at": None,
                            "last_seen_at": now_cb,
                            "occurrences": 1,
                            "eval_count": fail_count,
                            "peak_value": float(fail_count),
                            "severity": "critical",
                            "status": "open",
                            "title": f"runbook failing: '{spec.name}' forced to shadow",
                            "trigger": {
                                "rule": "runbook_failing",
                                "runbook": spec.name,
                                "failures_in_hour": fail_count,
                                "plan_id": plan_id,
                            },
                            "resolved_reason": None,
                            "manual": False,
                            "bundle_path": None,
                        }
                    )
                    store.insert_event(
                        now_cb,
                        "heal",
                        "critical",
                        f"Circuit breaker tripped for '{spec.name}' ({fail_count} verify failures/hr); forced mode to shadow",
                        {"runbook": spec.name, "incident_id": crit_inc_id},
                    )

        return RunbookRunReport(
            plan_id=plan_id,
            runbook=spec.name,
            mode="auto",
            executed=True,
            plans=plans,
            results=results,
            verifications=verifications,
            verified=all_verified,
            circuit_breaker_tripped=tripped,
            critical_incident_id=crit_inc_id,
        )

    def submit_async(
        self,
        spec: RunbookSpec,
        *,
        incident_id: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> Future[RunbookRunReport] | None:
        """Submit a runbook execution onto the worker pool (never blocks scheduler)."""
        existing = self._inflight.get(spec.name)
        if existing is not None and not existing.done():
            return None
        fut = self._pool.submit(
            self.run_sync,
            spec,
            execute=(spec.mode == "auto"),
            incident_id=incident_id,
            context=context,
        )
        self._inflight[spec.name] = fut
        return fut

    def shutdown(self) -> None:
        """Shut down the healer worker thread pool."""
        self._pool.shutdown(wait=False, cancel_futures=True)
