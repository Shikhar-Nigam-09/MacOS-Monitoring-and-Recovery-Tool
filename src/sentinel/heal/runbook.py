"""Runbook YAML schema, safe template substitution, and reloadable registry."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

RunbookMode = Literal["off", "shadow", "auto"]
TriggerType = Literal["rule", "anomaly", "service_down", "manual"]

ALLOWED_ACTIONS: frozenset[str] = frozenset(
    {
        "kill_process",
        "renice_process",
        "restart_launchd_service",
        "docker_restart",
        "docker_prune",
        "tool_cleanup",
        "clear_cache_dir",
        "run_script",
        "notify",
        "analysis",
    }
)

ALLOWED_VERIFIERS: frozenset[str] = frozenset(
    {
        "port_free",
        "process_gone",
        "bytes_freed",
        "pressure_level",
        "free_space_increased",
    }
)

_TEMPLATE_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_.]+)\s*\}\}")
_SHELL_META_RE = re.compile(r"[;&|`$\n\r<>]")


class RunbookValidationError(ValueError):
    """Raised when a runbook YAML or template parameter fails validation."""


class RunbookTrigger(BaseModel):
    """Runbook trigger specification."""

    model_config = ConfigDict(extra="forbid")

    type: TriggerType
    match: dict[str, Any] = Field(default_factory=dict)


class RunbookSafety(BaseModel):
    """Per-runbook safety limits."""

    model_config = ConfigDict(extra="forbid")

    cooldown_seconds: int = Field(default=300, ge=0)
    max_per_hour: int = Field(default=3, ge=1)
    require_confirmation: bool = Field(default=False)


class RunbookSpec(BaseModel):
    """Validated runbook definition."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    description: str = Field(default="")
    trigger: RunbookTrigger
    conditions: list[dict[str, Any]] = Field(default_factory=list)
    actions: list[dict[str, dict[str, Any]]] = Field(default_factory=list)
    verify: list[dict[str, dict[str, Any]]] = Field(default_factory=list)
    safety: RunbookSafety = Field(default_factory=RunbookSafety)
    mode: RunbookMode = Field(default="shadow")
    source_path: str | None = Field(default=None, exclude=True)

    @field_validator("mode", mode="before")
    @classmethod
    def _coerce_yaml_off(cls, value: object) -> object:
        # PyYAML 1.1 parses unquoted 'off' as bool False
        if value is False:
            return "off"
        return value

    @field_validator("actions")
    @classmethod
    def _validate_actions(cls, value: list[dict[str, dict[str, Any]]]) -> list[dict[str, dict[str, Any]]]:
        for idx, step in enumerate(value):
            if not isinstance(step, dict) or len(step) != 1:
                raise ValueError(f"Action step {idx} must be a single-key mapping")
            action_name, params = next(iter(step.items()))
            if action_name not in ALLOWED_ACTIONS:
                raise ValueError(
                    f"Action '{action_name}' at step {idx} is not in allowlist: {sorted(ALLOWED_ACTIONS)}"
                )
            if not isinstance(params, dict):
                raise ValueError(f"Action '{action_name}' params at step {idx} must be a mapping")
        return value

    @field_validator("verify")
    @classmethod
    def _validate_verify(cls, value: list[dict[str, dict[str, Any]]]) -> list[dict[str, dict[str, Any]]]:
        for idx, step in enumerate(value):
            if not isinstance(step, dict) or len(step) != 1:
                raise ValueError(f"Verify step {idx} must be a single-key mapping")
            v_name, params = next(iter(step.items()))
            if v_name not in ALLOWED_VERIFIERS:
                raise ValueError(
                    f"Verifier '{v_name}' at step {idx} is not in allowlist: {sorted(ALLOWED_VERIFIERS)}"
                )
            if not isinstance(params, dict):
                raise ValueError(f"Verifier '{v_name}' params at step {idx} must be a mapping")
        return value


def _lookup_context(dotted_key: str, context: dict[str, Any]) -> Any:
    """Resolve a dotted key like 'trigger.port' from context without eval."""
    cur: Any = context
    for part in dotted_key.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            raise RunbookValidationError(f"Missing template variable '{{{{{dotted_key}}}}}'")
    return cur


def validate_port_value(raw: Any) -> int:
    """Validate that a port value is an integer in 1..65535."""
    if isinstance(raw, bool):
        raise RunbookValidationError(f"Invalid port value: {raw!r}")
    if isinstance(raw, int):
        port = raw
    elif isinstance(raw, str) and raw.strip().isdigit():
        port = int(raw.strip())
    else:
        raise RunbookValidationError(f"Invalid port value (must be 1-65535): {raw!r}")
    if not (1 <= port <= 65535):
        raise RunbookValidationError(f"Port out of range (1-65535): {port}")
    return port


def validate_pid_value(raw: Any) -> int:
    """Validate that a PID value is a positive integer."""
    if isinstance(raw, bool):
        raise RunbookValidationError(f"Invalid pid value: {raw!r}")
    if isinstance(raw, int):
        pid = raw
    elif isinstance(raw, str) and raw.strip().isdigit():
        pid = int(raw.strip())
    else:
        raise RunbookValidationError(f"Invalid pid value (must be positive int): {raw!r}")
    if pid < 1:
        raise RunbookValidationError(f"PID must be >= 1: {pid}")
    return pid


def validate_path_in_roots(raw_path: str, allowed_roots: list[Path]) -> Path:
    """Resolve a path without following symlink escapes outside allowed_roots and reject '..'."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise RunbookValidationError("Path cannot be empty")
    if _SHELL_META_RE.search(raw_path):
        raise RunbookValidationError(f"Unsafe characters in path: {raw_path!r}")
    expanded = os.path.expanduser(raw_path)
    parts = Path(expanded).parts
    if ".." in parts:
        raise RunbookValidationError(f"Path traversal '..' is not allowed: {raw_path!r}")
    if not allowed_roots:
        raise RunbookValidationError("No allowlisted roots configured for path validation")

    resolved_roots = [r.expanduser().resolve() for r in allowed_roots]
    candidate = Path(expanded)
    if not candidate.is_absolute():
        # Relative paths are anchored against the first allowed root (e.g. scripts_dir)
        candidate = resolved_roots[0] / candidate

    # Check lexical/parent resolution first, then realpath to catch symlink escapes
    resolved = candidate.resolve()
    for root in resolved_roots:
        if resolved == root or root in resolved.parents:
            return resolved
    raise RunbookValidationError(
        f"Path {raw_path!r} (resolved: {resolved}) is outside allowlisted roots: "
        f"{[str(r) for r in resolved_roots]}"
    )


def _render_scalar(
    val: Any,
    key_hint: str,
    context: dict[str, Any],
    allowed_roots: list[Path] | None = None,
) -> Any:
    if isinstance(val, str):
        full_match = _TEMPLATE_RE.fullmatch(val.strip())
        if full_match:
            resolved_val: Any = _lookup_context(full_match.group(1), context)
        elif "{{" in val or "}}" in val:
            def _sub(match: re.Match[str]) -> str:
                v = _lookup_context(match.group(1), context)
                s = str(v)
                if _SHELL_META_RE.search(s):
                    raise RunbookValidationError(
                        f"Unsafe characters in template variable '{match.group(1)}': {s!r}"
                    )
                return s

            resolved_val = _TEMPLATE_RE.sub(_sub, val)
        else:
            resolved_val = val
    else:
        resolved_val = val

    if isinstance(resolved_val, str) and _SHELL_META_RE.search(resolved_val):
        raise RunbookValidationError(
            f"Unsafe characters in parameter '{key_hint}': {resolved_val!r}"
        )

    low_key = key_hint.lower()
    if low_key == "port":
        return validate_port_value(resolved_val)
    if low_key == "pid" and resolved_val not in ("port_owner", "top_rss", "target"):
        return validate_pid_value(resolved_val)
    if low_key in ("path", "dir", "root", "script"):
        if not isinstance(resolved_val, str):
            raise RunbookValidationError(f"Parameter '{key_hint}' must be a string path")
        if allowed_roots is not None:
            return str(validate_path_in_roots(resolved_val, allowed_roots))
    return resolved_val


def render_params(
    params: dict[str, Any],
    context: dict[str, Any],
    allowed_roots: list[Path] | None = None,
) -> dict[str, Any]:
    """Safely render and type-validate action/verify parameters against context."""
    out: dict[str, Any] = {}
    for k, v in params.items():
        if isinstance(v, list):
            item_hint = k[:-1] if k.endswith("s") else k
            out[k] = [
                _render_scalar(item, item_hint, context, allowed_roots=allowed_roots)
                for item in v
            ]
        elif isinstance(v, dict):
            out[k] = render_params(v, context, allowed_roots=allowed_roots)
        else:
            out[k] = _render_scalar(v, k, context, allowed_roots=allowed_roots)
    return out


def load_runbook_file(path: Path) -> RunbookSpec:
    """Load and validate a single runbook YAML file."""
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RunbookValidationError(f"Cannot read runbook {path}: {exc}") from exc
    try:
        data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise RunbookValidationError(f"Invalid YAML in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise RunbookValidationError(f"Runbook {path} must be a YAML mapping")
    try:
        spec = RunbookSpec.model_validate(data)
    except ValidationError as exc:
        raise RunbookValidationError(f"Invalid runbook schema in {path}: {exc}") from exc
    spec.source_path = str(path)
    return spec


def load_runbooks_dir(runbooks_dir: Path) -> tuple[dict[str, RunbookSpec], list[str]]:
    """Load all *.yaml runbooks in runbooks_dir, returning (valid_map, errors)."""
    valid: dict[str, RunbookSpec] = {}
    errors: list[str] = []
    if not runbooks_dir.exists():
        return valid, errors
    for path in sorted(runbooks_dir.glob("*.yaml")):
        try:
            spec = load_runbook_file(path)
            if spec.name in valid:
                errors.append(f"Duplicate runbook name '{spec.name}' in {path}")
                continue
            valid[spec.name] = spec
        except RunbookValidationError as exc:
            errors.append(str(exc))
    return valid, errors


class RunbookRegistry:
    """In-memory runbook registry that preserves the last good set on reload failure."""

    def __init__(
        self,
        runbooks_dir: Path,
        mode_overrides: dict[str, RunbookMode] | None = None,
    ) -> None:
        self.runbooks_dir = runbooks_dir
        self.mode_overrides: dict[str, RunbookMode] = dict(mode_overrides or {})
        self._runbooks: dict[str, RunbookSpec] = {}
        self.last_errors: list[str] = []
        self.reload()

    def reload(self, mode_overrides: dict[str, RunbookMode] | None = None) -> tuple[bool, list[str]]:
        """Reload runbooks from disk; keep last good set if any file is invalid."""
        if mode_overrides is not None:
            self.mode_overrides = dict(mode_overrides)
        loaded, errors = load_runbooks_dir(self.runbooks_dir)
        self.last_errors = errors
        if errors:
            return False, errors
        for name, spec in loaded.items():
            if name in self.mode_overrides:
                spec.mode = self.mode_overrides[name]
        self._runbooks = loaded
        return True, []

    def get(self, name: str) -> RunbookSpec | None:
        """Return a runbook by name."""
        return self._runbooks.get(name)

    def list_all(self) -> list[RunbookSpec]:
        """Return all loaded runbooks sorted by name."""
        return [self._runbooks[k] for k in sorted(self._runbooks)]

    def set_mode(self, name: str, mode: RunbookMode) -> RunbookSpec:
        """Update a runbook's mode in memory and persist to its YAML file if present."""
        spec = self._runbooks.get(name)
        if spec is None:
            raise RunbookValidationError(f"Unknown runbook: {name}")
        spec.mode = mode
        if spec.source_path:
            p = Path(spec.source_path)
            if p.exists():
                raw = yaml.safe_load(p.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    raw["mode"] = mode
                    p.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
        return spec

    def matching_for_rule(self, rule: str, severity: str, details: dict[str, Any] | None = None) -> list[RunbookSpec]:
        """Return active (non-off) runbooks matching a triggered rule and severity."""
        matches: list[RunbookSpec] = []
        det = details or {}
        for spec in self.list_all():
            if spec.mode == "off":
                continue
            if spec.trigger.type != "rule":
                continue
            m = spec.trigger.match
            if m.get("rule") != rule:
                continue
            sev_filter = m.get("severities") or m.get("severity")
            if isinstance(sev_filter, list) and severity not in sev_filter:
                continue
            if isinstance(sev_filter, str) and severity != sev_filter:
                continue
            port_filter = m.get("ports")
            if isinstance(port_filter, list) and "port" in det and det["port"] not in port_filter:
                continue
            matches.append(spec)
        return matches
