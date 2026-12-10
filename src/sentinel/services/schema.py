"""Pydantic schema and YAML loader for Sentinel project service definitions."""

from __future__ import annotations

import shlex
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator


class ServiceConfigError(ValueError):
    """Raised when a service project YAML fails validation."""


class HealthCheckSpec(BaseModel):
    """Health check configuration for a service."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["tcp", "http", "process", "command"]
    host: str = Field(default="127.0.0.1")
    port: int | None = Field(default=None, ge=1, le=65535)
    url: str | None = None
    expect_status: int = Field(default=200, ge=100, le=599)
    name: str | None = None
    pidfile: str | None = None
    command: list[str] | str | None = None
    timeout: float = Field(default=2.0, gt=0.05)

    @field_validator("command", mode="before")
    @classmethod
    def _parse_command(cls, value: object) -> object:
        if isinstance(value, str):
            return shlex.split(value)
        return value

    @model_validator(mode="after")
    def _check_required_fields(self) -> HealthCheckSpec:
        if self.type == "tcp" and self.port is None:
            raise ValueError("tcp health check requires 'port'")
        if self.type == "http" and not self.url:
            raise ValueError("http health check requires 'url'")
        if self.type == "process" and not (self.name or self.pidfile):
            raise ValueError("process health check requires 'name' or 'pidfile'")
        if self.type == "command" and not self.command:
            raise ValueError("command health check requires 'command'")
        return self


class RestartPolicySpec(BaseModel):
    """Restart policy and backoff configuration."""

    model_config = ConfigDict(extra="forbid")

    policy: Literal["on_failure", "never", "always"] = Field(default="on_failure")
    max_retries: int = Field(default=3, ge=0)
    backoff_seconds: list[float] = Field(default_factory=lambda: [2.0, 5.0, 15.0])


class ServiceSpec(BaseModel):
    """Validated service definition inside a project YAML."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, pattern=r"^[a-zA-Z0-9._-]+$")
    start: list[str] | None = None
    stop: list[str] | None = None
    cwd: str | None = None
    env: dict[str, str] = Field(default_factory=dict)
    depends_on: list[str] = Field(default_factory=list)
    health: HealthCheckSpec
    restart: RestartPolicySpec = Field(default_factory=RestartPolicySpec)
    startup_grace_seconds: float = Field(default=20.0, gt=0.1)
    log_file: str | None = None
    managed: bool = Field(default=True)
    project: str = Field(default="", exclude=True)

    @field_validator("start", "stop", mode="before")
    @classmethod
    def _parse_cmd(cls, value: object) -> object:
        if value is None:
            return None
        if isinstance(value, str):
            parts = shlex.split(value)
            if not parts:
                raise ValueError("Command string cannot be empty")
            return parts
        if isinstance(value, list):
            if not value:
                raise ValueError("Command list cannot be empty")
            return [str(x) for x in value]
        raise ValueError("Command must be a string or list of strings")

    @model_validator(mode="after")
    def _check_managed_start(self) -> ServiceSpec:
        if self.managed and not self.start:
            raise ValueError(f"Managed service '{self.name}' requires a 'start' command")
        return self


class ProjectSpec(BaseModel):
    """Top-level project YAML in config/services/<project>.yaml."""

    model_config = ConfigDict(extra="forbid")

    project: str = Field(min_length=1, pattern=r"^[a-zA-Z0-9._-]+$")
    services: list[ServiceSpec] = Field(min_length=1)
    source_path: str | None = Field(default=None, exclude=True)

    @model_validator(mode="after")
    def _populate_project_and_check_unique(self) -> ProjectSpec:
        seen: set[str] = set()
        for svc in self.services:
            if svc.name in seen:
                raise ValueError(f"Duplicate service name '{svc.name}' in project '{self.project}'")
            seen.add(svc.name)
            svc.project = self.project
        return self


def load_project_file(path: Path) -> ProjectSpec:
    """Load and validate a single project YAML file (including dependency graph)."""
    from sentinel.services.graph import ServiceGraphError, topological_start_order

    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ServiceConfigError(f"Cannot read service project {path}: {exc}") from exc
    try:
        data: Any = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise ServiceConfigError(f"Invalid YAML in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ServiceConfigError(f"Project file {path} must be a YAML mapping")
    try:
        spec = ProjectSpec.model_validate(data)
    except ValidationError as exc:
        raise ServiceConfigError(f"Invalid service schema in {path}: {exc}") from exc
    try:
        topological_start_order(spec.services)
    except ServiceGraphError as exc:
        raise ServiceConfigError(f"Invalid dependency graph in {path}: {exc}") from exc
    spec.source_path = str(path)
    return spec


def load_services_dir(services_dir: Path) -> tuple[dict[str, ProjectSpec], list[str]]:
    """Load all *.yaml project files in services_dir, returning (projects_map, errors)."""
    projects: dict[str, ProjectSpec] = {}
    errors: list[str] = []
    if not services_dir.exists():
        return projects, errors
    seen_services: set[str] = set()
    for path in sorted(services_dir.glob("*.yaml")):
        try:
            proj = load_project_file(path)
            if proj.project in projects:
                errors.append(f"Duplicate project '{proj.project}' in {path}")
                continue
            dup = [s.name for s in proj.services if s.name in seen_services]
            if dup:
                errors.append(f"Duplicate service name(s) {dup} in {path}")
                continue
            for s in proj.services:
                seen_services.add(s.name)
            projects[proj.project] = proj
        except ServiceConfigError as exc:
            errors.append(str(exc))
    return projects, errors
