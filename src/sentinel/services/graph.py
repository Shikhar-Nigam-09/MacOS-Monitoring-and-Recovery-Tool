"""Dependency graph resolution and cycle detection for services."""

from __future__ import annotations

from collections import deque

from sentinel.services.schema import ServiceSpec


class ServiceGraphError(ValueError):
    """Raised on missing dependencies or dependency cycles."""


def topological_start_order(services: list[ServiceSpec]) -> list[ServiceSpec]:
    """Return services ordered so dependencies start before dependents; raises on cycles."""
    by_name = {s.name: s for s in services}
    in_degree: dict[str, int] = {s.name: 0 for s in services}
    dependents: dict[str, list[str]] = {s.name: [] for s in services}

    for svc in services:
        for dep in svc.depends_on:
            if dep == svc.name:
                raise ServiceGraphError(f"Service '{svc.name}' cannot depend on itself")
            if dep not in by_name:
                raise ServiceGraphError(
                    f"Service '{svc.name}' depends on unknown service '{dep}'"
                )
            dependents[dep].append(svc.name)
            in_degree[svc.name] += 1

    queue: deque[str] = deque(sorted(name for name, deg in in_degree.items() if deg == 0))
    order: list[ServiceSpec] = []

    while queue:
        cur = queue.popleft()
        order.append(by_name[cur])
        for nxt in sorted(dependents[cur]):
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                queue.append(nxt)

    if len(order) != len(services):
        remaining = sorted(name for name, deg in in_degree.items() if deg > 0)
        raise ServiceGraphError(f"Circular dependency detected among services: {remaining}")

    return order


def topological_stop_order(services: list[ServiceSpec]) -> list[ServiceSpec]:
    """Return services in reverse dependency order for clean shutdown."""
    return list(reversed(topological_start_order(services)))


def subgraph_for(services: list[ServiceSpec], target_name: str) -> list[ServiceSpec]:
    """Return target_name and all of its transitive dependencies in topological start order."""
    by_name = {s.name: s for s in services}
    if target_name not in by_name:
        raise ServiceGraphError(f"Unknown service '{target_name}'")
    needed: set[str] = set()
    stack = [target_name]
    while stack:
        cur = stack.pop()
        if cur in needed:
            continue
        needed.add(cur)
        for dep in by_name[cur].depends_on:
            stack.append(dep)
    return [s for s in topological_start_order(services) if s.name in needed]
