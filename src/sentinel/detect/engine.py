"""Rule evaluation engine with hysteresis (N consecutive open, M consecutive resolve)."""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Literal

from sentinel.detect.rules import Evaluation, Rule


@dataclass
class _RuleKeyState:
    consecutive_triggered: int = 0
    consecutive_normal: int = 0
    active: bool = False
    first_seen_at: float | None = None
    last_eval_ts: float = 0.0
    history: deque[dict[str, Any]] = field(default_factory=lambda: deque(maxlen=60))


@dataclass
class RuleSignal:
    """Actionable signal emitted by RuleEngine after hysteresis."""

    action: Literal["open_or_update", "resolve"]
    evaluation: Evaluation
    history: list[dict[str, Any]]
    first_seen_at: float


class RuleEngine:
    """Evaluates static rules on ring-buffer snapshots with hysteresis."""

    def __init__(
        self,
        rules: list[Rule],
        open_consecutive: int = 3,
        resolve_consecutive: int = 12,
    ) -> None:
        self.rules = rules
        self.open_consecutive = max(1, open_consecutive)
        self.resolve_consecutive = max(1, resolve_consecutive)
        self._states: dict[tuple[str, str], _RuleKeyState] = {}
        self._rule_ctx: dict[str, dict[str, Any]] = {r.name: {} for r in rules}

    def restore_active_state(
        self, rule: str, key: str, first_seen_at: float | None = None
    ) -> None:
        """Restore active state for an unresolved incident on daemon restart."""
        st = self._states.setdefault((rule, key), _RuleKeyState())
        st.active = True
        st.consecutive_triggered = self.open_consecutive
        st.consecutive_normal = 0
        if first_seen_at is not None:
            st.first_seen_at = first_seen_at

    def evaluate_snapshot(self, snapshot: dict[str, Any]) -> list[RuleSignal]:
        """Evaluate all rules on one snapshot and return hysteresis-filtered signals."""
        snap_ts = float(snapshot.get("ts") or time.time())
        signals: list[RuleSignal] = []

        for rule in self.rules:
            ctx = self._rule_ctx.setdefault(rule.name, {})
            ev = rule.evaluate(snapshot, ctx)
            if ev is None:
                continue

            key = (ev.rule, ev.key)
            st = self._states.setdefault(key, _RuleKeyState())
            st.last_eval_ts = snap_ts
            st.history.append(
                {
                    "ts": snap_ts,
                    "triggered": ev.triggered,
                    "severity": ev.severity,
                    "value": ev.value,
                    "message": ev.message,
                }
            )

            open_req = (
                rule.open_consecutive
                if rule.open_consecutive is not None
                else self.open_consecutive
            )
            resolve_req = (
                rule.resolve_consecutive
                if rule.resolve_consecutive is not None
                else self.resolve_consecutive
            )

            if ev.triggered:
                if st.first_seen_at is None:
                    st.first_seen_at = (
                        ev.raw_first_seen_at if ev.raw_first_seen_at is not None else snap_ts
                    )
                st.consecutive_triggered += 1
                st.consecutive_normal = 0
                if st.consecutive_triggered >= open_req:
                    st.active = True
                    signals.append(
                        RuleSignal(
                            action="open_or_update",
                            evaluation=ev,
                            history=list(st.history),
                            first_seen_at=st.first_seen_at,
                        )
                    )
            else:
                st.consecutive_triggered = 0
                if st.active:
                    st.consecutive_normal += 1
                    if st.consecutive_normal >= resolve_req:
                        first_seen = st.first_seen_at or snap_ts
                        st.active = False
                        st.consecutive_normal = 0
                        st.first_seen_at = None
                        signals.append(
                            RuleSignal(
                                action="resolve",
                                evaluation=ev,
                                history=list(st.history),
                                first_seen_at=first_seen,
                            )
                        )
                else:
                    st.first_seen_at = None

        return signals
