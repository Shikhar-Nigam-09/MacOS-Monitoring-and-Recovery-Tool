"""NumPy/Pandas statistical baseline engine with MAD z-scores, contamination protection, and backfill."""

from __future__ import annotations

import datetime
import json
import time
import zlib
from collections import deque
from dataclasses import dataclass, field
from typing import Any

import numpy as np
import pandas as pd

from sentinel.detect.engine import RuleSignal
from sentinel.detect.rules import Evaluation, Severity
from sentinel.store.db import SentinelStore


@dataclass(frozen=True)
class MetricSpec:
    """Configuration for a single baselined system metric."""

    name: str
    db_metric: str
    mad_floor: float
    abs_delta_min: float
    is_rate: bool = False
    unit: str = ""


BASELINED_METRICS: tuple[MetricSpec, ...] = (
    MetricSpec("cpu_percent_total", "cpu.total_percent", mad_floor=2.0, abs_delta_min=20.0, unit="%"),
    MetricSpec("load_avg_1m", "cpu.load_1m", mad_floor=0.25, abs_delta_min=1.5, unit=""),
    MetricSpec(
        "swap_out_rate_bps",
        "swap.swapouts_bytes",
        mad_floor=500_000.0,
        abs_delta_min=5_000_000.0,
        is_rate=True,
        unit="B/s",
    ),
    MetricSpec(
        "swap_in_rate_bps",
        "swap.swapins_bytes",
        mad_floor=500_000.0,
        abs_delta_min=5_000_000.0,
        is_rate=True,
        unit="B/s",
    ),
    MetricSpec("net_gateway_rtt_ms", "net.gateway.avg_rtt_ms", mad_floor=2.0, abs_delta_min=50.0, unit="ms"),
    MetricSpec("net_upstream_rtt_ms", "net.upstream.avg_rtt_ms", mad_floor=3.0, abs_delta_min=50.0, unit="ms"),
    MetricSpec("net_dns_ms", "net.dns.duration_ms", mad_floor=5.0, abs_delta_min=50.0, unit="ms"),
)

METRIC_SPEC_MAP: dict[str, MetricSpec] = {m.name: m for m in BASELINED_METRICS}


def bucket_for_ts(ts: float, tz: datetime.tzinfo | None = None) -> str:
    """Return local (weekday|weekend)-HH bucket name for a Unix timestamp."""
    dt = datetime.datetime.fromtimestamp(ts, tz=tz)
    kind = "weekday" if dt.weekday() < 5 else "weekend"
    return f"{kind}-{dt.hour:02d}"


@dataclass
class BucketStats:
    """Bounded recent-values store and cached median/MAD statistics for one bucket."""

    values: deque[float]
    median: float = 0.0
    mad: float = 0.0
    n: int = 0
    updated_at: float = 0.0
    dirty: bool = True

    def add(self, value: float, now_ts: float) -> None:
        self.values.append(float(value))
        self.n = len(self.values)
        self.dirty = True
        self.updated_at = now_ts

    def ensure_stats(self, now_ts: float, recompute_interval_s: float) -> tuple[float, float, int]:
        if self.n == 0:
            return 0.0, 0.0, 0
        if self.dirty and (
            self.updated_at == 0.0
            or (now_ts - self.updated_at) >= recompute_interval_s
            or self.median == 0.0
        ):
            self.recompute(now_ts)
        return self.median, self.mad, self.n

    def recompute(self, now_ts: float) -> None:
        if not self.values:
            self.median = 0.0
            self.mad = 0.0
            self.n = 0
            self.dirty = False
            self.updated_at = now_ts
            return
        arr = np.asarray(self.values, dtype=np.float64)
        med = float(np.median(arr))
        mad_raw = float(np.median(np.abs(arr - med)))
        self.median = med
        self.mad = 1.4826 * mad_raw
        self.n = len(arr)
        self.dirty = False
        self.updated_at = now_ts

    def percentiles(self) -> tuple[float, float]:
        if not self.values:
            return 0.0, 0.0
        arr = np.asarray(self.values, dtype=np.float64)
        return float(np.percentile(arr, 5)), float(np.percentile(arr, 95))


@dataclass
class _AnomalyEvalState:
    consecutive_triggered: int = 0
    consecutive_normal: int = 0
    active: bool = False
    paused_since: float | None = None
    first_seen_at: float | None = None
    history: deque[dict[str, Any]] = field(default_factory=lambda: deque(maxlen=60))


class BaselineEngine:
    """Learns per-metric, per-bucket robust baselines and detects upper-tail anomalies."""

    def __init__(
        self,
        unit_seconds: int = 30,
        eval_interval_seconds: int = 10,
        min_samples_bucket: int = 60,
        min_samples_global: int = 240,
        z_threshold: float = 3.5,
        consecutive_samples: int = 3,
        resolve_consecutive: int = 12,
        max_bucket_values: int = 2000,
        recompute_interval_seconds: int = 300,
        contamination_pause_max_seconds: int = 21600,
        tz: datetime.tzinfo | None = None,
    ) -> None:
        self.unit_seconds = max(5, unit_seconds)
        self.eval_interval_seconds = max(1, eval_interval_seconds)
        self.min_samples_bucket = max(1, min_samples_bucket)
        self.min_samples_global = max(1, min_samples_global)
        self.z_threshold = z_threshold
        self.consecutive_samples = max(1, consecutive_samples)
        self.resolve_consecutive = max(1, resolve_consecutive)
        self.max_bucket_values = max(10, max_bucket_values)
        self.recompute_interval_seconds = max(1, recompute_interval_seconds)
        self.contamination_pause_max_seconds = max(60, contamination_pause_max_seconds)
        self.tz = tz

        self._buckets: dict[tuple[str, str], BucketStats] = {}
        self._eval_states: dict[str, _AnomalyEvalState] = {
            m.name: _AnomalyEvalState() for m in BASELINED_METRICS
        }
        # Current non-overlapping unit accumulator: metric -> (unit_id, list[float])
        self._unit_acc: dict[str, tuple[int, list[float]]] = {}
        self._prev_counters: dict[str, tuple[float, int]] = {}
        self._last_eval_ts: float = 0.0

    def _get_bucket(self, metric: str, bucket: str) -> BucketStats:
        key = (metric, bucket)
        bs = self._buckets.get(key)
        if bs is None:
            bs = BucketStats(values=deque(maxlen=self.max_bucket_values))
            self._buckets[key] = bs
        return bs

    def _extract_snapshot_values(self, snapshot: dict[str, Any]) -> dict[str, float]:
        ts = float(snapshot.get("ts") or time.time())
        results = snapshot.get("results") or {}
        out: dict[str, float] = {}

        cm = results.get("cpu_mem") or {}
        if cm.get("ok"):
            d = cm.get("data") or {}
            if d.get("cpu_percent_total") is not None:
                out["cpu_percent_total"] = float(d["cpu_percent_total"])
            load = d.get("load_avg") or {}
            if load.get("1m") is not None:
                out["load_avg_1m"] = float(load["1m"])
            sw = d.get("swap") or {}
            if not snapshot.get("sleep_gap"):
                for mname, field_key in (
                    ("swap_out_rate_bps", "swapouts_bytes"),
                    ("swap_in_rate_bps", "swapins_bytes"),
                ):
                    raw_val = sw.get(field_key)
                    if raw_val is not None:
                        cur = int(raw_val)
                        prev = self._prev_counters.get(mname)
                        self._prev_counters[mname] = (ts, cur)
                        if prev is not None:
                            dt = ts - prev[0]
                            if 0 < dt <= 60.0 and cur >= prev[1]:
                                out[mname] = (cur - prev[1]) / dt

        np_res = results.get("network_probe") or {}
        if np_res.get("ok"):
            nd = np_res.get("data") or {}
            for mname, seg_key, field_key in (
                ("net_gateway_rtt_ms", "gateway", "avg_rtt_ms"),
                ("net_upstream_rtt_ms", "upstream", "avg_rtt_ms"),
                ("net_dns_ms", "dns", "duration_ms"),
            ):
                val = (nd.get(seg_key) or {}).get(field_key)
                if val is not None:
                    out[mname] = float(val)

        return out

    def _winsorize(self, metric: str, bucket: str, value: float, now_ts: float) -> float:
        spec = METRIC_SPEC_MAP[metric]
        bs = self._buckets.get((metric, bucket))
        if bs is None or bs.n < 10:
            bs = self._buckets.get((metric, "global"))
        if bs is None or bs.n < 10:
            return value
        med, mad, _ = bs.ensure_stats(now_ts, self.recompute_interval_seconds)
        scale = max(mad, spec.mad_floor)
        lo = med - 5.0 * scale
        hi = med + 5.0 * scale
        return float(min(max(value, lo), hi))

    def _ingest_unit(self, metric: str, unit_ts: float, unit_mean: float) -> None:
        st = self._eval_states[metric]
        if st.active:
            if st.paused_since is None:
                st.paused_since = unit_ts
            if (unit_ts - st.paused_since) < self.contamination_pause_max_seconds:
                return
        else:
            st.paused_since = None

        bucket = bucket_for_ts(unit_ts, tz=self.tz)
        w_bucket = self._winsorize(metric, bucket, unit_mean, unit_ts)
        w_global = self._winsorize(metric, "global", unit_mean, unit_ts)
        self._get_bucket(metric, bucket).add(w_bucket, unit_ts)
        self._get_bucket(metric, "global").add(w_global, unit_ts)

    def ingest_snapshot(self, snapshot: dict[str, Any]) -> None:
        """Ingest one snapshot into non-overlapping 30s learning units."""
        ts = float(snapshot.get("ts") or time.time())
        unit_id = int(ts // self.unit_seconds)
        vals = self._extract_snapshot_values(snapshot)

        for metric, val in vals.items():
            acc = self._unit_acc.get(metric)
            if acc is None:
                self._unit_acc[metric] = (unit_id, [val])
            elif acc[0] == unit_id:
                acc[1].append(val)
            else:
                prev_id, prev_vals = acc
                prev_ts = (prev_id + 0.5) * self.unit_seconds
                self._ingest_unit(metric, prev_ts, float(np.mean(prev_vals)))
                self._unit_acc[metric] = (unit_id, [val])

    def flush_pending_units(self) -> None:
        """Flush any open 30s unit accumulators (useful at end of synthetic/backfill runs)."""
        for metric, (uid, vals) in list(self._unit_acc.items()):
            if vals:
                u_ts = (uid + 0.5) * self.unit_seconds
                self._ingest_unit(metric, u_ts, float(np.mean(vals)))
        self._unit_acc.clear()

    def select_reference(
        self, metric: str, ts: float
    ) -> tuple[str, float, float, int] | None:
        """Return (bucket_used, median, mad, n) or None if still warming up."""
        exact_name = bucket_for_ts(ts, tz=self.tz)
        exact = self._buckets.get((metric, exact_name))
        if exact is not None and exact.n >= self.min_samples_bucket:
            med, mad, n = exact.ensure_stats(ts, self.recompute_interval_seconds)
            return exact_name, med, mad, n

        glob = self._buckets.get((metric, "global"))
        if glob is not None and glob.n >= self.min_samples_global:
            med, mad, n = glob.ensure_stats(ts, self.recompute_interval_seconds)
            return "global", med, mad, n

        return None

    def score_value(self, metric: str, value: float, ts: float) -> dict[str, Any]:
        """Compute z-score and alert eligibility for a metric value at ts."""
        spec = METRIC_SPEC_MAP[metric]
        ref = self.select_reference(metric, ts)
        if ref is None:
            exact = self._buckets.get((metric, bucket_for_ts(ts, tz=self.tz)))
            glob = self._buckets.get((metric, "global"))
            return {
                "metric": metric,
                "value": round(value, 3),
                "status": "warming_up",
                "bucket_used": None,
                "bucket_n": exact.n if exact else 0,
                "global_n": glob.n if glob else 0,
                "needed_bucket": self.min_samples_bucket,
                "needed_global": self.min_samples_global,
                "z_score": None,
                "would_alert": False,
            }

        bucket_used, med, mad, n = ref
        scale = max(mad, spec.mad_floor)
        delta = value - med
        z = delta / scale
        would_alert = bool(z >= self.z_threshold and delta >= spec.abs_delta_min)
        return {
            "metric": metric,
            "value": round(value, 3),
            "status": "ready",
            "bucket_used": bucket_used,
            "median": round(med, 3),
            "mad": round(mad, 3),
            "scale": round(scale, 3),
            "n": n,
            "z_score": round(z, 2),
            "would_alert": would_alert,
        }

    def evaluate_rolling(
        self, snapshots: list[dict[str, Any]], now_wall: float
    ) -> list[RuleSignal]:
        """Evaluate rolling 30s means against learned baselines (every eval_interval_seconds)."""
        if (now_wall - self._last_eval_ts) < self.eval_interval_seconds:
            return []
        self._last_eval_ts = now_wall

        cutoff = now_wall - self.unit_seconds
        recent = [s for s in snapshots if float(s.get("ts") or 0.0) >= cutoff]
        if not recent:
            return []

        per_metric_vals: dict[str, list[float]] = {m.name: [] for m in BASELINED_METRICS}
        # Use non-mutating extraction for rolling means (rates use latest unit or simple delta)
        for snap in recent:
            results = snap.get("results") or {}
            cm = results.get("cpu_mem") or {}
            if cm.get("ok"):
                d = cm.get("data") or {}
                if d.get("cpu_percent_total") is not None:
                    per_metric_vals["cpu_percent_total"].append(float(d["cpu_percent_total"]))
                load = d.get("load_avg") or {}
                if load.get("1m") is not None:
                    per_metric_vals["load_avg_1m"].append(float(load["1m"]))
            np_res = results.get("network_probe") or {}
            if np_res.get("ok"):
                nd = np_res.get("data") or {}
                for mname, seg_key, field_key in (
                    ("net_gateway_rtt_ms", "gateway", "avg_rtt_ms"),
                    ("net_upstream_rtt_ms", "upstream", "avg_rtt_ms"),
                    ("net_dns_ms", "dns", "duration_ms"),
                ):
                    val = (nd.get(seg_key) or {}).get(field_key)
                    if val is not None:
                        per_metric_vals[mname].append(float(val))

        # For swap rates, include the current unit accumulator values if any
        for rate_m in ("swap_out_rate_bps", "swap_in_rate_bps"):
            acc = self._unit_acc.get(rate_m)
            if acc and acc[1]:
                per_metric_vals[rate_m].extend(acc[1])

        signals: list[RuleSignal] = []
        for spec in BASELINED_METRICS:
            vals = per_metric_vals.get(spec.name) or []
            if not vals:
                continue
            mean_val = float(np.mean(vals))
            scored = self.score_value(spec.name, mean_val, now_wall)
            if scored["status"] != "ready":
                continue

            st = self._eval_states[spec.name]
            triggered = bool(scored["would_alert"])
            z = float(scored["z_score"])
            sev: Severity = "critical" if (triggered and z >= 6.0) else ("warning" if triggered else "info")
            msg = (
                f"{spec.name} {scored['value']}{spec.unit} vs typical "
                f"{scored['median']}{spec.unit} for {scored['bucket_used']} "
                f"(MAD={scored['mad']}, z={z:.1f}, n={scored['n']})"
            )
            st.history.append(
                {
                    "ts": now_wall,
                    "triggered": triggered,
                    "severity": sev,
                    "value": scored["value"],
                    "message": msg,
                }
            )
            ev = Evaluation(
                rule="baseline_anomaly",
                triggered=triggered,
                severity=sev,
                value=float(scored["value"]),
                key=spec.name,
                message=msg,
                details=scored,
            )

            if triggered:
                if st.first_seen_at is None:
                    st.first_seen_at = now_wall
                st.consecutive_triggered += 1
                st.consecutive_normal = 0
                if st.consecutive_triggered >= self.consecutive_samples:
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
                    if st.consecutive_normal >= self.resolve_consecutive:
                        first_seen = st.first_seen_at or now_wall
                        st.active = False
                        st.consecutive_normal = 0
                        st.paused_since = None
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

    def save_to_store(self, store: SentinelStore, now_ts: float | None = None) -> int:
        """Persist all baseline buckets to SQLite."""
        now = now_ts if now_ts is not None else time.time()
        rows: list[tuple[str, str, float, float, int, float, bytes]] = []
        for (metric, bucket), bs in self._buckets.items():
            if bs.n == 0:
                continue
            bs.recompute(now)
            blob = zlib.compress(json.dumps(list(bs.values)).encode("utf-8"))
            rows.append((metric, bucket, bs.median, bs.mad, bs.n, bs.updated_at, blob))
        store.save_baselines(rows)
        return len(rows)

    def load_from_store(self, store: SentinelStore) -> int:
        """Load persisted baseline buckets from SQLite."""
        loaded = 0
        for row in store.load_baselines():
            metric = str(row["metric"])
            bucket = str(row["bucket"])
            if metric not in METRIC_SPEC_MAP:
                continue
            vals_list: list[float] = []
            blob = row.get("values_blob")
            if blob:
                try:
                    vals_list = [float(x) for x in json.loads(zlib.decompress(blob).decode("utf-8"))]
                except (zlib.error, json.JSONDecodeError, UnicodeDecodeError):
                    vals_list = []
            bs = BucketStats(
                values=deque(vals_list, maxlen=self.max_bucket_values),
                median=float(row["median"]),
                mad=float(row["mad"]),
                n=int(row["n"]),
                updated_at=float(row["updated_at"]),
                dirty=False,
            )
            self._buckets[(metric, bucket)] = bs
            loaded += 1
        return loaded

    def backfill_from_db(self, store: SentinelStore) -> int:
        """Rebuild baselines from existing SQLite metrics rows using Pandas."""
        db_names = [m.db_metric for m in BASELINED_METRICS]
        placeholders = ",".join("?" for _ in db_names)
        rows = store.conn.execute(
            f"SELECT ts, name, value FROM metrics WHERE name IN ({placeholders}) ORDER BY ts ASC",
            tuple(db_names),
        ).fetchall()
        if not rows:
            return 0

        df = pd.DataFrame([dict(r) for r in rows])
        self._buckets.clear()
        total_units = 0

        for spec in BASELINED_METRICS:
            sub = df[df["name"] == spec.db_metric].copy()
            if sub.empty:
                continue
            sub = sub.sort_values("ts")

            if spec.is_rate:
                sub["dt"] = sub["ts"].diff()
                sub["dv"] = sub["value"].diff()
                sub = sub[(sub["dt"] > 0) & (sub["dt"] <= 60.0) & (sub["dv"] >= 0)].copy()
                if sub.empty:
                    continue
                sub["val"] = sub["dv"] / sub["dt"]
            else:
                sub["val"] = sub["value"]

            sub["unit_id"] = (sub["ts"] // self.unit_seconds).astype("int64")
            grouped = sub.groupby("unit_id", as_index=False)["val"].mean()
            for _, g_row in grouped.iterrows():
                u_ts = (int(g_row["unit_id"]) + 0.5) * self.unit_seconds
                u_val = float(g_row["val"])
                bucket = bucket_for_ts(u_ts, tz=self.tz)
                self._get_bucket(spec.name, bucket).add(u_val, u_ts)
                self._get_bucket(spec.name, "global").add(u_val, u_ts)
                total_units += 1

        now = time.time()
        for bs in self._buckets.values():
            bs.recompute(now)
        self.save_to_store(store, now_ts=now)
        return total_units

    def get_status_summary(self, now_ts: float | None = None) -> dict[str, Any]:
        """Return per-metric warm-up/bucket summary and memory footprint estimate."""
        now = now_ts if now_ts is not None else time.time()
        cur_bucket = bucket_for_ts(now, tz=self.tz)
        metrics_info: dict[str, Any] = {}
        total_values = 0
        total_buckets = 0

        for spec in BASELINED_METRICS:
            b_keys = [b for (m, b) in self._buckets if m == spec.name and b != "global"]
            glob = self._buckets.get((spec.name, "global"))
            cur_bs = self._buckets.get((spec.name, cur_bucket))
            glob_n = glob.n if glob else 0
            cur_n = cur_bs.n if cur_bs else 0
            for (m, _b), bs in self._buckets.items():
                if m == spec.name:
                    total_buckets += 1
                    total_values += bs.n

            if cur_n >= self.min_samples_bucket:
                state_str = f"ready ({cur_bucket}: n={cur_n})"
            elif glob_n >= self.min_samples_global:
                state_str = f"ready (global: n={glob_n}, {cur_bucket}: {cur_n}/{self.min_samples_bucket})"
            else:
                state_str = (
                    f"warming up (global {glob_n}/{self.min_samples_global}, "
                    f"{cur_bucket} {cur_n}/{self.min_samples_bucket})"
                )

            metrics_info[spec.name] = {
                "buckets_populated": len(b_keys),
                "current_bucket": cur_bucket,
                "current_bucket_n": cur_n,
                "global_n": glob_n,
                "state": state_str,
            }

        return {
            "total_buckets": total_buckets,
            "total_values": total_values,
            "est_memory_bytes": total_values * 32,
            "metrics": metrics_info,
        }
