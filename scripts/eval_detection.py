"""Detection evaluation script: 24h false-positive rate (Gaussian & Student-t), step latency, warm-up fallback."""

from __future__ import annotations

from typing import Any

import numpy as np

from sentinel.detect.baseline import BaselineEngine


def _mad_scale(arr: np.ndarray, med: float) -> float:
    return max(1e-6, 1.4826 * float(np.median(np.abs(arr - med))))


def eval_false_positives(dist: str, seeds: range = range(1, 21)) -> dict[str, float]:
    """Simulate 24h stationary 10s samples (8640 points) after warm-up across 20 seeds."""
    fps: list[int] = []
    n_warmup = 300
    n_eval = 8640
    z_thresh = 3.5
    consec_k = 3
    resolve_m = 6

    for seed in seeds:
        rng = np.random.default_rng(seed)
        if dist == "gaussian":
            warmup = rng.normal(loc=20.0, scale=3.0, size=n_warmup)
            series = rng.normal(loc=20.0, scale=3.0, size=n_eval)
        elif dist == "student_t_df3":
            warmup = 20.0 + 3.0 * rng.standard_t(df=3, size=n_warmup)
            series = 20.0 + 3.0 * rng.standard_t(df=3, size=n_eval)
        else:
            raise ValueError(dist)

        med = float(np.median(warmup))
        scale = _mad_scale(warmup, med)

        consec_trig = 0
        consec_norm = 0
        active = False
        incidents = 0

        for x in series:
            z = abs(float(x) - med) / scale
            if z > z_thresh:
                consec_trig += 1
                consec_norm = 0
                if not active and consec_trig >= consec_k:
                    active = True
                    incidents += 1
            else:
                consec_trig = 0
                if active:
                    consec_norm += 1
                    if consec_norm >= resolve_m:
                        active = False
                        consec_norm = 0
        fps.append(incidents)

    arr = np.array(fps, dtype=float)
    return {
        "mean": round(float(np.mean(arr)), 3),
        "p95": round(float(np.percentile(arr, 95)), 3),
        "max": round(float(np.max(arr)), 3),
    }


def eval_step_latency(magnitudes_sigma: list[float], seeds: range = range(1, 21)) -> dict[str, dict[str, float]]:
    """Measure detection latency (in 10s ticks and seconds) for step changes of various magnitudes."""
    results: dict[str, dict[str, float]] = {}
    for mag in magnitudes_sigma:
        latencies_s: list[float] = []
        detected_count = 0
        for seed in seeds:
            rng = np.random.default_rng(seed)
            warmup = rng.normal(loc=20.0, scale=3.0, size=300)
            med = float(np.median(warmup))
            scale = _mad_scale(warmup, med)
            step_series = rng.normal(loc=20.0 + mag * 3.0, scale=3.0, size=30)
            consec = 0
            for idx, x in enumerate(step_series, start=1):
                z = abs(float(x) - med) / scale
                if z > 3.5:
                    consec += 1
                    if consec >= 3:
                        latencies_s.append(idx * 10.0)
                        detected_count += 1
                        break
                else:
                    consec = 0
        arr = np.array(latencies_s, dtype=float) if latencies_s else np.array([float("nan")])
        results[f"+{mag}sigma"] = {
            "detected_pct": round(100.0 * detected_count / len(list(seeds)), 1),
            "mean_s": round(float(np.nanmean(arr)), 1) if detected_count else -1.0,
            "max_s": round(float(np.nanmax(arr)), 1) if detected_count else -1.0,
        }
    return results


def eval_warmup_fallback() -> dict[str, Any]:
    """Compare BaselineEngine detection with global fallback (60 samples) vs cold bucket (0)."""
    rng = np.random.default_rng(42)
    eng = BaselineEngine(min_samples_bucket=200, min_samples_global=60, consecutive_samples=3)
    base_ts = 1733800000.0

    # Cold start (<60 samples): no baseline alerts
    cold_alerts = 0
    for i in range(10):
        snaps = [
            {
                "ts": base_ts + i * 10,
                "results": {"cpu_mem": {"ok": True, "data": {"cpu_percent_total": 99.0}}},
            }
        ]
        if eng.evaluate_rolling(snaps, base_ts + i * 10):
            cold_alerts += 1

    # Populate 65 global samples (still <200 bucket samples, >=60 global samples)
    g_bucket = eng._get_bucket("cpu_percent_total", "global")
    for _i in range(65):
        g_bucket.add(float(rng.normal(20.0, 2.0)), base_ts)

    fallback_latency_s: float | None = None
    for i in range(1, 10):
        now_t = base_ts + 1000 + i * 10
        snaps = [
            {
                "ts": now_t - (2 - j) * 5,
                "results": {"cpu_mem": {"ok": True, "data": {"cpu_percent_total": 85.0}}},
            }
            for j in range(3)
        ]
        sigs = eng.evaluate_rolling(snaps, now_t)
        if sigs:
            fallback_latency_s = i * 10.0
            break

    return {
        "cold_start_alerts": cold_alerts,
        "global_fallback_trigger_s": fallback_latency_s,
    }


def main() -> None:
    print("=== Detection Evaluation (seeds 1..20, 24h=8640 10s samples, z>3.5, k=3) ===")
    g_fp = eval_false_positives("gaussian")
    t_fp = eval_false_positives("student_t_df3")
    print(f"False positives / 24h (Gaussian)      : {g_fp}")
    print(f"False positives / 24h (Student-t df=3): {t_fp}")
    steps = eval_step_latency([2.0, 4.0, 6.0, 10.0])
    print(f"Step-change detection latency         : {steps}")
    wu = eval_warmup_fallback()
    print(f"Warm-up fallback effect               : {wu}")


if __name__ == "__main__":
    main()
