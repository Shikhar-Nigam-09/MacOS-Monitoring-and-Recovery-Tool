#!/usr/bin/env python3
"""Offline cProfile + TaskProfiler runner for Sentinel daemon in a temp directory."""

from __future__ import annotations

import argparse
import cProfile
import pstats
import shutil
import tempfile
import threading
import time
from pathlib import Path

from sentinel.config import SentinelConfig, load_config
from sentinel.daemon import SentinelDaemon
from sentinel.store.db import SentinelStore


def main() -> None:
    parser = argparse.ArgumentParser(description="Profile Sentinel daemon in an isolated temp dir.")
    parser.add_argument("--seconds", type=int, default=120, help="Profile duration in seconds.")
    args = parser.parse_args()

    tmp_dir = Path(tempfile.mkdtemp(prefix="sentinel-prof-"))
    data_dir = tmp_dir / "data"
    log_dir = tmp_dir / "logs"
    cfg_path = tmp_dir / "sentinel.yaml"

    base_cfg = load_config(Path("config/sentinel.yaml"))
    raw_yaml = Path("config/sentinel.yaml").read_text(encoding="utf-8")
    # Override data_dir and log_dir cleanly via SentinelConfig
    cfg_dict = base_cfg.model_dump()
    cfg_dict["data_dir"] = str(data_dir)
    cfg_dict["log_dir"] = str(log_dir)
    import yaml

    cfg_path.write_text(yaml.safe_dump(cfg_dict, sort_keys=False), encoding="utf-8")
    _ = raw_yaml

    cfg = SentinelConfig.model_validate(cfg_dict)
    daemon = SentinelDaemon(config=cfg, config_path=cfg_path)

    def _stopper() -> None:
        time.sleep(max(1, args.seconds))
        daemon.request_stop()

    t = threading.Thread(target=_stopper, daemon=True)
    t.start()

    prof = cProfile.Profile()
    prof.enable()
    try:
        daemon.run()
    finally:
        prof.disable()

    print("\n=== TASK PROFILER SUMMARY (from temp DB) ===")
    with SentinelStore(data_dir / "sentinel.db") as store:
        tasks = store.fetch_task_profile(hours=1.0)
    print(f"{'TASK':<28} {'COUNT':>7} {'CPU_MS':>10} {'WALL_MS':>10} {'MEAN_MS':>9} {'MAX_MS':>9}")
    for row in tasks:
        print(
            f"{row['task']:<28} {row['count']:>7} {row['total_cpu_ms']:>10.2f} "
            f"{row['total_wall_ms']:>10.2f} {row['mean_ms']:>9.2f} {row['max_ms']:>9.2f}"
        )

    print("\n=== cProfile TOP 25 BY CUMULATIVE TIME ===")
    pstats.Stats(prof).sort_stats(pstats.SortKey.CUMULATIVE).print_stats(25)

    print("\n=== cProfile TOP 25 BY TOTAL (SELF) TIME ===")
    pstats.Stats(prof).sort_stats(pstats.SortKey.TIME).print_stats(25)

    shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
