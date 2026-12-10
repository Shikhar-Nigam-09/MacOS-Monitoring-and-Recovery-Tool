"""Regression test for F4b: 500 API requests + SSE streams with space & non-ASCII data dir."""

from __future__ import annotations

import http.client
import os
import socket
import threading
import time
from pathlib import Path

import psutil

from sentinel.api.auth import ensure_api_token
from sentinel.config import SentinelConfig
from sentinel.daemon import SentinelDaemon


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_500_api_requests_and_sse_no_fd_or_rss_leak(tmp_path: Path) -> None:
    """500 API requests + 5 SSE open/close cycles on a space + non-ASCII data dir must not leak FDs or RSS."""
    api_port = _free_port()
    data_dir = tmp_path / "Sentinel Café Data"
    log_dir = tmp_path / "Sentinel Café Logs"
    data_dir.mkdir(parents=True)
    log_dir.mkdir(parents=True)
    cfg = SentinelConfig.model_validate(
        {
            "data_dir": str(data_dir),
            "log_dir": str(log_dir),
            "api": {"enabled": True, "host": "127.0.0.1", "port": api_port},
            "healing": {"runbooks_dir": str(tmp_path / "rb")},
            "services": {"services_dir": str(tmp_path / "svc")},
        }
    )
    daemon = SentinelDaemon(cfg, collectors_override=[])
    t = threading.Thread(target=daemon.run, daemon=True)
    t.start()
    try:
        for _ in range(40):
            try:
                c = http.client.HTTPConnection("127.0.0.1", api_port, timeout=1.0)
                c.request("GET", "/api/ping")
                if c.getresponse().status == 200:
                    c.close()
                    break
            except OSError:
                time.sleep(0.1)

        tok = ensure_api_token(data_dir)
        proc = psutil.Process(os.getpid())
        # Warm up 10 requests before measuring baseline FDs and RSS
        for _ in range(10):
            c = http.client.HTTPConnection("127.0.0.1", api_port, timeout=2.0)
            c.request("GET", "/api/incidents", headers={"X-Sentinel-Token": tok})
            r = c.getresponse()
            assert r.status == 200
            r.read()
            c.close()

        baseline_fds = proc.num_fds()
        baseline_rss_mb = proc.memory_info().rss / (1024 * 1024)

        endpoints = ("/api/status", "/api/incidents", "/api/services", "/api/metrics/latest")
        for i in range(500):
            ep = endpoints[i % len(endpoints)]
            c = http.client.HTTPConnection("127.0.0.1", api_port, timeout=2.0)
            c.request("GET", ep, headers={"X-Sentinel-Token": tok})
            r = c.getresponse()
            assert r.status == 200, f"{ep} returned {r.status}"
            r.read()
            c.close()

        for _ in range(5):
            c_sse = http.client.HTTPConnection("127.0.0.1", api_port, timeout=3.0)
            c_sse.request("GET", "/api/stream", headers={"X-Sentinel-Token": tok})
            r_sse = c_sse.getresponse()
            assert r_sse.status == 200
            line = r_sse.readline().decode("utf-8")
            assert "event: status" in line
            c_sse.close()

        time.sleep(0.2)
        end_fds = proc.num_fds()
        end_rss_mb = proc.memory_info().rss / (1024 * 1024)
        assert end_fds <= baseline_fds + 5, f"FD leak: baseline={baseline_fds}, end={end_fds}"
        assert (end_rss_mb - baseline_rss_mb) < 20.0, (
            f"RSS grew too much: {baseline_rss_mb:.1f}MB -> {end_rss_mb:.1f}MB"
        )
    finally:
        daemon.request_stop()
        t.join(timeout=5.0)
