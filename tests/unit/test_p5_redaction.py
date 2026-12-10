"""Step 0c: Verify every collector's output is redacted at ingestion into RingBuffer."""

from __future__ import annotations

import gzip
import json
from pathlib import Path

from sentinel.store.ring_buffer import RingBuffer


def test_all_collectors_redacted_at_ring_buffer_ingestion(tmp_path: Path) -> None:
    """Secrets planted in any collector's output must be redacted at append(), before flush(redact=False)."""
    secrets = [
        "pw_cpu_mem_secret_111",
        "tok_proc_secret_222",
        "bearer_disk_secret_333",
        "raw_auth_net_secret_444",
        "apikey_ports_secret_555",
        "pw_docker_secret_666",
        "tok_journal_secret_777",
        "secret_battery_888",
    ]
    snap = {
        "ts": 1733800000.0,
        "results": {
            "cpu_mem": {
                "name": "cpu_mem",
                "ok": True,
                "data": {"note": f"--password={secrets[0]}"},
            },
            "processes": {
                "name": "processes",
                "ok": True,
                "data": {
                    "top_cpu": [
                        {
                            "pid": 123,
                            "name": "worker",
                            "cmdline": f"python worker.py TOKEN={secrets[1]}",
                        }
                    ]
                },
            },
            "disk": {
                "name": "disk",
                "ok": True,
                "data": {"mounts": [{"mountpoint": "/", "note": f"Authorization: Bearer {secrets[2]}"}]},
            },
            "network_probe": {
                "name": "network_probe",
                "ok": True,
                "data": {"http_note": f"Authorization: {secrets[3]}"},
            },
            "ports": {
                "name": "ports",
                "ok": True,
                "data": {"listening": [{"port": 3000, "proc": "node", "env": f"API_KEY={secrets[4]}"}]},
            },
            "docker": {
                "name": "docker",
                "ok": True,
                "data": {"containers": [{"name": "api", "cmd": f"--password {secrets[5]}"}]},
            },
            "journal_tail": {
                "name": "journal_tail",
                "ok": True,
                "data": {"lines": [f"2026-12-10 err TOKEN={secrets[6]}"]},
            },
            "battery_temp": {
                "name": "battery_temp",
                "ok": True,
                "data": {"error_msg": f"SECRET_KEY={secrets[7]}"},
            },
        },
    }

    rb = RingBuffer(window_seconds=300, max_entries=10)
    rb.append(snap)

    buf_path = tmp_path / "buffer.snapshot.json.gz"
    rb.flush_to_file(buf_path, redact=False)

    with gzip.open(buf_path, "rb") as gz:
        raw_text = gz.read().decode("utf-8")

    payload = json.loads(raw_text)
    assert len(payload["snapshots"]) == 1
    for secret in secrets:
        assert secret not in raw_text, f"Secret leaked into flushed buffer: {secret}"
    assert raw_text.count("***REDACTED***") >= len(secrets)
