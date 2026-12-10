"""Background uvicorn server runner for the local FastAPI app."""

from __future__ import annotations

import logging
import threading
from pathlib import Path

import uvicorn

from sentinel.api.app import create_api_app
from sentinel.api.auth import ensure_api_token
from sentinel.api.queue import DaemonCommandQueue
from sentinel.config import SentinelConfig
from sentinel.profiler import TaskProfiler


class LocalApiServer:
    """Runs uvicorn in a background daemon thread bound to 127.0.0.1."""

    def __init__(
        self,
        config: SentinelConfig,
        db_path: Path,
        cmd_queue: DaemonCommandQueue,
        profiler: TaskProfiler | None = None,
    ) -> None:
        self.config = config
        self.db_path = db_path
        self.cmd_queue = cmd_queue
        self.token = ensure_api_token(config.resolved_data_dir)
        self.app = create_api_app(config, db_path, self.token, cmd_queue, profiler=profiler)
        self._server: uvicorn.Server | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        """Start uvicorn in a background thread."""
        if not self.config.api.enabled or self._thread is not None:
            return
        logging.getLogger("uvicorn.access").disabled = True
        uv_cfg = uvicorn.Config(
            self.app,
            host="127.0.0.1",
            port=self.config.api.port,
            log_level="warning",
            access_log=False,
        )
        self._server = uvicorn.Server(uv_cfg)

        def _run_safe() -> None:
            try:
                assert self._server is not None
                self._server.run()
            except (OSError, SystemExit):
                pass

        self._thread = threading.Thread(
            target=_run_safe,
            name="sentinel-api",
            daemon=True,
        )
        self._thread.start()

    def stop(self, timeout: float = 3.0) -> None:
        """Signal uvicorn to exit and join the thread."""
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self._thread = None
