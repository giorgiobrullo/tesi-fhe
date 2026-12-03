"""Pool of varco-server workers owned by the session service, one per participant.

Each worker listens on its own loopback port and holds one evaluation key; it is
started on demand with server-controlled arguments and stopped on release. Only
workers launched here are managed: existing PIDs are never discovered, adopted or
signalled. Nothing is launched on import.
"""
from __future__ import annotations

import os
from pathlib import Path
import selectors
import socket
import subprocess
import threading
import time


class PoolUnavailable(RuntimeError):
    pass


class ManagedWorkerPool:
    def __init__(self, binary: Path, ports: list[int], *, threshold: int = 273,
                 startup_timeout: float = 8, run_dir: Path):
        self.binary = Path(binary).resolve()
        if not self.binary.is_file() or not os.access(self.binary, os.X_OK):
            raise ValueError("evaluator binary must be an executable local file")
        if not ports or len(set(ports)) != len(ports) or any(type(p) is not int or not 1024 <= p <= 65535 for p in ports):
            raise ValueError("configure distinct nonprivileged evaluator ports")
        if type(threshold) is not int or threshold != 273:
            raise ValueError("this real-face demo uses the pinned threshold 273")
        if not 0.1 <= startup_timeout <= 60:
            raise ValueError("invalid worker startup timeout")
        self.ports = tuple(ports)
        self.threshold = threshold
        self.startup_timeout = startup_timeout
        self.run_dir = Path(run_dir)
        self.run_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._workers: dict[int, subprocess.Popen] = {}
        self._lock = threading.RLock()
        self._closed = False

    @staticmethod
    def _port_free(port: int) -> bool:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            try:
                probe.bind(("127.0.0.1", port))
                return True
            except OSError:
                return False

    def _await_ready(self, child: subprocess.Popen, port: int) -> None:
        # The native banner is emitted only AFTER TcpListener::bind succeeds.
        # Reading /stato alone could accidentally probe an unrelated existing service.
        marker = f"in ascolto su 127.0.0.1:{port} |".encode()
        deadline = time.monotonic() + self.startup_timeout
        received = bytearray()
        with selectors.DefaultSelector() as selector:
            selector.register(child.stdout, selectors.EVENT_READ)
            while time.monotonic() < deadline:
                if child.poll() is not None:
                    raise PoolUnavailable("evaluator exited before binding its port")
                for key, _ in selector.select(min(0.2, max(0, deadline - time.monotonic()))):
                    chunk = os.read(key.fileobj.fileno(), 4096)
                    if not chunk:
                        raise PoolUnavailable("evaluator closed its startup stream")
                    received.extend(chunk)
                    if marker in received and child.poll() is None:
                        # Native stdout is not used for query data; keep draining it
                        # in a daemon to avoid a full pipe stalling the worker.
                        threading.Thread(target=self._drain, args=(child.stdout,), daemon=True).start()
                        return
                    if len(received) > 65536:
                        raise PoolUnavailable("invalid evaluator startup output")
        raise PoolUnavailable("evaluator startup timed out")

    @staticmethod
    def _drain(stream) -> None:
        try:
            while stream.read(8192):
                pass
        finally:
            stream.close()

    @staticmethod
    def _stop(child: subprocess.Popen) -> None:
        # Popen owns a still-unreaped child, so this never signals a PID taken
        # from a request or from outside this process.
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)
        else:
            child.wait(timeout=0)

    def allocate(self) -> int:
        with self._lock:
            if self._closed:
                raise PoolUnavailable("worker pool is closed")
            for port in self.ports:
                # A crashed allocated worker remains reserved. Its owner must
                # explicitly leave/reconnect, never silently inherit another key.
                if port in self._workers or not self._port_free(port):
                    continue
                env = os.environ.copy()
                env["RAYON_NUM_THREADS"] = "16"  # Pinned native runtime contract, not a tuning choice.
                child = subprocess.Popen(
                    [str(self.binary), "serve", str(port), "512", str(self.threshold)],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    cwd=self.run_dir, close_fds=True, env=env,
                )
                try:
                    self._await_ready(child, port)
                except BaseException:
                    self._stop(child)
                    if child.stdout is not None:
                        child.stdout.close()
                    raise
                self._workers[port] = child
                return port
            raise PoolUnavailable("no evaluator capacity available")

    def release(self, port: int) -> None:
        with self._lock:
            child = self._workers.pop(port, None)
            if child is not None:
                self._stop(child)

    def close(self) -> None:
        with self._lock:
            self._closed = True
            for port in list(self._workers):
                self.release(port)
