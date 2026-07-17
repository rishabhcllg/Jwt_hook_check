from __future__ import annotations

import os
import signal
import subprocess
import sys
import time

import httpx

from .paths import PID_FILE, SERVER_LOG, ensure_dirs

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
DEFAULT_URL = f"http://{DEFAULT_HOST}:{DEFAULT_PORT}"


def health_ok(base_url: str = DEFAULT_URL, timeout: float = 1.0) -> bool:
    try:
        r = httpx.get(f"{base_url}/api/health", timeout=timeout)
    except Exception:
        return False
    if r.status_code != 200:
        return False
    try:
        return bool(r.json().get("ok"))
    except Exception:
        return False


def spawn(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT) -> int:
    ensure_dirs()
    log = open(SERVER_LOG, "ab")
    proc = subprocess.Popen(
        [
            sys.executable, "-m", "uvicorn",
            "jwt_auditor.web.main:app",
            "--host", host,
            "--port", str(port),
            "--log-level", "warning",
        ],
        stdout=log,
        stderr=log,
        stdin=subprocess.DEVNULL,
        start_new_session=True,
    )
    PID_FILE.write_text(str(proc.pid))
    return proc.pid


def wait_for_ready(base_url: str = DEFAULT_URL, timeout: float = 8.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if health_ok(base_url, timeout=0.5):
            return True
        time.sleep(0.15)
    return False


def ensure_running(
    base_url: str = DEFAULT_URL,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
) -> None:
    if health_ok(base_url):
        return
    spawn(host=host, port=port)
    if not wait_for_ready(base_url):
        raise RuntimeError(
            f"Daemon did not become healthy on {base_url} within timeout. "
            f"See {SERVER_LOG} for details."
        )


def stop() -> bool:
    if not PID_FILE.exists():
        return False
    try:
        pid = int(PID_FILE.read_text().strip())
    except ValueError:
        PID_FILE.unlink(missing_ok=True)
        return False
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        PID_FILE.unlink(missing_ok=True)
        return False
    PID_FILE.unlink(missing_ok=True)
    return True


def is_running() -> bool:
    return health_ok()
