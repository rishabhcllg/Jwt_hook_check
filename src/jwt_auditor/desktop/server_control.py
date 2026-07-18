from __future__ import annotations

import os
import signal
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from ..paths import PROJECT_ROOT


@dataclass(frozen=True)
class DemoApp:
    label: str
    slug: str
    port: int


DEMO_APPS: list[DemoApp] = [
    DemoApp("Vulnerable API",       "vulnerable_api",       5555),
    DemoApp("Vulnerable Bank",      "vulnerable_bank",      5556),
    DemoApp("Vulnerable Ecommerce", "vulnerable_ecommerce", 5557),
    DemoApp("Vulnerable Admin",     "vulnerable_admin",     5558),
    DemoApp("Secure API",           "secure_api",           5559),
]

_PIDS: dict[str, subprocess.Popen] = {}


def by_slug(slug: str) -> DemoApp | None:
    for app in DEMO_APPS:
        if app.slug == slug:
            return app
    return None


def is_running(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.3):
            return True
    except OSError:
        return False


def poll_all() -> dict[str, bool]:
    with ThreadPoolExecutor(max_workers=len(DEMO_APPS)) as pool:
        results = list(pool.map(lambda a: (a.slug, is_running(a.port)), DEMO_APPS))
    return dict(results)


def start(slug: str) -> tuple[bool, str]:
    app = by_slug(slug)
    if app is None:
        return False, f"unknown demo app: {slug}"
    if is_running(app.port):
        return True, "already running"

    app_py = PROJECT_ROOT / "examples" / app.slug / "app.py"
    if not app_py.exists():
        return False, f"missing {app_py}"

    log_dir = PROJECT_ROOT / "examples" / ".logs"
    log_dir.mkdir(exist_ok=True)
    log_path = log_dir / f"{app.slug}.log"
    log_fh = open(log_path, "ab", buffering=0)

    try:
        proc = subprocess.Popen(
            [sys.executable, str(app_py)],
            cwd=str(app_py.parent),
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    except Exception as exc:
        log_fh.close()
        return False, f"spawn failed: {exc}"

    _PIDS[slug] = proc
    return True, f"pid {proc.pid}"


def stop(slug: str) -> tuple[bool, str]:
    app = by_slug(slug)
    if app is None:
        return False, f"unknown demo app: {slug}"

    killed = False
    proc = _PIDS.pop(slug, None)
    if proc is not None and proc.poll() is None:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            killed = True
        except ProcessLookupError:
            pass
        except Exception:
            try:
                proc.terminate()
                killed = True
            except Exception:
                pass

    if not killed and is_running(app.port):
        try:
            out = subprocess.check_output(
                ["lsof", "-ti", f":{app.port}"], stderr=subprocess.DEVNULL, text=True
            ).strip()
            for pid_str in out.splitlines():
                try:
                    os.kill(int(pid_str), signal.SIGTERM)
                    killed = True
                except (ValueError, ProcessLookupError):
                    pass
        except subprocess.CalledProcessError:
            pass

    if killed or not is_running(app.port):
        return True, "stopped"
    return False, "still running"


def stop_all() -> None:
    for app in DEMO_APPS:
        try:
            stop(app.slug)
        except Exception:
            pass
