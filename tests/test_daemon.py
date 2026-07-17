from __future__ import annotations

import socket
import time

import pytest

from jwt_auditor import daemon


@pytest.fixture(autouse=True)
def _tmp_paths(tmp_path, monkeypatch):
    monkeypatch.setattr("jwt_auditor.paths.DATA_DIR", tmp_path)
    monkeypatch.setattr("jwt_auditor.paths.PID_FILE", tmp_path / "auditor.pid")
    monkeypatch.setattr("jwt_auditor.paths.SERVER_LOG", tmp_path / "server.log")
    monkeypatch.setattr("jwt_auditor.paths.PUBLIC_DIR", tmp_path / "public")
    monkeypatch.setattr("jwt_auditor.paths.REPORTS_DIR", tmp_path / "public" / "reports")
    monkeypatch.setattr("jwt_auditor.paths.DB_PATH", tmp_path / "scans.db")
    monkeypatch.setattr(daemon, "PID_FILE", tmp_path / "auditor.pid")
    monkeypatch.setattr(daemon, "SERVER_LOG", tmp_path / "server.log")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_health_ok_false_when_nothing_listening():
    port = _free_port()
    assert daemon.health_ok(f"http://127.0.0.1:{port}", timeout=0.3) is False


def test_stop_returns_false_when_no_pid_file():
    assert daemon.stop() is False


def test_ensure_running_noop_when_already_healthy(monkeypatch):
    monkeypatch.setattr(daemon, "health_ok", lambda *a, **k: True)
    called = []
    monkeypatch.setattr(daemon, "spawn", lambda **k: called.append(1) or 0)
    daemon.ensure_running("http://127.0.0.1:1")
    assert called == []


def test_spawn_and_stop_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setenv("JWT_AUDITOR_DB", str(tmp_path / "scans.db"))
    port = _free_port()
    base = f"http://127.0.0.1:{port}"

    daemon.spawn(port=port)
    try:
        assert daemon.wait_for_ready(base, timeout=10.0), \
            f"daemon never became healthy on {base}"
        assert daemon.health_ok(base) is True
    finally:
        assert daemon.stop() is True
        for _ in range(20):
            if not daemon.health_ok(base, timeout=0.2):
                break
            time.sleep(0.1)
        assert daemon.health_ok(base, timeout=0.3) is False
