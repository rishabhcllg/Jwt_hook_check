from __future__ import annotations

import sqlite3
import threading
from importlib import resources
from pathlib import Path

from ..paths import DB_PATH, ensure_dirs

_lock = threading.Lock()
_state: dict = {"conn": None, "path": None}


def _load_schema() -> str:
    return resources.files("jwt_auditor.storage").joinpath("schema.sql").read_text()


def _open(path: Path) -> sqlite3.Connection:
    ensure_dirs()
    conn = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript(_load_schema())
    return conn


def get_conn() -> sqlite3.Connection:
    with _lock:
        if _state["conn"] is None:
            _state["conn"] = _open(_state["path"] or DB_PATH)
        return _state["conn"]


def use_path(path: Path) -> None:
    with _lock:
        if _state["conn"] is not None:
            _state["conn"].close()
        _state["conn"] = None
        _state["path"] = Path(path)


def close() -> None:
    with _lock:
        if _state["conn"] is not None:
            _state["conn"].close()
        _state["conn"] = None
