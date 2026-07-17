from __future__ import annotations

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = PROJECT_ROOT / "data"
PUBLIC_DIR = PROJECT_ROOT / "public"
REPORTS_DIR = PUBLIC_DIR / "reports"

DB_PATH = DATA_DIR / "scans.db"
PID_FILE = DATA_DIR / "auditor.pid"
SERVER_LOG = DATA_DIR / "server.log"


def ensure_dirs() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
