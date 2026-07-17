from __future__ import annotations

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from ..paths import REPORTS_DIR, ensure_dirs
from .routes import router


def create_app() -> FastAPI:
    ensure_dirs()
    app = FastAPI(
        title="JWT & API Security Auditor",
        version="0.1.0",
        description="Automated JWT and OWASP API Top 10 scanner.",
    )
    app.include_router(router)
    app.mount("/reports", StaticFiles(directory=str(REPORTS_DIR)), name="reports")
    return app


app = create_app()
