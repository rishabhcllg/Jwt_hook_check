from __future__ import annotations

from typing import Any

import httpx

from .. import daemon


class ApiClient:
    def __init__(self, base_url: str = daemon.DEFAULT_URL) -> None:
        self.base_url = base_url
        self._client = httpx.Client(base_url=base_url, timeout=30.0)

    def ensure_daemon(self) -> None:
        daemon.ensure_running(self.base_url)

    def health(self) -> dict[str, Any] | None:
        try:
            r = self._client.get("/api/health", timeout=1.5)
            return r.json() if r.status_code == 200 else None
        except Exception:
            return None

    def create_scan(self, payload: dict[str, Any]) -> str:
        r = self._client.post("/api/scan", json=payload)
        r.raise_for_status()
        return r.json()["scan_id"]

    def get_status(self, scan_id: str) -> dict[str, Any]:
        r = self._client.get(f"/api/scans/{scan_id}")
        r.raise_for_status()
        return r.json()

    def get_report(self, scan_id: str) -> dict[str, Any]:
        r = self._client.get(f"/api/scans/{scan_id}/report")
        r.raise_for_status()
        return r.json()

    def list_scans(self, limit: int = 100) -> list[dict[str, Any]]:
        r = self._client.get("/api/scans", params={"limit": limit})
        r.raise_for_status()
        return r.json()

    def delete_scan(self, scan_id: str) -> None:
        self._client.delete(f"/api/scans/{scan_id}")

    def inspect_jwt(self, token: str) -> dict[str, Any] | None:
        try:
            r = self._client.post("/api/llm/inspect-jwt", json={"token": token})
            return r.json() if r.status_code == 200 else None
        except Exception:
            return None
