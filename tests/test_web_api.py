from __future__ import annotations

import time

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

from jwt_auditor.storage import db as storage_db
from jwt_auditor.web.main import create_app


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setattr("jwt_auditor.paths.DB_PATH", tmp_path / "scans.db")
    monkeypatch.setattr("jwt_auditor.paths.DATA_DIR", tmp_path)
    monkeypatch.setattr("jwt_auditor.paths.PUBLIC_DIR", tmp_path / "public")
    monkeypatch.setattr("jwt_auditor.paths.REPORTS_DIR", tmp_path / "public" / "reports")
    storage_db.use_path(tmp_path / "scans.db")

    from jwt_auditor.llm.ollama_client import OllamaClient
    monkeypatch.setattr(OllamaClient, "is_available", lambda self: False)

    app = create_app()
    yield TestClient(app)
    storage_db.close()


def test_health_endpoint(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert "version" in body


def test_inspect_jwt_endpoint(client, hs256_token):
    r = client.post("/api/llm/inspect-jwt", json={"token": hs256_token})
    assert r.status_code == 200
    body = r.json()
    assert body["header"]["alg"] == "HS256"
    assert body["payload"]["sub"] == "user-1"


def test_inspect_jwt_rejects_malformed(client):
    r = client.post("/api/llm/inspect-jwt", json={"token": "garbage"})
    assert r.status_code == 400


def _wait_for_done(client, scan_id, tries=80):
    for _ in range(tries):
        r = client.get(f"/api/scans/{scan_id}")
        assert r.status_code == 200
        if r.json()["status"] in {"done", "error"}:
            return r.json()["status"]
        time.sleep(0.05)
    pytest.fail("Scan did not complete in time")


def test_scan_flow_end_to_end(client, hs256_token):
    with respx.mock(assert_all_called=False, base_url="http://api.test") as router:
        router.get(path="/me").mock(return_value=httpx.Response(
            200, json={"id": 1, "password_hash": "$2b$..."}
        ))
        router.route().mock(return_value=httpx.Response(404))

        r = client.post("/api/scan", json={
            "url": "http://api.test/me",
            "method": "GET",
            "token": hs256_token,
            "aggressive": True,
            "llm_enabled": False,
        })
        assert r.status_code == 200
        scan_id = r.json()["scan_id"]

        status = _wait_for_done(client, scan_id)
        assert status == "done"

        report_r = client.get(f"/api/scans/{scan_id}/report")
        assert report_r.status_code == 200
        data = report_r.json()
        titles = [f["title"] for f in data["findings"]]
        assert any("password_hash" in t for t in titles)

        html_r = client.get(f"/api/scans/{scan_id}/report.html")
        assert html_r.status_code == 200
        assert "password_hash" in html_r.text


def test_list_scans(client, hs256_token):
    with respx.mock(assert_all_called=False, base_url="http://api.test") as router:
        router.route().mock(return_value=httpx.Response(200, json={"ok": True}))

        r1 = client.post("/api/scan", json={
            "url": "http://api.test/a", "method": "GET", "token": hs256_token,
            "aggressive": False, "llm_enabled": False,
        })
        scan_a = r1.json()["scan_id"]
        _wait_for_done(client, scan_a)

        r2 = client.post("/api/scan", json={
            "url": "http://api.test/b", "method": "GET", "token": hs256_token,
            "aggressive": False, "llm_enabled": False,
        })
        scan_b = r2.json()["scan_id"]
        _wait_for_done(client, scan_b)

        listing = client.get("/api/scans").json()
        ids = [s["id"] for s in listing]
        assert scan_b in ids and scan_a in ids
        assert listing[0]["id"] == scan_b


def test_delete_scan(client, hs256_token):
    with respx.mock(assert_all_called=False, base_url="http://api.test") as router:
        router.route().mock(return_value=httpx.Response(200, json={"ok": True}))

        r = client.post("/api/scan", json={
            "url": "http://api.test/x", "method": "GET", "token": hs256_token,
            "aggressive": False, "llm_enabled": False,
        })
        scan_id = r.json()["scan_id"]
        _wait_for_done(client, scan_id)

        d = client.delete(f"/api/scans/{scan_id}")
        assert d.status_code == 200

        s = client.get(f"/api/scans/{scan_id}")
        assert s.status_code == 404


def test_scan_status_404(client):
    r = client.get("/api/scans/nonexistent-id")
    assert r.status_code == 404
    r2 = client.get("/api/scans/nonexistent-id/report")
    assert r2.status_code == 404
