"""Behaviour tests for the secure comparison API bundled under examples/."""

from __future__ import annotations

import importlib.util
from pathlib import Path


def _load_secure_app():
    app_path = Path(__file__).parents[1] / "examples" / "secure_api" / "app.py"
    spec = importlib.util.spec_from_file_location("secure_example", app_path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.app.config.update(TESTING=True)
    return module


def _login(client, username: str, password: str) -> str:
    response = client.post("/login", json={"username": username, "password": password})
    assert response.status_code == 200
    return response.get_json()["access_token"]


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_secure_api_enforces_jwt_and_object_authorization():
    module = _load_secure_app()
    client = module.app.test_client()
    alice = _login(client, "user-1", "pass1")

    assert client.get("/me", headers=_auth(alice)).get_json() == module.USERS["user-1"]
    assert client.get("/users/user-2", headers=_auth(alice)).status_code == 403
    assert client.get("/orders/2", headers=_auth(alice)).status_code == 404
    assert client.get("/admin/audit-log", headers=_auth(alice)).status_code == 403


def test_secure_api_rejects_unsafe_jwts_and_transfer_overposting():
    module = _load_secure_app()
    client = module.app.test_client()
    alice = _login(client, "user-1", "pass1")

    assert client.get("/me", headers={"Authorization": "Bearer header.payload."}).status_code == 401
    response = client.post(
        "/transfer",
        headers=_auth(alice),
        json={"from": "1001", "to": "1002", "amount": 10, "is_admin": True},
    )
    assert response.status_code == 400
