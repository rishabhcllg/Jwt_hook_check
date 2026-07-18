"""A deliberately secure Flask API demo for comparison with the vulnerable targets.

The signing key is generated at process start so this server is only intended for
local demonstrations. Use the login endpoint to obtain fresh, short-lived tokens.
"""

from __future__ import annotations

import secrets
import time
from collections import defaultdict, deque
from functools import wraps

import jwt as pyjwt
from flask import Flask, jsonify, request
from werkzeug.serving import WSGIRequestHandler

ISSUER = "secure-api-demo"
AUDIENCE = "secure-api-client"
TOKEN_TTL_SECONDS = 900
LOGIN_WINDOW_SECONDS = 60
MAX_LOGIN_ATTEMPTS = 5
SIGNING_KEY = secrets.token_urlsafe(48)

USERS = {
    "user-1": {"id": "user-1", "email": "alice@example.test", "role": "user"},
    "user-2": {"id": "user-2", "email": "bob@example.test", "role": "user"},
    "admin": {"id": "admin", "email": "admin@example.test", "role": "admin"},
}
CREDS = {"user-1": "pass1", "user-2": "pass2", "admin": "adminpass"}
ORDERS = {
    "1": {"id": "1", "owner": "user-1", "total": 42.00, "item": "Book"},
    "2": {"id": "2", "owner": "user-2", "total": 199.99, "item": "Headphones"},
}
ACCOUNTS = {
    "1001": {"id": "1001", "owner": "user-1", "balance": 1200.00},
    "1002": {"id": "1002", "owner": "user-2", "balance": 42500.00},
}
AUDIT_LOG = [{"ts": "2026-07-01T10:00:00Z", "actor": "admin", "action": "demo_started"}]
_login_attempts: dict[str, deque[float]] = defaultdict(deque)

app = Flask(__name__)
app.config.update(JSON_SORT_KEYS=False, MAX_CONTENT_LENGTH=16 * 1024)


class SecureDemoRequestHandler(WSGIRequestHandler):
    """Avoid advertising a framework/version from the local development server."""

    server_version = "secure-api-demo"
    sys_version = ""


def _json_error(code: str, status: int):
    return jsonify({"error": code}), status


def _client_ip() -> str:
    # The example is bound to loopback; do not trust forwarded headers by default.
    return request.remote_addr or "unknown"


def _rate_limited() -> bool:
    now = time.monotonic()
    attempts = _login_attempts[_client_ip()]
    while attempts and now - attempts[0] >= LOGIN_WINDOW_SECONDS:
        attempts.popleft()
    if len(attempts) >= MAX_LOGIN_ATTEMPTS:
        return True
    attempts.append(now)
    return False


def _token_for(user: dict[str, str]) -> str:
    now = int(time.time())
    return pyjwt.encode(
        {
            "sub": user["id"],
            "role": user["role"],
            "iss": ISSUER,
            "aud": AUDIENCE,
            "iat": now,
            "nbf": now,
            "exp": now + TOKEN_TTL_SECONDS,
            "jti": secrets.token_urlsafe(16),
        },
        SIGNING_KEY,
        algorithm="HS256",
        headers={"typ": "JWT"},
    )


def _current_user() -> dict[str, str] | None:
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    try:
        claims = pyjwt.decode(
            auth.removeprefix("Bearer "),
            SIGNING_KEY,
            algorithms=["HS256"],
            issuer=ISSUER,
            audience=AUDIENCE,
            options={"require": ["sub", "iss", "aud", "exp", "iat", "nbf", "jti"]},
        )
    except pyjwt.PyJWTError:
        return None
    user = USERS.get(claims.get("sub"))
    if user is None or claims.get("role") != user["role"]:
        return None
    return user


def require_auth(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = _current_user()
        if user is None:
            return _json_error("unauthorized", 401)
        return view(user, *args, **kwargs)

    return wrapped


def require_admin(view):
    @wraps(view)
    @require_auth
    def wrapped(user, *args, **kwargs):
        if user["role"] != "admin":
            return _json_error("forbidden", 403)
        return view(user, *args, **kwargs)

    return wrapped


@app.after_request
def add_security_headers(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Access-Control-Allow-Origin"] = "http://localhost:3000"
    response.headers["Vary"] = "Origin"
    return response


@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.post("/login")
def login():
    if _rate_limited():
        return _json_error("too_many_requests", 429)
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or set(body) != {"username", "password"}:
        return _json_error("invalid_request", 400)
    username, password = body["username"], body["password"]
    if not isinstance(username, str) or not isinstance(password, str):
        return _json_error("invalid_request", 400)
    if not secrets.compare_digest(CREDS.get(username, ""), password):
        return _json_error("invalid_credentials", 401)
    user = USERS[username]
    return jsonify({"access_token": _token_for(user), "token_type": "Bearer", "expires_in": TOKEN_TTL_SECONDS})


@app.get("/me")
@require_auth
def me(user):
    return jsonify(user)


@app.get("/users/<user_id>")
@require_auth
def get_user(user, user_id):
    if user_id != user["id"] and user["role"] != "admin":
        return _json_error("forbidden", 403)
    target = USERS.get(user_id)
    if target is None:
        return _json_error("not_found", 404)
    return jsonify(target)


@app.get("/orders/<order_id>")
@require_auth
def get_order(user, order_id):
    order = ORDERS.get(order_id)
    if order is None or (order["owner"] != user["id"] and user["role"] != "admin"):
        return _json_error("not_found", 404)
    return jsonify({"id": order["id"], "total": order["total"], "item": order["item"]})


@app.post("/transfer")
@require_auth
def transfer(user):
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or set(body) != {"from", "to", "amount"}:
        return _json_error("invalid_request", 400)
    source, destination, amount = body["from"], body["to"], body["amount"]
    if not isinstance(source, str) or not isinstance(destination, str) or isinstance(amount, bool) or not isinstance(amount, (int, float)):
        return _json_error("invalid_request", 400)
    if amount <= 0 or amount > 10_000:
        return _json_error("invalid_amount", 400)
    sender, recipient = ACCOUNTS.get(source), ACCOUNTS.get(destination)
    if sender is None or recipient is None or sender["owner"] != user["id"]:
        return _json_error("not_found", 404)
    if sender["balance"] < amount:
        return _json_error("insufficient_funds", 400)
    sender["balance"] -= amount
    recipient["balance"] += amount
    return jsonify({"ok": True, "amount": amount, "remaining_balance": sender["balance"]})


@app.get("/admin/audit-log")
@require_admin
def audit_log(_user):
    return jsonify({"entries": AUDIT_LOG})


if __name__ == "__main__":
    print("Secure API demo on http://127.0.0.1:5559")
    print("Log in: curl -X POST http://127.0.0.1:5559/login -H 'Content-Type: application/json' -d '{\"username\":\"user-1\",\"password\":\"pass1\"}'")
    app.run(
        host="127.0.0.1",
        port=5559,
        debug=False,
        request_handler=SecureDemoRequestHandler,
    )
