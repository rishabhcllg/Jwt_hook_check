from __future__ import annotations

import base64
import json
import time

import jwt as pyjwt
from flask import Flask, jsonify, request

WEAK_SECRET = "secret123"

USERS = {
    "user-1": {"id": "user-1", "email": "alice@example.test", "password_hash": "$2b$12$deadbeefdeadbeefdeadbeefdead"},
    "user-2": {"id": "user-2", "email": "bob@example.test",   "password_hash": "$2b$12$cafebabecafebabecafebabecafe"},
}

CREDS = {"user-1": "pass1", "user-2": "pass2"}

app = Flask(__name__)


def _decode_naive(token: str) -> dict | None:
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        header = json.loads(_b64u(parts[0]))
        payload = json.loads(_b64u(parts[1]))

        if header.get("alg") == "none":
            return payload
        if parts[2] == "":
            return payload
        try:
            return pyjwt.decode(token, WEAK_SECRET, algorithms=[header.get("alg", "HS256")],
                                options={"verify_exp": False})
        except Exception:
            return None
    except Exception:
        return None


def _b64u(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def _bearer():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    return _decode_naive(auth[len("Bearer "):])


@app.after_request
def add_bad_cors(resp):
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Credentials"] = "true"
    resp.headers["Server"] = "Flask/3.0.0 vulnerable-demo"
    return resp


@app.get("/me")
def me():
    payload = _bearer()
    if not payload:
        return jsonify({"error": "unauthorized"}), 401
    user = USERS.get(payload.get("sub"), USERS["user-1"])
    return jsonify(user)


@app.get("/users/<user_id>")
def get_user(user_id):
    if not _bearer():
        return jsonify({"error": "unauthorized"}), 401
    return jsonify(USERS.get(user_id, {"id": user_id}))


ORDERS = {
    "1": {"id": "1", "owner": "user-1", "total": 42.00, "item": "Book"},
    "2": {"id": "2", "owner": "user-2", "total": 199.99, "item": "Headphones"},
}


@app.get("/orders/<order_id>")
def get_order(order_id):
    if not _bearer():
        return jsonify({"error": "unauthorized"}), 401
    return jsonify(ORDERS.get(order_id, {"id": order_id, "owner": "unknown"}))


@app.get("/admin")
def admin():
    if not _bearer():
        return jsonify({"error": "unauthorized"}), 401
    return jsonify({"users": list(USERS.values())})


@app.post("/login")
def login():
    body = request.get_json(silent=True) or {}
    u = body.get("username")
    p = body.get("password")
    if CREDS.get(u) != p:
        return jsonify({"error": "invalid_credentials"}), 401
    return jsonify({"token": mint(u), "user": u})


@app.get("/tokens")
def tokens():
    return jsonify({
        "user_a": mint("user-1"),
        "user_b": mint("user-2"),
        "credentials": {"user-1": "pass1", "user-2": "pass2"},
    })


@app.get("/openapi.json")
def openapi():
    return jsonify({
        "openapi": "3.0.0",
        "info": {"title": "Vulnerable Demo", "version": "0.1"},
        "paths": {"/me": {}, "/users/{id}": {}, "/admin": {}},
    })


def mint(sub: str) -> str:
    return pyjwt.encode(
        {"sub": sub, "role": "user", "iat": int(time.time()), "exp": int(time.time()) + 3600},
        WEAK_SECRET, algorithm="HS256", headers={"kid": "demo-key"},
    )


if __name__ == "__main__":
    print("Credentials: user-1/pass1  user-2/pass2")
    print("Fetch: curl http://127.0.0.1:5555/tokens")
    print("Token A (user-1):", mint("user-1"))
    print("Token B (user-2):", mint("user-2"))
    app.run(host="127.0.0.1", port=5555, debug=False)
