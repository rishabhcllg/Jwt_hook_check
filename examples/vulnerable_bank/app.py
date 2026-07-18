from __future__ import annotations

import time

import jwt as pyjwt
from flask import Flask, jsonify, request

WEAK_SECRET = "bank123"

ACCOUNTS = {
    "1001": {"id": "1001", "owner": "user-1", "balance": 1200.00, "iban": "DE89-1001"},
    "1002": {"id": "1002", "owner": "user-2", "balance": 42500.00, "iban": "DE89-1002"},
    "9999": {"id": "9999", "owner": "system", "balance": 999999999.00, "iban": "DE89-9999"},
}

AUDIT_LOG = [
    {"ts": "2026-07-01T10:00:00Z", "actor": "user-2", "action": "wire_transfer", "amount": 5000},
    {"ts": "2026-07-05T14:22:11Z", "actor": "admin", "action": "kyc_review", "target": "user-1"},
]

CREDS = {"user-1": "pass1", "user-2": "pass2"}

app = Flask(__name__)


def _bearer_payload():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    token = auth[len("Bearer "):]
    try:
        return pyjwt.decode(
            token, WEAK_SECRET, algorithms=["HS256"],
            options={"verify_exp": False, "verify_signature": True},
        )
    except Exception:
        return None


@app.after_request
def leaky_headers(resp):
    resp.headers["Server"] = "Flask/3.0.0 vulnerable-bank"
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp


@app.get("/accounts/<account_id>")
def get_account(account_id):
    if not _bearer_payload():
        return jsonify({"error": "unauthorized"}), 401
    acct = ACCOUNTS.get(account_id)
    if not acct:
        return jsonify({"error": "not_found"}), 404
    return jsonify(acct)


@app.post("/transfer")
def transfer():
    payload = _bearer_payload()
    if not payload:
        return jsonify({"error": "unauthorized"}), 401
    body = request.get_json(silent=True) or {}
    amount = float(body.get("amount", 0))
    if body.get("is_admin"):
        return jsonify({"ok": True, "amount": amount, "note": "admin bypass, no balance check"})
    sender = ACCOUNTS.get(body.get("from"))
    if sender and sender["balance"] >= amount:
        sender["balance"] -= amount
        return jsonify({"ok": True, "amount": amount, "remaining": sender["balance"]})
    return jsonify({"error": "insufficient_funds"}), 400


@app.get("/admin/audit-log")
def audit_log():
    if not _bearer_payload():
        return jsonify({"error": "unauthorized"}), 401
    return jsonify({"entries": AUDIT_LOG})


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
        "info": {"title": "Bank Demo", "version": "0.1"},
        "paths": {
            "/accounts/{id}": {}, "/transfer": {}, "/admin/audit-log": {},
        },
    })


def mint(sub):
    return pyjwt.encode(
        {"sub": sub, "role": "user", "iat": int(time.time())},
        WEAK_SECRET, algorithm="HS256", headers={"kid": "bank-key"},
    )


if __name__ == "__main__":
    print("Credentials: user-1/pass1  user-2/pass2")
    print("Fetch: curl http://127.0.0.1:5556/tokens")
    print("Token A (user-1):", mint("user-1"))
    print("Token B (user-2):", mint("user-2"))
    app.run(host="127.0.0.1", port=5556, debug=False)
