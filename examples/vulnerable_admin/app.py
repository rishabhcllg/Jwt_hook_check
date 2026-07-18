from __future__ import annotations

import base64
import json
import time
from pathlib import Path

import jwt as pyjwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from flask import Flask, jsonify, request

KEYS_DIR = Path(__file__).parent / "keys"
KEYS_DIR.mkdir(exist_ok=True)
PRIV_PEM = KEYS_DIR / "private.pem"
PUB_PEM = KEYS_DIR / "public.pem"


def _ensure_keys() -> tuple[bytes, bytes]:
    if not PRIV_PEM.exists() or not PUB_PEM.exists():
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        PRIV_PEM.write_bytes(priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ))
        PUB_PEM.write_bytes(priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ))
    return PRIV_PEM.read_bytes(), PUB_PEM.read_bytes()


PRIVATE_KEY, PUBLIC_KEY = _ensure_keys()

USERS = {
    "user-1": {"id": "user-1", "email": "alice@example.test", "role": "customer"},
    "user-2": {"id": "user-2", "email": "bob@example.test",   "role": "customer"},
    "admin":  {"id": "admin",  "email": "root@example.test",  "role": "admin", "ssh_key": "AAAA..."},
}

CREDS = {"user-1": "pass1", "user-2": "pass2"}

app = Flask(__name__)


def _b64u(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def _lax_decode(token: str):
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

        alg = header.get("alg", "RS256")
        if alg == "RS256":
            try:
                return pyjwt.decode(token, PUBLIC_KEY, algorithms=["RS256"],
                                    options={"verify_exp": False})
            except Exception:
                return None
        if alg == "HS256":
            try:
                return pyjwt.decode(token, PUBLIC_KEY, algorithms=["HS256"],
                                    options={"verify_exp": False})
            except Exception:
                return None
        return None
    except Exception:
        return None


def _bearer():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    return _lax_decode(auth[len("Bearer "):])


@app.after_request
def leaky_headers(resp):
    resp.headers["Server"] = "Flask/3.0.0 vulnerable-admin"
    resp.headers["Access-Control-Allow-Origin"] = "*"
    return resp


@app.get("/.well-known/jwks.json")
def jwks():
    n = _n_from_pub()
    return jsonify({
        "keys": [{
            "kty": "RSA", "use": "sig", "alg": "RS256", "kid": "admin-key",
            "n": n, "e": "AQAB",
        }]
    })


def _n_from_pub() -> str:
    pub = serialization.load_pem_public_key(PUBLIC_KEY)
    numbers = pub.public_numbers()
    n_int = numbers.n
    n_bytes = n_int.to_bytes((n_int.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(n_bytes).decode().rstrip("=")


@app.get("/users/<user_id>")
def get_user(user_id):
    if not _bearer():
        return jsonify({"error": "unauthorized"}), 401
    return jsonify(USERS.get(user_id, {"id": user_id}))


@app.get("/admin")
def admin_panel():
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
        "info": {"title": "Admin Panel", "version": "0.1"},
        "paths": {"/users/{id}": {}, "/admin": {}, "/.well-known/jwks.json": {}},
    })


def mint(sub, role="customer"):
    return pyjwt.encode(
        {"sub": sub, "role": role, "iat": int(time.time()), "exp": int(time.time()) + 3600},
        PRIVATE_KEY, algorithm="RS256", headers={"kid": "admin-key"},
    )


if __name__ == "__main__":
    print("Credentials: user-1/pass1  user-2/pass2")
    print("Fetch: curl http://127.0.0.1:5558/tokens")
    print("Token A (user-1):", mint("user-1"))
    print("Token B (user-2):", mint("user-2"))
    print("JWKS:            http://127.0.0.1:5558/.well-known/jwks.json")
    app.run(host="127.0.0.1", port=5558, debug=False)
