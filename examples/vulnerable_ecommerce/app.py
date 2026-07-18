from __future__ import annotations

import time
import traceback

import jwt as pyjwt
from flask import Flask, jsonify, request

WEAK_SECRET = "shop123"

CATALOG = {
    "sku-1": {"sku": "sku-1", "name": "USB-C cable", "price": 9.99, "cost": 1.10, "margin": 0.89},
    "sku-2": {"sku": "sku-2", "name": "Mechanical keyboard", "price": 129.00, "cost": 42.00, "margin": 0.67},
}

ORDERS = {
    "o-100": {
        "id": "o-100", "owner": "user-1", "total": 129.00,
        "card_last4": "4242", "full_name": "Alice Anderson", "shipping": "1 Main St",
    },
    "o-101": {
        "id": "o-101", "owner": "user-2", "total": 9.99,
        "card_last4": "8888", "full_name": "Bob Brown", "shipping": "9 Oak Ave",
    },
}

CREDS = {"user-1": "pass1", "user-2": "pass2"}

app = Flask(__name__)


def _bearer():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    try:
        return pyjwt.decode(
            auth[len("Bearer "):], WEAK_SECRET, algorithms=["HS256"],
            options={"verify_exp": False},
        )
    except Exception:
        return None


@app.errorhandler(Exception)
def leaky_error(exc):
    return jsonify({
        "error": "server_error",
        "trace": traceback.format_exc(),
        "type": exc.__class__.__name__,
    }), 500


@app.after_request
def leaky_headers(resp):
    resp.headers["Server"] = "Flask/3.0.0 vulnerable-ecommerce"
    resp.headers["Access-Control-Allow-Origin"] = "*"
    return resp


@app.get("/orders/<order_id>")
def get_order(order_id):
    if not _bearer():
        return jsonify({"error": "unauthorized"}), 401
    order = ORDERS.get(order_id)
    if not order:
        return jsonify({"error": "not_found"}), 404
    return jsonify(order)


@app.get("/products/<sku>")
def get_product(sku):
    if not _bearer():
        return jsonify({"error": "unauthorized"}), 401
    p = CATALOG.get(sku)
    if not p:
        return jsonify({"error": "not_found"}), 404
    if request.args.get("internal") == "true":
        return jsonify(p)
    return jsonify({"sku": p["sku"], "name": p["name"], "price": p["price"]})


@app.post("/cart/items")
def add_to_cart():
    if not _bearer():
        return jsonify({"error": "unauthorized"}), 401
    body = request.get_json(silent=True) or {}
    sku = body.get("sku")
    quantity = int(body.get("quantity", 1))
    price = float(body.get("price", CATALOG.get(sku, {}).get("price", 0)))
    return jsonify({
        "ok": True, "sku": sku, "quantity": quantity, "unit_price": price,
        "total": price * quantity,
    })


@app.get("/admin/orders")
def admin_orders():
    if not _bearer():
        return jsonify({"error": "unauthorized"}), 401
    return jsonify({"orders": list(ORDERS.values())})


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


@app.get("/swagger.json")
def swagger():
    return jsonify({"swagger": "2.0", "info": {"title": "Shop"}, "paths": {}})


def mint(sub):
    return pyjwt.encode(
        {"sub": sub, "role": "customer", "iat": int(time.time())},
        WEAK_SECRET, algorithm="HS256", headers={"kid": "shop-key"},
    )


if __name__ == "__main__":
    print("Credentials: user-1/pass1  user-2/pass2")
    print("Fetch: curl http://127.0.0.1:5557/tokens")
    print("Token A (user-1):", mint("user-1"))
    print("Token B (user-2):", mint("user-2"))
    app.run(host="127.0.0.1", port=5557, debug=False)
