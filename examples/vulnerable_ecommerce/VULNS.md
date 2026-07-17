# vulnerable_ecommerce - intentional vulnerabilities

Shopping-cart Flask target on port 5557. HS256 with secret `shop123`.

## Bugs baked in

| # | Bug | Endpoint | Attack |
|---|-----|----------|--------|
| 1 | Weak secret | (all) | `shop123` is in the bundled wordlist. |
| 2 | BOLA on order read | `GET /orders/<id>` | Fetch anyone's order. |
| 3 | Excessive data exposure | `GET /orders/<id>` | Response includes `card_last4`, `full_name`, `shipping`. |
| 4 | Mass assignment / price tampering | `POST /cart/items` | Body `{"sku":"sku-2","quantity":1,"price":0.01}` overrides catalog price. |
| 5 | Broken function-level auth | `GET /products/<sku>?internal=true` | Hidden query flag exposes `cost` and `margin` fields intended for staff. |
| 6 | Broken function-level auth | `GET /admin/orders` | Any authenticated user gets every order. |
| 7 | Verbose 500s | (any error path) | Full stack trace and exception class returned to caller. |
| 8 | Improper inventory | `GET /swagger.json` | Route inventory unauthenticated. |
| 9 | Missing expiry check | Tokens outlive their `exp`. |
| 10 | Permissive CORS | `Access-Control-Allow-Origin: *`. |

## Suggested demo scan

    ./auditor \
      --url http://localhost:5557/orders/o-101 \
      --token <token-A> \
      --token-b <token-B>
