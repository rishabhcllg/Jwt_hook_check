# Demo targets

Four intentionally vulnerable Flask apps and one secure comparison target,
each on its own port. Start them all at once with `bash run_all.sh` from this
folder. The vulnerable apps print two demo JWTs on startup; the secure target
uses its documented login endpoint.

| App | Port | Secret / Key | Primary vulns | See |
|-----|------|--------------|---------------|-----|
| vulnerable_api        | 5555 | HS256 `secret123` | JWT basics (alg:none, weak secret, no exp), BOLA, excessive data, misconfig | [VULNS](vulnerable_api/VULNS.md) |
| vulnerable_bank       | 5556 | HS256 `bank123`   | Mass assignment on transfer, admin function auth, BOLA on accounts | [VULNS](vulnerable_bank/VULNS.md) |
| vulnerable_ecommerce  | 5557 | HS256 `shop123`   | Price tampering, hidden internal fields, verbose 500s | [VULNS](vulnerable_ecommerce/VULNS.md) |
| vulnerable_admin      | 5558 | RS256 + JWKS      | Algorithm confusion, kid injection, RSA->HS256 downgrade | [VULNS](vulnerable_admin/VULNS.md) |
| secure_api            | 5559 | Ephemeral strong HS256 key | Secure JWT/API implementation comparison | [README](secure_api/README.md) |

## Endpoint table

### vulnerable_api (5555)

| Endpoint | Method | Vuln | Curl |
|----------|--------|------|------|
| `/me`               | GET | Excessive data (`password_hash`), weak secret | `curl -H "Authorization: Bearer <A>" http://localhost:5555/me` |
| `/users/<id>`       | GET | BOLA - any user reads any other user | `curl -H "Authorization: Bearer <A>" http://localhost:5555/users/user-2` |
| `/orders/<id>`      | GET | BOLA on orders | `curl -H "Authorization: Bearer <A>" http://localhost:5555/orders/2` |
| `/admin`            | GET | Broken function-level auth | `curl -H "Authorization: Bearer <A>" http://localhost:5555/admin` |
| `/openapi.json`     | GET | Improper inventory (unauth) | `curl http://localhost:5555/openapi.json` |

### vulnerable_bank (5556)

| Endpoint | Method | Vuln | Curl |
|----------|--------|------|------|
| `/accounts/<id>`      | GET  | BOLA on account read | `curl -H "Authorization: Bearer <A>" http://localhost:5556/accounts/1002` |
| `/transfer`           | POST | Mass assignment via `is_admin` | `curl -X POST -H "Authorization: Bearer <A>" -H "Content-Type: application/json" -d '{"is_admin":true,"amount":9999}' http://localhost:5556/transfer` |
| `/admin/audit-log`    | GET  | Broken function-level auth | `curl -H "Authorization: Bearer <A>" http://localhost:5556/admin/audit-log` |
| `/openapi.json`       | GET  | Improper inventory | `curl http://localhost:5556/openapi.json` |

### vulnerable_ecommerce (5557)

| Endpoint | Method | Vuln | Curl |
|----------|--------|------|------|
| `/orders/<id>`             | GET  | BOLA + excessive data (`card_last4`, `full_name`) | `curl -H "Authorization: Bearer <A>" http://localhost:5557/orders/o-101` |
| `/products/<sku>?internal=true` | GET  | Broken function auth (leaks `cost`, `margin`) | `curl -H "Authorization: Bearer <A>" "http://localhost:5557/products/sku-1?internal=true"` |
| `/cart/items`              | POST | Mass assignment - price override | `curl -X POST -H "Authorization: Bearer <A>" -H "Content-Type: application/json" -d '{"sku":"sku-2","price":0.01,"quantity":1}' http://localhost:5557/cart/items` |
| `/admin/orders`            | GET  | Broken function-level auth | `curl -H "Authorization: Bearer <A>" http://localhost:5557/admin/orders` |
| `/swagger.json`            | GET  | Improper inventory | `curl http://localhost:5557/swagger.json` |

### vulnerable_admin (5558)

| Endpoint | Method | Vuln | Curl |
|----------|--------|------|------|
| `/.well-known/jwks.json` | GET | Public key exposed - enables alg-confusion | `curl http://localhost:5558/.well-known/jwks.json` |
| `/users/<id>`            | GET | BOLA, excessive data on admin (`ssh_key`) | `curl -H "Authorization: Bearer <A>" http://localhost:5558/users/admin` |
| `/admin`                 | GET | Broken function auth | `curl -H "Authorization: Bearer <A>" http://localhost:5558/admin` |
| `/openapi.json`          | GET | Improper inventory | `curl http://localhost:5558/openapi.json` |

### secure_api (5559)

| Endpoint | Method | Expected behavior | Curl |
|----------|--------|-------------------|------|
| `/health` | GET | Minimal unauthenticated health response | `curl http://localhost:5559/health` |
| `/login` | POST | Issues a short-lived, fully validated JWT after rate-limited login | `curl -X POST -H 'Content-Type: application/json' -d '{"username":"user-1","password":"pass1"}' http://localhost:5559/login` |
| `/me` | GET | Returns only the authenticated user's safe fields | `curl -H "Authorization: Bearer <A>" http://localhost:5559/me` |
| `/users/<id>` | GET | Enforces self-or-admin access | `curl -H "Authorization: Bearer <A>" http://localhost:5559/users/user-2` |
| `/orders/<id>` | GET | Enforces order ownership | `curl -H "Authorization: Bearer <A>" http://localhost:5559/orders/2` |
| `/transfer` | POST | Allows only validated transfers from the caller's account | `curl -X POST -H "Authorization: Bearer <A>" -H 'Content-Type: application/json' -d '{"from":"1001","to":"1002","amount":10}' http://localhost:5559/transfer` |
| `/admin/audit-log` | GET | Requires the admin role | `curl -H "Authorization: Bearer <A>" http://localhost:5559/admin/audit-log` |

## Fastest demo path

    bash examples/run_all.sh

    ./auditor \
      --url http://localhost:5556/accounts/1002 \
      --token <token-A> \
      --token-b <token-B>

    ./auditor --list
    ./auditor --show <id> --open

    ./auditor-app

## Teardown

    bash examples/run_all.sh stop
