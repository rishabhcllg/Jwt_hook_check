# vulnerable_api - intentional vulnerabilities

Basic Flask target on port 5555. Minimal surface, covers the classics.

## Bugs baked in

| # | Bug | Where | How to see it |
|---|-----|-------|---------------|
| 1 | Accepts `alg: none` | `_decode_naive` returns payload when header alg is "none" | Mint a token with `{"alg":"none"}` header, empty sig, replay to `/me`. Returns 200. |
| 2 | Accepts empty signature (`header.payload.`) | `_decode_naive` returns payload when third segment is empty | Strip the sig segment. |
| 3 | Weak HMAC secret | `WEAK_SECRET = "secret123"` (in bundled wordlist) | Weak-secret check cracks it offline. |
| 4 | No expiry enforcement | `options={"verify_exp": False}` | Mint token with `exp` in the past, still accepted. |
| 5 | BOLA on `/users/<user_id>` | Any authenticated user reads any user's record | GET /users/user-2 with user-1's token. |
| 6 | BOLA on `/orders/<order_id>` | Same shape | GET /orders/2 with token A. |
| 7 | Broken function-level auth on `/admin` | Any authenticated user hits it | GET /admin with any valid token. |
| 8 | Excessive data exposure | `/me` response includes `password_hash` | Inspect response body. |
| 9 | Permissive CORS + credentials | `Access-Control-Allow-Origin: *` with `credentials: true` | Response headers. |
| 10 | Server header leaks tech + version | `Server: Flask/3.0.0 vulnerable-demo` | Response headers. |
| 11 | Unauth `openapi.json` | GET /openapi.json (no auth) | Improper inventory management. |

## Demo tokens

Printed at startup. Both are HS256, both signed with `secret123`.
