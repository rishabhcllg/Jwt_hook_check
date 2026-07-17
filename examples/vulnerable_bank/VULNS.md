# vulnerable_bank - intentional vulnerabilities

Finance-flavoured Flask target on port 5556. Uses HS256 with secret `bank123`.

## Bugs baked in

| # | Bug | Endpoint | Attack |
|---|-----|----------|--------|
| 1 | Weak HMAC secret | (all) | `bank123` is in the bundled wordlist. Brute-force cracks it. |
| 2 | BOLA on account read | `GET /accounts/<id>` | Any authenticated user reads any account. Try `/accounts/1002` with user-1's token, or `/accounts/9999` to leak the system account. |
| 3 | Mass assignment | `POST /transfer` | Body `{"is_admin": true, "amount": 999999}` bypasses balance check entirely. |
| 4 | Broken function-level auth | `GET /admin/audit-log` | Any authenticated user, not just admins, gets the log. |
| 5 | No expiry enforcement | (all) | `verify_exp=False`. Expired tokens keep working. |
| 6 | Missing `aud`/`iss` | Tokens issued without audience/issuer claims, accepted as-is. |
| 7 | Permissive CORS + credentials | (all) | `Access-Control-Allow-Origin: *` with credentials true. |
| 8 | Server header leaks tech | (all) | `Server: Flask/3.0.0 vulnerable-bank`. |
| 9 | Unauth `openapi.json` | `GET /openapi.json` | Route inventory disclosed without auth. |

## Suggested demo scan

    ./auditor \
      --url http://localhost:5556/accounts/1002 \
      --token <token-A> \
      --token-b <token-B>

Expect: CRITICAL weak-secret, CRITICAL BOLA (two-token), HIGH broken auth,
HIGH mass-assignment (when scanning `/transfer` with
`--body '{"from":"1001","amount":10}'`).
