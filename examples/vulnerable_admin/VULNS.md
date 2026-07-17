# vulnerable_admin - intentional vulnerabilities

Admin panel Flask target on port 5558. Uses RS256 and publishes a JWKS.

## Bugs baked in

| # | Bug | Where | Attack |
|---|-----|-------|--------|
| 1 | Algorithm confusion (RS256 to HS256) | `_lax_decode`: when header says `HS256`, verifies with the RS256 public key as an HMAC secret | Fetch `/.well-known/jwks.json`, extract the RSA public key, resign the original token as HS256 using the PEM bytes as the shared secret. Server accepts it. |
| 2 | Accepts `alg: none` | `if header.get("alg") == "none": return payload` | Unsigned token bypass. |
| 3 | Accepts empty signature | `if parts[2] == "": return payload` | Signature-strip bypass. |
| 4 | No `kid` validation | `kid` header not consulted | Set `kid` to `../../../../etc/passwd` or `' OR 1=1 --`. Server does not care, but a naive downstream key-lookup would. |
| 5 | No expiry enforcement | `options={"verify_exp": False}` | Expired tokens still work. |
| 6 | Broken function-level auth | `GET /admin` | Any authenticated user (customer role) hits it and gets every user record (including admin's `ssh_key`). |
| 7 | Excessive data exposure | Admin user record includes `ssh_key` | Leaked via `/users/admin`. |
| 8 | Permissive CORS | `Access-Control-Allow-Origin: *`. |
| 9 | Server header leaks tech | `Server: Flask/3.0.0 vulnerable-admin`. |
| 10 | Unauth `openapi.json` | Route inventory disclosed. |

## Suggested demo scan

    ./auditor \
      --url http://localhost:5558/users/admin \
      --token <token-A>

Expect: CRITICAL alg-confusion (JWKS discovery triggers it), CRITICAL
alg-none, CRITICAL signature-strip, HIGH BOLA + excessive-data on admin
user, HIGH missing-exp.
