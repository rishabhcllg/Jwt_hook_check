# secure_api - secure comparison target

This local Flask demo is the secure counterpart to the intentionally vulnerable
examples. It runs on port 5559 and is included in both `bash examples/run_all.sh`
and the desktop target picker. Selecting it in the desktop app logs in as the
two local demo users and pre-fills their JWTs; it does not expose a token dump
endpoint.

## Security controls demonstrated

- A fresh, high-entropy signing key on each start; JWTs are restricted to HS256
  and require a signature, expiry, not-before time, issuer, audience, and ID.
- Short-lived tokens (15 minutes) with server-side role verification.
- Object-level authorization for users, orders, and transfer source accounts.
- Role-based authorization for the audit log.
- Response allowlists that omit password hashes, payment data, and internal fields.
- Strict request field allowlists and amount validation for transfers.
- Login rate limiting, generic authentication failures, safe error responses, and
  restrictive security/CORS headers.

## Demo login

Use `user-1` / `pass1`, `user-2` / `pass2`, or `admin` / `adminpass`:

    curl -X POST http://127.0.0.1:5559/login \
      -H 'Content-Type: application/json' \
      -d '{"username":"user-1","password":"pass1"}'

Set the returned `access_token` as a bearer token when calling protected routes.
For example, user-1 receives `403` for `/users/user-2`, `404` for `/orders/2`,
and `403` for `/admin/audit-log`.

The server is intentionally bound to `127.0.0.1`; production deployments should
also terminate TLS and keep credentials/signing keys in a managed secret store.
