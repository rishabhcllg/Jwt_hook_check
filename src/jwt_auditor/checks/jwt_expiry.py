from __future__ import annotations

import time
from dataclasses import dataclass

from ..jwt_utils import encode_hs, encode_unsigned_none
from ..models import Finding, Severity
from . import register
from ._helpers import auth_request, baseline_response, looks_authenticated
from .base import ScanContext


@dataclass
class JwtExpiryCheck:
    name: str = "jwt_expiry"
    category: str = "jwt"
    aggressive_only: bool = False

    def run(self, ctx: ScanContext) -> list[Finding]:
        base_status, _ = baseline_response(ctx)
        if not looks_authenticated(base_status):
            return []

        expired_payload = {**ctx.decoded.payload, "exp": int(time.time()) - 3600}
        header = dict(ctx.decoded.header)

        if ctx.cracked_secret and ctx.decoded.alg.startswith("HS"):
            forged = encode_hs(header, expired_payload, ctx.cracked_secret, alg=ctx.decoded.alg)
            source = "signed with cracked HMAC secret"
        else:
            forged = encode_unsigned_none(header, expired_payload)
            source = "alg:none fallback"

        resp, ev = auth_request(ctx, forged)

        if looks_authenticated(resp.status_code):
            return [
                Finding(
                    check=self.name,
                    severity=Severity.HIGH,
                    title="Server accepts expired JWTs",
                    description=(
                        f"A token with `exp` set 1 hour in the past ({source}) was accepted. "
                        "Leaked tokens remain valid indefinitely."
                    ),
                    evidence={"forged_token": forged, "response": ev.to_dict()},
                    remediation=(
                        "Ensure your JWT library's `verify_exp` (or equivalent) is enabled. "
                        "PyJWT does this by default; some Node libraries require `ignoreExpiration: false`."
                    ),
                    owasp_ref="API2:2023",
                    cwe="CWE-613",
                )
            ]
        return []


register(JwtExpiryCheck())
