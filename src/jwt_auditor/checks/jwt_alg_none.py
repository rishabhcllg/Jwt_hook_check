from __future__ import annotations

from dataclasses import dataclass

from ..jwt_utils import encode_unsigned_none
from ..models import Finding, Severity
from . import register
from ._helpers import auth_request, baseline_response, looks_authenticated
from .base import ScanContext


@dataclass
class JwtAlgNoneCheck:
    name: str = "jwt_alg_none"
    category: str = "jwt"
    aggressive_only: bool = False

    def run(self, ctx: ScanContext) -> list[Finding]:
        base_status, _ = baseline_response(ctx)
        if not looks_authenticated(base_status):
            return []

        forged = encode_unsigned_none(ctx.decoded.header, ctx.decoded.payload)
        resp, ev = auth_request(ctx, forged)

        if looks_authenticated(resp.status_code):
            return [
                Finding(
                    check=self.name,
                    severity=Severity.CRITICAL,
                    title="Server accepts JWTs signed with `alg: none`",
                    description=(
                        "A forged token with `alg: none` and an empty signature was accepted. "
                        "Attackers can mint arbitrary tokens for any user without knowing any secret."
                    ),
                    evidence={"forged_token": forged, "response": ev.to_dict()},
                    remediation=(
                        "Pin the accepted algorithms explicitly (e.g. `jwt.decode(token, key, "
                        "algorithms=['RS256'])`). Never accept `none` in production."
                    ),
                    owasp_ref="API2:2023",
                    cwe="CWE-347",
                )
            ]
        return []


register(JwtAlgNoneCheck())
