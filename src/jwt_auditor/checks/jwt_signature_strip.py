from __future__ import annotations

from dataclasses import dataclass

from ..jwt_utils import strip_signature
from ..models import Finding, Severity
from . import register
from ._helpers import auth_request, baseline_response, looks_authenticated
from .base import ScanContext


@dataclass
class JwtSignatureStripCheck:
    name: str = "jwt_signature_strip"
    category: str = "jwt"
    aggressive_only: bool = False

    def run(self, ctx: ScanContext) -> list[Finding]:
        base_status, _ = baseline_response(ctx)
        if not looks_authenticated(base_status):
            return []

        stripped = strip_signature(ctx.token)
        resp, ev = auth_request(ctx, stripped)

        if looks_authenticated(resp.status_code):
            return [
                Finding(
                    check=self.name,
                    severity=Severity.CRITICAL,
                    title="Server accepts JWTs with an empty signature segment",
                    description=(
                        "The token `header.payload.` (trailing dot, no signature) was accepted. "
                        "The server is not verifying signatures at all, or accepts empty ones."
                    ),
                    evidence={"stripped_token": stripped, "response": ev.to_dict()},
                    remediation=(
                        "Use a JWT library that raises on empty/missing signatures. "
                        "Add an integration test that asserts empty-sig tokens are rejected."
                    ),
                    owasp_ref="API2:2023",
                    cwe="CWE-347",
                )
            ]
        return []


register(JwtSignatureStripCheck())
