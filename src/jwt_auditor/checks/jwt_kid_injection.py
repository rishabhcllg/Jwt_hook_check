from __future__ import annotations

from dataclasses import dataclass

from ..jwt_utils import encode_hs_raw
from ..models import Finding, Severity
from . import register
from ._helpers import auth_request, baseline_response, looks_authenticated
from .base import ScanContext

PAYLOADS = [
    ("../../../../../../dev/null", "path traversal to empty key (HS256 with empty secret)"),
    ("' UNION SELECT 'x' -- ", "SQL injection via `kid` lookup"),
    ("file:///etc/passwd", "SSRF / local file reference"),
    ("http://127.0.0.1:1/", "SSRF to unreachable port (watch for hang / verbose error)"),
]


@dataclass
class JwtKidInjectionCheck:
    name: str = "jwt_kid_injection"
    category: str = "jwt"
    aggressive_only: bool = True

    def run(self, ctx: ScanContext) -> list[Finding]:
        base_status, _ = baseline_response(ctx)
        if not looks_authenticated(base_status):
            return []

        findings: list[Finding] = []
        for kid_value, label in PAYLOADS:
            header = {**ctx.decoded.header, "kid": kid_value}
            forged = encode_hs_raw(header, ctx.decoded.payload, b"", alg="HS256")
            try:
                resp, ev = auth_request(ctx, forged)
            except Exception as exc:
                findings.append(
                    Finding(
                        check=self.name,
                        severity=Severity.LOW,
                        title=f"`kid` injection with {label!r} caused a transport error",
                        description=str(exc),
                        evidence={"kid": kid_value},
                        remediation="Investigate: transport errors may indicate SSRF-triggered internal calls.",
                    )
                )
                continue

            if looks_authenticated(resp.status_code):
                findings.append(
                    Finding(
                        check=self.name,
                        severity=Severity.HIGH,
                        title=f"Server accepts JWT with malicious `kid` header ({label})",
                        description=(
                            "The `kid` header appears to be used unsafely for key lookup. "
                            "The forged token was accepted."
                        ),
                        evidence={"kid": kid_value, "response": ev.to_dict()},
                        remediation=(
                            "Treat `kid` as an untrusted string. Validate against an allowlist "
                            "of known key IDs before any file/database lookup."
                        ),
                        owasp_ref="API2:2023",
                        cwe="CWE-89",
                    )
                )
                continue

            body_lower = ev.response_body.lower()
            if any(sig in body_lower for sig in ("stack trace", "traceback", "sqlstate", "syntax error", "no such file")):
                findings.append(
                    Finding(
                        check=self.name,
                        severity=Severity.MEDIUM,
                        title=f"Verbose error triggered by `kid` injection ({label})",
                        description=(
                            "The malicious `kid` value produced a stack trace or SQL error in "
                            "the response body, indicating the value reaches sensitive machinery."
                        ),
                        evidence={"kid": kid_value, "response": ev.to_dict()},
                        remediation=(
                            "Suppress verbose errors in production and validate `kid` against "
                            "an allowlist before any lookup."
                        ),
                        owasp_ref="API7:2023",
                        cwe="CWE-209",
                    )
                )

        return findings


register(JwtKidInjectionCheck())
