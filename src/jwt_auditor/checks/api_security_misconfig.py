from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse

from ..models import Finding, Severity
from . import register
from ._helpers import auth_request, baseline_response
from .base import ScanContext


@dataclass
class ApiSecurityMisconfigCheck:
    name: str = "api_security_misconfig"
    category: str = "api"
    aggressive_only: bool = False

    def run(self, ctx: ScanContext) -> list[Finding]:
        baseline_response(ctx)
        resp, ev = auth_request(ctx, ctx.token)
        headers = {k.lower(): v for k, v in resp.headers.items()}
        findings: list[Finding] = []

        server = headers.get("server", "")
        if server and re.search(r"[\d.]+", server):
            findings.append(
                Finding(
                    check=self.name,
                    severity=Severity.LOW,
                    title=f"`Server` header leaks version info: {server!r}",
                    description="Exposing exact server/version helps attackers target known CVEs.",
                    evidence={"server_header": server},
                    remediation="Suppress or genericise the Server header at your reverse proxy.",
                    owasp_ref="API7:2023",
                    cwe="CWE-200",
                )
            )

        scheme = urlparse(ctx.target.url).scheme
        if scheme == "https" and "strict-transport-security" not in headers:
            findings.append(
                Finding(
                    check=self.name,
                    severity=Severity.MEDIUM,
                    title="Missing `Strict-Transport-Security` header",
                    description="HTTPS endpoints should return HSTS to prevent protocol downgrade.",
                    evidence={"response_headers": ev.response_headers},
                    remediation="Add `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
                    owasp_ref="API7:2023",
                    cwe="CWE-319",
                )
            )

        acao = headers.get("access-control-allow-origin", "")
        acac = headers.get("access-control-allow-credentials", "").lower()
        if acao == "*" and acac == "true":
            findings.append(
                Finding(
                    check=self.name,
                    severity=Severity.HIGH,
                    title="CORS `Access-Control-Allow-Origin: *` with credentials",
                    description=(
                        "The endpoint reflects a wildcard origin while also allowing credentials. "
                        "Any site can now read authenticated responses cross-origin."
                    ),
                    evidence={"acao": acao, "acac": acac},
                    remediation=(
                        "Echo a validated origin (from an allowlist) rather than `*`. "
                        "Never combine `*` with `Allow-Credentials: true`."
                    ),
                    owasp_ref="API7:2023",
                    cwe="CWE-346",
                )
            )

        body_lower = (ev.response_body or "").lower()
        if any(s in body_lower for s in ("traceback (most recent", "stack trace", "at java.", "at scala.")):
            findings.append(
                Finding(
                    check=self.name,
                    severity=Severity.MEDIUM,
                    title="Verbose stack trace in response body",
                    description="The response body contains a stack trace, leaking internal paths / library versions.",
                    evidence={"response": ev.to_dict()},
                    remediation="Return generic error messages in production; log details server-side only.",
                    owasp_ref="API7:2023",
                    cwe="CWE-209",
                )
            )

        return findings


register(ApiSecurityMisconfigCheck())
