from __future__ import annotations

from dataclasses import dataclass

from ..models import Finding, Severity
from . import register
from ._helpers import baseline_response, looks_authenticated
from .base import ScanContext

PROBES = [
    ("no token", None),
    ("malformed token", "not.a.real.jwt"),
    ("bearer of literal 'null'", "null"),
]


@dataclass
class ApiMissingAuthnCheck:
    name: str = "api_missing_authn"
    category: str = "api"
    aggressive_only: bool = False

    def run(self, ctx: ScanContext) -> list[Finding]:
        base_status, _ = baseline_response(ctx)
        if not looks_authenticated(base_status):
            return []

        findings: list[Finding] = []
        method = ctx.target.method.upper()
        for label, token in PROBES:
            headers: dict[str, str] = dict(ctx.target.extra_headers)
            if token is not None:
                headers["Authorization"] = f"Bearer {token}"
            resp, ev = ctx.http.request(method, ctx.target.url, headers=headers)
            if looks_authenticated(resp.status_code):
                findings.append(
                    Finding(
                        check=self.name,
                        severity=Severity.HIGH,
                        title=f"Endpoint accessible with {label}",
                        description=(
                            f"The endpoint returned {resp.status_code} when called with {label}. "
                            "Authenticated data may be exposed to unauthenticated callers."
                        ),
                        evidence={"probe": label, "response": ev.to_dict()},
                        remediation=(
                            "Require a validated JWT on this route (framework middleware). "
                            "Add a test that asserts 401/403 for missing/malformed tokens."
                        ),
                        owasp_ref="API2:2023",
                        cwe="CWE-287",
                    )
                )
        return findings


register(ApiMissingAuthnCheck())
