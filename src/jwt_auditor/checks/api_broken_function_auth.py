from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

from ..models import Finding, Severity
from . import register
from ._helpers import baseline_response, looks_authenticated
from .base import ScanContext

ADMIN_PATHS = ["/admin", "/admin/", "/admin/users", "/internal", "/internal/status", "/debug", "/actuator", "/actuator/env"]
VERB_MUTATIONS = ["PUT", "DELETE", "PATCH"]


@dataclass
class ApiBrokenFunctionAuthCheck:
    name: str = "api_broken_function_auth"
    category: str = "api"
    aggressive_only: bool = True

    def run(self, ctx: ScanContext) -> list[Finding]:
        base_status, _ = baseline_response(ctx)
        if not looks_authenticated(base_status):
            return []

        findings: list[Finding] = []
        headers = {"Authorization": f"Bearer {ctx.token}"}

        if ctx.target.method.upper() == "GET":
            for verb in VERB_MUTATIONS:
                resp, ev = ctx.http.request(verb, ctx.target.url, headers=headers)
                if looks_authenticated(resp.status_code) and resp.status_code != 405:
                    findings.append(
                        Finding(
                            check=self.name,
                            severity=Severity.HIGH,
                            title=f"Verb tampering: {verb} accepted on a GET-only endpoint",
                            description=(
                                f"The endpoint responded {resp.status_code} to a {verb} request "
                                "with the user token. Function-level auth may be missing on write verbs."
                            ),
                            evidence={"verb": verb, "response": ev.to_dict()},
                            remediation=(
                                "Enforce per-verb auth. If a route only supports GET, respond 405 "
                                "for other verbs without ever touching data."
                            ),
                            owasp_ref="API5:2023",
                            cwe="CWE-285",
                        )
                    )

        origin = _origin(ctx.target.url)
        for path in ADMIN_PATHS:
            url = urljoin(origin, path)
            try:
                resp, ev = ctx.http.get(url, headers=headers)
            except Exception:
                continue
            if resp.status_code == 200:
                findings.append(
                    Finding(
                        check=self.name,
                        severity=Severity.HIGH,
                        title=f"Admin path accessible with user token: {path}",
                        description=(
                            f"{url} returned 200 with a non-admin user's token. Administrative "
                            "routes should require an explicit role check, not just a valid JWT."
                        ),
                        evidence={"url": url, "response": ev.to_dict()},
                        remediation=(
                            "Add role/permission checks on admin routes. Prefer separate auth "
                            "middleware for admin-scoped routers."
                        ),
                        owasp_ref="API5:2023",
                        cwe="CWE-285",
                    )
                )
        return findings


def _origin(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}"


register(ApiBrokenFunctionAuthCheck())
