from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

from ..models import Finding, Severity
from . import register
from .base import ScanContext

DISCOVERY_PATHS = [
    "/openapi.json",
    "/swagger.json",
    "/swagger/v1/swagger.json",
    "/api-docs",
    "/v2/api-docs",
    "/docs",
    "/redoc",
    "/graphql",
]


@dataclass
class ApiImproperInventoryCheck:
    name: str = "api_improper_inventory"
    category: str = "api"
    aggressive_only: bool = False

    def run(self, ctx: ScanContext) -> list[Finding]:
        p = urlparse(ctx.target.url)
        origin = f"{p.scheme}://{p.netloc}"

        findings: list[Finding] = []
        for path in DISCOVERY_PATHS:
            url = urljoin(origin, path)
            try:
                resp, ev = ctx.http.get(url)
            except Exception:
                continue
            if resp.status_code == 200 and len(resp.text) > 100:
                body_lower = resp.text.lower()
                is_spec = any(kw in body_lower for kw in ("openapi", "swagger", "graphql", "paths", "components"))
                if is_spec or path in ("/docs", "/redoc"):
                    findings.append(
                        Finding(
                            check=self.name,
                            severity=Severity.MEDIUM,
                            title=f"Unauthenticated API discovery endpoint: {path}",
                            description=(
                                f"{url} returned a full API specification / interactive docs "
                                "without authentication. Attackers can enumerate every endpoint."
                            ),
                            evidence={"url": url, "response": ev.to_dict()},
                            remediation=(
                                "Require auth on `/openapi.json`, `/docs`, and equivalents in "
                                "production, or serve them only inside an internal network."
                            ),
                            owasp_ref="API9:2023",
                            cwe="CWE-1059",
                        )
                    )
        return findings


register(ApiImproperInventoryCheck())
