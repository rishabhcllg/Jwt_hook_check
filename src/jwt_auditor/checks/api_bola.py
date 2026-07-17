from __future__ import annotations

import json
import re
from dataclasses import dataclass

from ..models import Finding, Severity
from . import register
from ._helpers import auth_request, baseline_response, looks_authenticated
from .base import ScanContext

_ID_KEYS = ("id", "user_id", "userId", "uid", "account_id", "email", "username")


@dataclass
class ApiBolaCheck:
    name: str = "api_bola"
    category: str = "api"
    aggressive_only: bool = False

    def run(self, ctx: ScanContext) -> list[Finding]:
        base_status, base_body = baseline_response(ctx)
        if not looks_authenticated(base_status):
            return []

        findings: list[Finding] = []
        if ctx.token_b:
            findings.extend(self._two_token(ctx, base_body))
        if not findings and ctx.config.aggressive:
            findings.extend(self._single_token_mutation(ctx))
        return findings

    def _two_token(self, ctx: ScanContext, a_body: str) -> list[Finding]:
        resp_b, ev_b = auth_request(ctx, ctx.token_b or "")
        if not looks_authenticated(resp_b.status_code):
            return []
        identifiers = _extract_identifiers(a_body)
        b_body = resp_b.text
        matches = [v for v in identifiers if v and v in b_body]
        identical = a_body and a_body == b_body
        if identical or matches:
            return [
                Finding(
                    check=self.name,
                    severity=Severity.CRITICAL,
                    title="BOLA: user B can access user A's data",
                    description=(
                        "Requesting the endpoint with a second, distinct user's token returned "
                        "content that matches (or contains identifiers from) the first user's "
                        "response. The endpoint is not scoping data by the authenticated user."
                    ),
                    evidence={
                        "matched_identifiers": matches[:10],
                        "responses_identical": bool(identical),
                        "response_b": ev_b.to_dict(),
                    },
                    remediation=(
                        "Load data by (authenticated user, resource id), never by resource id "
                        "alone. Add an integration test that asserts user B cannot read user A's "
                        "records."
                    ),
                    owasp_ref="API1:2023",
                    cwe="CWE-639",
                )
            ]
        return []

    def _single_token_mutation(self, ctx: ScanContext) -> list[Finding]:
        m = re.search(r"/(\d+)(/?)$", ctx.target.url)
        if not m:
            return []
        original = int(m.group(1))
        for candidate in (original + 1, original - 1, 1, 0):
            if candidate == original or candidate < 0:
                continue
            mutated_url = ctx.target.url[: m.start()] + f"/{candidate}" + m.group(2)
            resp, ev = ctx.http.request(
                ctx.target.method.upper(),
                mutated_url,
                headers={"Authorization": f"Bearer {ctx.token}"},
            )
            if looks_authenticated(resp.status_code) and resp.text and resp.text != ctx.baseline["baseline"][1]:
                return [
                    Finding(
                        check=self.name,
                        severity=Severity.HIGH,
                        title=f"Possible BOLA via path ID mutation ({original} to {candidate})",
                        description=(
                            "Substituting the trailing numeric ID in the path returned different "
                            "content with the same token. This may indicate object-level access "
                            "is decided by the ID in the URL, not by the authenticated user."
                        ),
                        evidence={
                            "original_url": ctx.target.url,
                            "mutated_url": mutated_url,
                            "response": ev.to_dict(),
                        },
                        remediation=(
                            "Verify server-side that the authenticated user owns the requested "
                            "resource. Prefer opaque IDs (UUIDs) over sequential integers."
                        ),
                        owasp_ref="API1:2023",
                        cwe="CWE-639",
                    )
                ]
        return []


def _extract_identifiers(body: str) -> list[str]:
    out: list[str] = []
    try:
        data = json.loads(body)
    except Exception:
        return out
    stack = [data]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            for k, v in cur.items():
                if k in _ID_KEYS and isinstance(v, (str, int)) and str(v):
                    out.append(str(v))
                if isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)
    return out


register(ApiBolaCheck())
