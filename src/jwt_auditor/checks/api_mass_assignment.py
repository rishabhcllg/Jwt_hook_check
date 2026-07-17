from __future__ import annotations

import copy
import json
from dataclasses import dataclass

from ..models import Finding, Severity
from . import register
from ._helpers import auth_request, baseline_response, looks_authenticated
from .base import ScanContext

INJECT_FIELDS = {
    "is_admin": True,
    "role": "admin",
    "verified": True,
    "email_verified": True,
    "isSuperuser": True,
}


@dataclass
class ApiMassAssignmentCheck:
    name: str = "api_mass_assignment"
    category: str = "api"
    aggressive_only: bool = True

    def run(self, ctx: ScanContext) -> list[Finding]:
        if ctx.target.method.upper() not in {"POST", "PUT", "PATCH"}:
            return []
        if not isinstance(ctx.target.body, (dict, str)):
            return []
        try:
            body = ctx.target.body if isinstance(ctx.target.body, dict) else json.loads(ctx.target.body)
        except Exception:
            return []
        if not isinstance(body, dict):
            return []

        base_status, base_body = baseline_response(ctx)
        if not looks_authenticated(base_status):
            return []

        mutated = copy.deepcopy(body)
        mutated.update(INJECT_FIELDS)

        original_body = ctx.target.body
        ctx.target.body = mutated
        try:
            resp, ev = auth_request(ctx, ctx.token)
        finally:
            ctx.target.body = original_body

        if not looks_authenticated(resp.status_code):
            return []

        echoed = _echoed_field(resp.text, INJECT_FIELDS)
        if echoed or (resp.text and resp.text != base_body):
            return [
                Finding(
                    check=self.name,
                    severity=Severity.HIGH,
                    title="Possible mass assignment: injected admin field accepted",
                    description=(
                        "Injecting privilege-elevating fields into the request body produced a "
                        f"successful response{' (echoed field: ' + echoed + ')' if echoed else ''}. "
                        "The endpoint may be binding request JSON directly to server-side models."
                    ),
                    evidence={"injected_fields": list(INJECT_FIELDS.keys()), "response": ev.to_dict()},
                    remediation=(
                        "Bind request bodies to an explicit input schema (Pydantic model, "
                        "Rails `strong_parameters`). Never assign server-side fields from "
                        "user-supplied JSON."
                    ),
                    owasp_ref="API6:2023",
                    cwe="CWE-915",
                )
            ]
        return []


def _echoed_field(body: str, injected: dict) -> str | None:
    try:
        data = json.loads(body)
    except Exception:
        return None

    def _walk(node) -> str | None:
        if isinstance(node, dict):
            for k, v in node.items():
                if k in injected and v == injected[k]:
                    return k
                found = _walk(v)
                if found:
                    return found
        elif isinstance(node, list):
            for item in node:
                found = _walk(item)
                if found:
                    return found
        return None

    return _walk(data)


register(ApiMassAssignmentCheck())
