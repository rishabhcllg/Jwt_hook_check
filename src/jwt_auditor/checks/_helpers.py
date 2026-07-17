from __future__ import annotations

from typing import Any

from ..http_client import RequestEvidence
from .base import ScanContext


def auth_request(ctx: ScanContext, token: str) -> tuple[Any, RequestEvidence]:
    headers = {"Authorization": f"Bearer {token}", **ctx.target.extra_headers}
    method = ctx.target.method.upper()
    body = ctx.target.body
    if body is None:
        return ctx.http.request(method, ctx.target.url, headers=headers)
    if isinstance(body, (dict, list)):
        return ctx.http.request(method, ctx.target.url, headers=headers, json=body)
    return ctx.http.request(method, ctx.target.url, headers=headers, content=body)


def baseline_response(ctx: ScanContext) -> tuple[int, str]:
    if "baseline" in ctx.baseline:
        return ctx.baseline["baseline"]
    resp, _ev = auth_request(ctx, ctx.token)
    result = (resp.status_code, resp.text)
    ctx.baseline["baseline"] = result
    return result


def looks_authenticated(status: int) -> bool:
    return 200 <= status < 400


def looks_rejected(status: int) -> bool:
    return status in (401, 403)
