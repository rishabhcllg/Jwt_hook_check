from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

import httpx


@dataclass
class RequestEvidence:
    method: str
    url: str
    request_headers: dict[str, str]
    request_body: str | None
    status_code: int
    response_headers: dict[str, str]
    response_body: str
    elapsed_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "url": self.url,
            "request_headers": _redact_headers(self.request_headers),
            "request_body_preview": (self.request_body or "")[:1000],
            "status_code": self.status_code,
            "response_headers": self.response_headers,
            "response_body_preview": (self.response_body or "")[:2000],
            "elapsed_ms": self.elapsed_ms,
        }


_SENSITIVE_HEADERS = {"authorization", "cookie", "set-cookie", "x-api-key"}


def _redact_headers(h: dict[str, str]) -> dict[str, str]:
    out = {}
    for k, v in h.items():
        if k.lower() in _SENSITIVE_HEADERS and len(v) > 20:
            out[k] = v[:12] + "...[redacted]"
        else:
            out[k] = v
    return out


@dataclass
class ThrottledClient:
    client: httpx.Client
    min_interval: float = 0.0
    last_request_ts: float = 0.0
    log: list[RequestEvidence] = field(default_factory=list)

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json: Any = None,
        content: str | bytes | None = None,
    ) -> tuple[httpx.Response, RequestEvidence]:
        if self.min_interval > 0:
            wait = self.min_interval - (time.monotonic() - self.last_request_ts)
            if wait > 0:
                time.sleep(wait)
        t0 = time.monotonic()
        resp = self.client.request(method, url, headers=headers or {}, json=json, content=content)
        elapsed_ms = (time.monotonic() - t0) * 1000
        self.last_request_ts = time.monotonic()
        body_preview = ""
        try:
            body_preview = resp.text
        except Exception:
            body_preview = ""
        req_body: str | None = None
        if json is not None:
            import json as _json
            req_body = _json.dumps(json)
        elif content is not None:
            req_body = content if isinstance(content, str) else content.decode("utf-8", errors="replace")
        ev = RequestEvidence(
            method=method,
            url=str(resp.request.url),
            request_headers=dict(resp.request.headers),
            request_body=req_body,
            status_code=resp.status_code,
            response_headers=dict(resp.headers),
            response_body=body_preview,
            elapsed_ms=elapsed_ms,
        )
        self.log.append(ev)
        return resp, ev

    def get(self, url: str, **kw: Any) -> tuple[httpx.Response, RequestEvidence]:
        return self.request("GET", url, **kw)

    def close(self) -> None:
        self.client.close()


def build_client(*, timeout: float, verify: bool, rps_cap: float | None) -> ThrottledClient:
    client = httpx.Client(
        timeout=timeout,
        verify=verify,
        follow_redirects=False,
        headers={"User-Agent": "jwt-auditor/0.1"},
    )
    interval = 1.0 / rps_cap if rps_cap and rps_cap > 0 else 0.0
    return ThrottledClient(client=client, min_interval=interval)
