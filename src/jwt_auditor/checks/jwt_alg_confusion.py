from __future__ import annotations

import base64
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

from ..jwt_utils import hs_sign_with_public_key
from ..models import Finding, Severity
from . import register
from ._helpers import auth_request, baseline_response, looks_authenticated
from .base import ScanContext

JWKS_PATHS = [
    "/.well-known/jwks.json",
    "/jwks.json",
    "/oauth/discovery/keys",
    "/.well-known/openid-configuration",
]


@dataclass
class JwtAlgConfusionCheck:
    name: str = "jwt_alg_confusion"
    category: str = "jwt"
    aggressive_only: bool = False

    def run(self, ctx: ScanContext) -> list[Finding]:
        if not ctx.decoded.alg.startswith("RS") and not ctx.decoded.alg.startswith("ES"):
            return []

        base_status, _ = baseline_response(ctx)
        if not looks_authenticated(base_status):
            return []

        pub_pem, jwks_url = _discover_public_key(ctx)
        if pub_pem is None:
            return []

        forged = hs_sign_with_public_key(ctx.decoded.payload, ctx.decoded.header, pub_pem)
        resp, ev = auth_request(ctx, forged)

        if looks_authenticated(resp.status_code):
            return [
                Finding(
                    check=self.name,
                    severity=Severity.CRITICAL,
                    title="Server vulnerable to algorithm confusion (RS to HS)",
                    description=(
                        f"The server's public key was fetched from {jwks_url!r} and used as "
                        "an HMAC secret to forge a token. The server accepted it, meaning it "
                        "does not pin the signing algorithm."
                    ),
                    evidence={
                        "public_key_source": jwks_url,
                        "forged_token": forged,
                        "response": ev.to_dict(),
                    },
                    remediation=(
                        "Pass an explicit `algorithms=['RS256']` (or your chosen asymmetric alg) "
                        "to your JWT verify call. Never let the token's own header choose the alg."
                    ),
                    owasp_ref="API2:2023",
                    cwe="CWE-347",
                )
            ]
        return []


def _discover_public_key(ctx: ScanContext) -> tuple[bytes | None, str | None]:
    parsed = urlparse(ctx.target.url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    for path in JWKS_PATHS:
        url = urljoin(origin, path)
        try:
            resp, _ = ctx.http.get(url)
        except Exception:
            continue
        if resp.status_code != 200:
            continue
        try:
            data = resp.json()
        except Exception:
            continue
        pem = _extract_pem_from_jwks(data, kid=ctx.decoded.kid)
        if pem:
            return pem, url
    return None, None


def _extract_pem_from_jwks(data: dict, kid: str | None) -> bytes | None:
    keys = data.get("keys") if isinstance(data, dict) else None
    if not isinstance(keys, list):
        return None
    for k in keys:
        if not isinstance(k, dict):
            continue
        if kid and k.get("kid") and k["kid"] != kid:
            continue
        if k.get("kty") != "RSA":
            continue
        try:
            n = _b64url_int(k["n"])
            e = _b64url_int(k["e"])
            return _rsa_pem(n, e)
        except Exception:
            continue
    return None


def _b64url_int(s: str) -> int:
    pad = "=" * (-len(s) % 4)
    return int.from_bytes(base64.urlsafe_b64decode(s + pad), "big")


def _rsa_pem(n: int, e: int) -> bytes:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers

    pub = RSAPublicNumbers(e, n).public_key()
    return pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


register(JwtAlgConfusionCheck())
