from __future__ import annotations

import time
from dataclasses import dataclass

from ..models import Finding, Severity
from . import register
from .base import ScanContext

LONG_TTL_DAYS = 30


@dataclass
class JwtHeaderSanityCheck:
    name: str = "jwt_header_sanity"
    category: str = "jwt"
    aggressive_only: bool = False

    def run(self, ctx: ScanContext) -> list[Finding]:
        d = ctx.decoded
        now = int(time.time())
        findings: list[Finding] = []

        exp = d.payload.get("exp")
        if exp is None:
            findings.append(
                Finding(
                    check=self.name,
                    severity=Severity.MEDIUM,
                    title="Token has no expiry (`exp` claim missing)",
                    description="The JWT lacks an `exp` claim, so it never expires. A leaked token remains valid forever.",
                    evidence={"payload_keys": list(d.payload.keys())},
                    remediation="Issue tokens with a short `exp` (e.g. 15 min) and use refresh tokens for longer sessions.",
                    owasp_ref="API2:2023",
                    cwe="CWE-613",
                )
            )
        elif isinstance(exp, (int, float)):
            ttl_days = (exp - now) / 86400
            if ttl_days > LONG_TTL_DAYS:
                findings.append(
                    Finding(
                        check=self.name,
                        severity=Severity.LOW,
                        title=f"Token has an overly long TTL ({ttl_days:.0f} days)",
                        description="Long-lived access tokens increase blast radius after leaks.",
                        evidence={"exp": exp, "ttl_days": round(ttl_days, 1)},
                        remediation="Cap access token TTL at 15-60 minutes and rely on refresh tokens.",
                        cwe="CWE-613",
                    )
                )

        for claim in ("iat", "nbf"):
            v = d.payload.get(claim)
            if isinstance(v, (int, float)) and v > now + 60:
                findings.append(
                    Finding(
                        check=self.name,
                        severity=Severity.INFO,
                        title=f"`{claim}` is in the future",
                        description=f"The `{claim}` claim is set later than the current time.",
                        evidence={claim: v, "now": now},
                        remediation="Ensure the issuer's clock is synchronised (NTP).",
                    )
                )

        for claim in ("iss", "aud"):
            if claim not in d.payload:
                findings.append(
                    Finding(
                        check=self.name,
                        severity=Severity.INFO,
                        title=f"Token missing recommended `{claim}` claim",
                        description="`iss` / `aud` claims let validators pin tokens to a specific issuer and audience.",
                        evidence={"payload_keys": list(d.payload.keys())},
                        remediation=f"Populate `{claim}` at issue time and verify it at every service boundary.",
                    )
                )

        return findings


register(JwtHeaderSanityCheck())
