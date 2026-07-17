from __future__ import annotations

from dataclasses import dataclass
from importlib import resources
from pathlib import Path

from ..jwt_utils import verify_hs_secret
from ..models import Finding, Severity
from . import register
from .base import ScanContext


@dataclass
class JwtWeakSecretCheck:
    name: str = "jwt_weak_secret"
    category: str = "jwt"
    aggressive_only: bool = True

    def run(self, ctx: ScanContext) -> list[Finding]:
        alg = ctx.decoded.alg
        if not alg.startswith("HS"):
            return []

        candidates = _load_candidates(ctx.config.wordlist_paths)
        for secret in candidates:
            if verify_hs_secret(ctx.token, secret, alg=alg):
                ctx.cracked_secret = secret
                return [
                    Finding(
                        check=self.name,
                        severity=Severity.CRITICAL,
                        title="JWT signed with a weak HMAC secret",
                        description=(
                            f"The `{alg}` signature was cracked against a wordlist. "
                            "Any attacker with the same wordlist can now mint arbitrary tokens."
                        ),
                        evidence={
                            "cracked_secret": secret,
                            "algorithm": alg,
                            "candidates_tried_at_least": len(candidates),
                        },
                        remediation=(
                            "Rotate the signing secret immediately. Use a 256-bit random value "
                            "(e.g. `openssl rand -base64 32`) stored in a secrets manager. "
                            "Consider switching to an asymmetric algorithm (RS256/ES256)."
                        ),
                        owasp_ref="API2:2023",
                        cwe="CWE-521",
                    )
                ]
        return []


def _load_candidates(user_paths: list[Path]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    try:
        text = resources.files("jwt_auditor.wordlists").joinpath("jwt-secrets.txt").read_text(encoding="utf-8")
        for line in text.splitlines():
            s = line.strip()
            if s and s not in seen:
                seen.add(s)
                out.append(s)
    except Exception:
        pass
    for p in user_paths:
        try:
            for line in Path(p).read_text(encoding="utf-8", errors="ignore").splitlines():
                s = line.strip()
                if s and s not in seen:
                    seen.add(s)
                    out.append(s)
        except Exception:
            continue
    return out


register(JwtWeakSecretCheck())
