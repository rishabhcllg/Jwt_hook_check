from __future__ import annotations

import json
import re
from dataclasses import dataclass

from ..models import Finding, Severity
from . import register
from ._helpers import baseline_response, looks_authenticated
from .base import ScanContext

SENSITIVE_KEYS = {
    "password", "password_hash", "passwd", "hashed_password",
    "ssn", "social_security", "credit_card", "cc_number", "cvv",
    "api_key", "apikey", "secret", "private_key", "priv_key",
    "session_id", "session_token", "refresh_token", "access_token",
    "mfa_secret", "totp_secret", "otp_seed",
    "bank_account", "iban",
}

HIGH_ENTROPY_TOKEN = re.compile(r"[A-Za-z0-9_\-]{40,}")


@dataclass
class ApiExcessiveDataCheck:
    name: str = "api_excessive_data"
    category: str = "api"
    aggressive_only: bool = False

    def run(self, ctx: ScanContext) -> list[Finding]:
        base_status, base_body = baseline_response(ctx)
        if not looks_authenticated(base_status):
            return []

        try:
            data = json.loads(base_body)
        except Exception:
            return []

        matches = _find_sensitive(data)
        if not matches:
            return []

        return [
            Finding(
                check=self.name,
                severity=Severity.HIGH,
                title=f"Response exposes sensitive fields: {', '.join(sorted(set(m[0] for m in matches)))}",
                description=(
                    "The endpoint's response contains fields whose names suggest secret or "
                    "personally-identifying data. Clients should never receive these."
                ),
                evidence={"matches": [{"key": k, "path": p} for k, p in matches[:20]]},
                remediation=(
                    "Serialise responses through an explicit allowlist of fields (Pydantic "
                    "`response_model`, Rails `only:`, etc.). Never rely on the ORM's default "
                    "to-dict."
                ),
                owasp_ref="API3:2023",
                cwe="CWE-213",
            )
        ]


def _find_sensitive(data, path: str = "") -> list[tuple[str, str]]:
    matches: list[tuple[str, str]] = []
    if isinstance(data, dict):
        for k, v in data.items():
            here = f"{path}.{k}" if path else k
            if k.lower() in SENSITIVE_KEYS:
                matches.append((k, here))
            if isinstance(v, str) and len(v) >= 40 and HIGH_ENTROPY_TOKEN.fullmatch(v):
                matches.append((f"{k} (token-shaped value)", here))
            matches.extend(_find_sensitive(v, here))
    elif isinstance(data, list):
        for i, item in enumerate(data):
            matches.extend(_find_sensitive(item, f"{path}[{i}]"))
    return matches


register(ApiExcessiveDataCheck())
