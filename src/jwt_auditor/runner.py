from __future__ import annotations

import logging
import traceback
from datetime import datetime, timezone

from .checks import CHECKS
from .checks.base import ScanContext
from .config import ScanConfig
from .http_client import ThrottledClient, build_client
from .jwt_utils import decode_without_verify
from .models import CheckResult, Finding, Report, ScanTarget, Severity

logger = logging.getLogger(__name__)

CHECK_METHODS = {
    "jwt_header_sanity": "Inspected the supplied JWT header and registered claims for expiry, issuer, audience, and time anomalies.",
    "jwt_alg_none": "Sent an unsigned JWT with an `alg: none` header to the selected endpoint.",
    "jwt_signature_strip": "Sent the supplied JWT with its signature segment removed.",
    "jwt_alg_confusion": "Tested whether an RSA public key could be misused as an HMAC key (RS-to-HS confusion).",
    "jwt_weak_secret": "Attempted offline verification against the configured HMAC secret wordlist.",
    "jwt_expiry": "Sent a correctly signed token whose expiry was changed to the past when signing material was available.",
    "jwt_kid_injection": "Sent JWTs with path-traversal and URL-style `kid` header values.",
    "api_missing_authn": "Requested the target without credentials and with malformed authentication headers.",
    "api_bola": "Compared access with the two supplied user tokens; aggressive scans also mutate path object IDs.",
    "api_excessive_data": "Inspected authenticated response fields for sensitive-data names and values.",
    "api_broken_function_auth": "Tried alternate HTTP verbs and common admin paths using the supplied user token.",
    "api_mass_assignment": "Injected privileged fields into a copy of the supplied JSON request body.",
    "api_security_misconfig": "Inspected response headers and bodies for version leaks, unsafe CORS, missing HTTPS controls, and traces.",
    "api_improper_inventory": "Probed common unauthenticated API-specification and documentation paths.",
}


def _method_for(check_name: str) -> str:
    return CHECK_METHODS.get(check_name, "Executed the check's configured test routine.")


def run_scan(
    target: ScanTarget,
    token: str,
    *,
    token_b: str | None = None,
    config: ScanConfig | None = None,
    http: ThrottledClient | None = None,
) -> Report:
    config = config or ScanConfig()
    owns_http = http is None
    http = http or build_client(
        timeout=config.timeout,
        verify=config.verify_tls,
        rps_cap=config.max_requests_per_second if not config.aggressive else None,
    )

    decoded = decode_without_verify(token)
    decoded_b = decode_without_verify(token_b) if token_b else None

    ctx = ScanContext(
        target=target,
        token=token,
        decoded=decoded,
        token_b=token_b,
        decoded_b=decoded_b,
        config=config,
        http=http,
    )

    report = Report(target=target, started_at=datetime.now(timezone.utc))

    try:
        for check in CHECKS:
            if not config.check_enabled(check.name):
                report.checks_skipped.append(check.name)
                continue
            if getattr(check, "aggressive_only", False) and not config.aggressive:
                report.checks_skipped.append(check.name)
                continue

            report.checks_run.append(check.name)
            try:
                findings = check.run(ctx) or []
                for f in findings:
                    report.add(f)
                report.check_results.append(CheckResult(
                    check=check.name,
                    method=_method_for(check.name),
                    status="findings" if findings else "clean",
                    finding_count=len(findings),
                ))
            except Exception as exc:
                logger.exception("Check %s crashed", check.name)
                report.add(
                    Finding(
                        check=check.name,
                        severity=Severity.INFO,
                        title=f"Check '{check.name}' failed to execute",
                        description=str(exc),
                        evidence={"traceback": traceback.format_exc()[-1500:]},
                        remediation="Scanner bug, not a target finding.",
                    )
                )
                report.check_results.append(CheckResult(
                    check=check.name,
                    method=_method_for(check.name),
                    status="error",
                    error=str(exc),
                ))
    finally:
        report.finished_at = datetime.now(timezone.utc)
        if owns_http:
            http.close()

    return report
