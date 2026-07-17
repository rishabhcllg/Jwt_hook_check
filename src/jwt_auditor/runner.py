from __future__ import annotations

import logging
import traceback
from datetime import datetime, timezone

from .checks import CHECKS
from .checks.base import ScanContext
from .config import ScanConfig
from .http_client import ThrottledClient, build_client
from .jwt_utils import decode_without_verify
from .models import Finding, Report, ScanTarget, Severity

logger = logging.getLogger(__name__)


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
    finally:
        report.finished_at = datetime.now(timezone.utc)
        if owns_http:
            http.close()

    return report
