from __future__ import annotations

import httpx
import pytest

from jwt_auditor.config import ScanConfig
from jwt_auditor.http_client import ThrottledClient
from jwt_auditor.models import Finding, ScanTarget, Severity
from jwt_auditor.checks import CHECKS, register
from jwt_auditor.checks.base import ScanContext
from jwt_auditor.runner import run_scan


class _StubCheck:
    name = "stub_ok"
    category = "jwt"
    aggressive_only = False

    def run(self, ctx: ScanContext) -> list[Finding]:
        return [
            Finding(
                check=self.name,
                severity=Severity.INFO,
                title="stub",
                description="stub finding",
            )
        ]


class _CrashingCheck:
    name = "stub_crash"
    category = "jwt"
    aggressive_only = False

    def run(self, ctx: ScanContext) -> list[Finding]:
        raise RuntimeError("boom")


class _AggressiveCheck:
    name = "stub_aggressive"
    category = "jwt"
    aggressive_only = True

    def run(self, ctx: ScanContext) -> list[Finding]:
        return [Finding(check=self.name, severity=Severity.LOW, title="aggr", description="")]


@pytest.fixture
def isolated_registry():
    original = list(CHECKS)
    CHECKS.clear()
    yield
    CHECKS.clear()
    CHECKS.extend(original)


def test_runner_collects_findings(isolated_registry, hs256_token):
    register(_StubCheck())
    report = run_scan(
        ScanTarget(url="http://localhost/x"),
        hs256_token,
        config=ScanConfig(aggressive=True, llm_enabled=False),
        http=ThrottledClient(client=httpx.Client()),
    )
    assert "stub_ok" in report.checks_run
    assert len(report.findings) == 1
    assert report.findings[0].check == "stub_ok"
    assert report.check_results[0].status == "findings"


def test_runner_isolates_check_exceptions(isolated_registry, hs256_token):
    register(_StubCheck())
    register(_CrashingCheck())
    report = run_scan(
        ScanTarget(url="http://localhost/x"),
        hs256_token,
        config=ScanConfig(aggressive=True, llm_enabled=False),
        http=ThrottledClient(client=httpx.Client()),
    )
    checks = {f.check for f in report.findings}
    assert "stub_ok" in checks
    assert "stub_crash" in checks


def test_runner_skips_aggressive_only_in_safe_mode(isolated_registry, hs256_token):
    register(_AggressiveCheck())
    report = run_scan(
        ScanTarget(url="http://localhost/x"),
        hs256_token,
        config=ScanConfig(aggressive=False, llm_enabled=False),
        http=ThrottledClient(client=httpx.Client()),
    )
    assert "stub_aggressive" in report.checks_skipped
    assert not any(f.check == "stub_aggressive" for f in report.findings)


def test_runner_records_clean_check_method(isolated_registry, hs256_token):
    class CleanCheck:
        name = "stub_clean"
        category = "api"
        aggressive_only = False

        def run(self, ctx: ScanContext) -> list[Finding]:
            return []

    register(CleanCheck())
    report = run_scan(
        ScanTarget(url="http://localhost/x"), hs256_token,
        config=ScanConfig(llm_enabled=False), http=ThrottledClient(client=httpx.Client()),
    )
    assert report.check_results[0].status == "clean"
    assert "configured test routine" in report.check_results[0].method


def test_runner_only_filter_excludes_others(isolated_registry, hs256_token):
    register(_StubCheck())
    register(_AggressiveCheck())
    report = run_scan(
        ScanTarget(url="http://localhost/x"),
        hs256_token,
        config=ScanConfig(aggressive=True, only={"stub_ok"}, llm_enabled=False),
        http=ThrottledClient(client=httpx.Client()),
    )
    assert report.checks_run == ["stub_ok"]
    assert "stub_aggressive" in report.checks_skipped
