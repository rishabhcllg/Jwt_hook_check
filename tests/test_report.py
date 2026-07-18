from __future__ import annotations

from datetime import datetime, timezone

from jwt_auditor.models import Finding, Report, ScanTarget, Severity
from jwt_auditor.report import html as html_report
from jwt_auditor.report import json as json_report
from jwt_auditor.report import pdf as pdf_report


def _sample_report() -> Report:
    r = Report(target=ScanTarget(url="http://api.test/me"), started_at=datetime.now(timezone.utc))
    r.finished_at = datetime.now(timezone.utc)
    r.executive_summary = "Two critical issues found."
    r.checks_run = ["jwt_alg_none", "api_bola"]
    r.check_results = []
    r.add(Finding(
        check="jwt_alg_none", severity=Severity.CRITICAL,
        title="alg:none accepted", description="server accepts unsigned JWTs",
        remediation="pin algs", owasp_ref="API2:2023", cwe="CWE-347",
    ))
    r.add(Finding(
        check="api_bola", severity=Severity.HIGH,
        title="BOLA cross-tenant", description="user B saw user A's data",
        remediation="scope queries by user", narrative="AI: attackers can read any user's record.",
    ))
    return r


def test_html_render_contains_findings():
    out = html_report.render(_sample_report())
    assert "alg:none accepted" in out
    assert "BOLA cross-tenant" in out
    assert "CRITICAL" in out
    assert "Two critical issues found" in out


def test_html_render_shows_clean_check_coverage():
    report = _sample_report()
    from jwt_auditor.models import CheckResult
    report.check_results.append(CheckResult(
        check="api_bola", method="Compared two user tokens.", status="clean",
    ))
    out = html_report.render(report)
    assert "Check Coverage" in out
    assert "Compared two user tokens." in out
    assert "No issue found" in out


def test_json_render_roundtrips():
    import json
    out = json_report.render(_sample_report())
    data = json.loads(out)
    assert data["severity_counts"]["CRITICAL"] == 1
    assert data["severity_counts"]["HIGH"] == 1
    assert data["executive_summary"] == "Two critical issues found."


def test_pdf_template_renders_html():
    html_str = pdf_report._render_html(_sample_report())
    assert "alg:none accepted" in html_str
    assert "Prioritised Action List" in html_str
    assert "AI: attackers" in html_str
