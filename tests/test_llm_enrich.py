from __future__ import annotations

from datetime import datetime, timezone

from jwt_auditor.llm.enrich import commentate_jwt, enrich_report
from jwt_auditor.models import Finding, Report, ScanTarget, Severity


def test_enrich_populates_narrative_and_summary(fake_llm):
    report = Report(target=ScanTarget(url="http://x/y"), started_at=datetime.now(timezone.utc))
    report.add(Finding(check="jwt_alg_none", severity=Severity.CRITICAL, title="t", description="d"))
    report.add(Finding(check="api_bola", severity=Severity.HIGH, title="t2", description="d2"))

    enrich_report(report, fake_llm)

    for f in report.findings:
        assert f.narrative == "AI narrative goes here."
        assert f.remediation_ai == "AI narrative goes here."
    assert report.executive_summary == "AI narrative goes here."


def test_enrich_survives_llm_exceptions():
    class BrokenLLM:
        def generate(self, prompt, *, model=None):
            raise RuntimeError("no ollama")
    report = Report(target=ScanTarget(url="http://x"), started_at=datetime.now(timezone.utc))
    report.add(Finding(check="x", severity=Severity.LOW, title="t", description="d"))
    enrich_report(report, BrokenLLM())
    assert report.findings[0].narrative is None
    assert report.findings[0].remediation_ai is None
    assert report.executive_summary is None


def test_commentate_jwt(fake_llm):
    out = commentate_jwt(fake_llm, {"alg": "HS256"}, {"sub": "u", "role": "admin"})
    assert out == "AI narrative goes here."
