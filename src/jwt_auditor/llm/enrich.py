from __future__ import annotations

from typing import TYPE_CHECKING

from . import prompts

if TYPE_CHECKING:
    from ..models import Report
    from .ollama_client import LLMClient


def enrich_report(report: "Report", client: "LLMClient") -> None:
    for f in report.findings:
        try:
            f.narrative = client.generate(prompts.finding_narrative(f.to_dict(), _first_response_snippet(f)))
        except Exception:
            f.narrative = None
        try:
            tech_hints = _tech_hints_from(f, report)
            f.remediation_ai = client.generate(prompts.finding_remediation(f.to_dict(), tech_hints))
        except Exception:
            f.remediation_ai = None

    try:
        top = sorted(report.findings, key=lambda x: x.severity, reverse=True)[:3]
        report.executive_summary = client.generate(
            prompts.executive_summary(
                {"target": report.target.url, "severity_counts": report.severity_counts()},
                [t.to_dict() for t in top],
            )
        )
    except Exception:
        report.executive_summary = None


def commentate_jwt(client: "LLMClient", header: dict, payload: dict) -> str:
    return client.generate(prompts.jwt_payload_commentary(header, payload))


def _first_response_snippet(finding) -> str | None:
    resp = finding.evidence.get("response") if isinstance(finding.evidence, dict) else None
    if isinstance(resp, dict):
        return resp.get("response_body_preview")
    return None


def _tech_hints_from(finding, report) -> dict:
    hints: dict[str, str] = {}
    for f in report.findings:
        ev = f.evidence.get("response") if isinstance(f.evidence, dict) else None
        if isinstance(ev, dict):
            server = ev.get("response_headers", {}).get("server") or ev.get("response_headers", {}).get("Server")
            if server:
                hints["server"] = server
                break
    return hints
