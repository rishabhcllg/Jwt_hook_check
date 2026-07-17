from __future__ import annotations

import json


SYSTEM_HEADER = (
    "You are a senior application-security engineer writing findings for a report. "
    "Reply with clear, technical prose only. No preamble, no markdown headings, "
    "no lists unless asked. Assume the reader is a working software engineer."
)


def finding_narrative(finding_dict: dict, response_preview: str | None = None) -> str:
    ev = json.dumps(finding_dict.get("evidence", {}), default=str)[:1200]
    resp = (response_preview or "")[:600]
    return (
        f"{SYSTEM_HEADER}\n\n"
        f"Write 2-4 sentences explaining this security finding in plain English: "
        f"what happened, why it matters, and what an attacker could do next.\n\n"
        f"Finding: {finding_dict.get('title')}\n"
        f"Severity: {finding_dict.get('severity')}\n"
        f"Check: {finding_dict.get('check')}\n"
        f"Evidence: {ev}\n"
        f"Response snippet: {resp}\n"
    )


def finding_remediation(finding_dict: dict, tech_hints: dict) -> str:
    return (
        f"{SYSTEM_HEADER}\n\n"
        f"Give one concrete remediation for this finding. If you can identify the server "
        f"framework from the hints below, tailor the advice (e.g. name the specific library "
        f"call to fix). 3 sentences max.\n\n"
        f"Finding title: {finding_dict.get('title')}\n"
        f"Check: {finding_dict.get('check')}\n"
        f"Tech hints (Server header, JWT typ, etc.): {json.dumps(tech_hints)}\n"
        f"Default remediation text: {finding_dict.get('remediation')}\n"
    )


def executive_summary(report_summary: dict, top_findings: list[dict]) -> str:
    return (
        f"{SYSTEM_HEADER}\n\n"
        f"Write a one-paragraph executive summary (4-6 sentences) of an API security scan. "
        f"Start with the overall posture (e.g. 'The scan found 3 critical issues...'), then "
        f"name the top 1-2 concrete risks, then a one-sentence prioritised next step.\n\n"
        f"Target: {report_summary.get('target')}\n"
        f"Severity counts: {json.dumps(report_summary.get('severity_counts'))}\n"
        f"Top findings: {json.dumps(top_findings)[:1500]}\n"
    )


def jwt_payload_commentary(header: dict, payload: dict) -> str:
    return (
        f"{SYSTEM_HEADER}\n\n"
        f"Inspect this decoded JWT and flag anything unusual or risky in 2-4 sentences. "
        f"Look for: missing exp, overly long TTL, role/admin claims in a user token, PII "
        f"in claims, unusual algorithms.\n\n"
        f"Header: {json.dumps(header)}\n"
        f"Payload: {json.dumps(payload, default=str)}\n"
    )
