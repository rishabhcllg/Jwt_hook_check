from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name


@dataclass
class Finding:
    check: str
    severity: Severity
    title: str
    description: str
    evidence: dict[str, Any] = field(default_factory=dict)
    remediation: str = ""
    owasp_ref: str | None = None
    cwe: str | None = None
    narrative: str | None = None
    remediation_ai: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.label
        return d


@dataclass
class CheckResult:
    """An auditable outcome for a check, including checks that found nothing."""

    check: str
    method: str
    status: str  # clean, findings, or error
    finding_count: int = 0
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanTarget:
    url: str
    method: str = "GET"
    body: dict[str, Any] | str | None = None
    extra_headers: dict[str, str] = field(default_factory=dict)


@dataclass
class Report:
    target: ScanTarget
    findings: list[Finding] = field(default_factory=list)
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    finished_at: datetime | None = None
    checks_run: list[str] = field(default_factory=list)
    checks_skipped: list[str] = field(default_factory=list)
    check_results: list[CheckResult] = field(default_factory=list)
    scan_id: str | None = None
    executive_summary: str | None = None
    llm_available: bool = False

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def by_severity(self) -> dict[str, list[Finding]]:
        buckets: dict[str, list[Finding]] = {s.label: [] for s in Severity}
        for f in self.findings:
            buckets[f.severity.label].append(f)
        return buckets

    def severity_counts(self) -> dict[str, int]:
        counts = {s.label: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.label] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "target": {
                "url": self.target.url,
                "method": self.target.method,
                "has_body": self.target.body is not None,
            },
            "started_at": self.started_at.isoformat(),
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "checks_run": self.checks_run,
            "checks_skipped": self.checks_skipped,
            "check_results": [result.to_dict() for result in self.check_results],
            "severity_counts": self.severity_counts(),
            "executive_summary": self.executive_summary,
            "llm_available": self.llm_available,
            "findings": [f.to_dict() for f in self.findings],
        }
