from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .db import get_conn

_SEV_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


@dataclass
class ScanSummary:
    id: str
    url: str
    method: str
    status: str
    created_at: float
    completed_at: float | None = None
    top_severity: str | None = None
    finding_count: int = 0
    error: str | None = None
    html_path: str | None = None
    pdf_path: str | None = None


@dataclass
class ScanRecord:
    summary: ScanSummary
    token: str
    token_b: str | None
    body: str | None
    report: dict[str, Any] | None
    html_path: str | None
    pdf_path: str | None


def create_scan(
    url: str,
    method: str,
    token: str,
    token_b: str | None = None,
    body: Any = None,
) -> str:
    scan_id = uuid.uuid4().hex
    if body is not None and not isinstance(body, str):
        body_str = json.dumps(body)
    else:
        body_str = body
    get_conn().execute(
        "INSERT INTO scans (id, url, method, token, token_b, body, status, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, 'queued', ?)",
        (scan_id, url, method, token, token_b, body_str, time.time()),
    )
    return scan_id


def mark_running(scan_id: str) -> None:
    get_conn().execute("UPDATE scans SET status='running' WHERE id=?", (scan_id,))


def mark_done(
    scan_id: str,
    report_dict: dict[str, Any],
    html_path: str | None = None,
    pdf_path: str | None = None,
) -> None:
    get_conn().execute(
        "UPDATE scans SET status='done', completed_at=?, report_json=?, html_path=?, pdf_path=? "
        "WHERE id=?",
        (time.time(), json.dumps(report_dict), html_path, pdf_path, scan_id),
    )


def mark_error(scan_id: str, error_msg: str) -> None:
    get_conn().execute(
        "UPDATE scans SET status='error', completed_at=?, error=? WHERE id=?",
        (time.time(), error_msg, scan_id),
    )


def get_scan(scan_id: str) -> ScanRecord | None:
    row = get_conn().execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if row is None:
        return None
    return _to_record(row)


def list_scans(limit: int = 50) -> list[ScanSummary]:
    rows = get_conn().execute(
        "SELECT * FROM scans ORDER BY created_at DESC LIMIT ?", (limit,)
    ).fetchall()
    return [_to_summary(r) for r in rows]


def delete_scan(scan_id: str) -> bool:
    conn = get_conn()
    row = conn.execute(
        "SELECT html_path, pdf_path FROM scans WHERE id=?", (scan_id,)
    ).fetchone()
    if row is None:
        return False
    for p in (row["html_path"], row["pdf_path"]):
        if p:
            Path(p).unlink(missing_ok=True)
    conn.execute("DELETE FROM scans WHERE id=?", (scan_id,))
    return True


def _to_summary(row) -> ScanSummary:
    report = json.loads(row["report_json"]) if row["report_json"] else None
    top_sev = None
    finding_count = 0
    if report:
        finding_count = len(report.get("findings", []))
        counts = report.get("severity_counts", {})
        for s in _SEV_ORDER:
            if counts.get(s, 0) > 0:
                top_sev = s
                break
    return ScanSummary(
        id=row["id"],
        url=row["url"],
        method=row["method"],
        status=row["status"],
        created_at=row["created_at"],
        completed_at=row["completed_at"],
        top_severity=top_sev,
        finding_count=finding_count,
        error=row["error"],
        html_path=row["html_path"],
        pdf_path=row["pdf_path"],
    )


def _to_record(row) -> ScanRecord:
    return ScanRecord(
        summary=_to_summary(row),
        token=row["token"],
        token_b=row["token_b"],
        body=row["body"],
        report=json.loads(row["report_json"]) if row["report_json"] else None,
        html_path=row["html_path"],
        pdf_path=row["pdf_path"],
    )
