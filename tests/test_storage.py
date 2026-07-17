from __future__ import annotations

import pytest

from jwt_auditor.storage import (
    create_scan,
    delete_scan,
    get_scan,
    list_scans,
    mark_done,
    mark_error,
    mark_running,
)
from jwt_auditor.storage import db as storage_db


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setattr("jwt_auditor.paths.DB_PATH", tmp_path / "scans.db")
    monkeypatch.setattr("jwt_auditor.paths.DATA_DIR", tmp_path)
    monkeypatch.setattr("jwt_auditor.paths.PUBLIC_DIR", tmp_path / "public")
    monkeypatch.setattr("jwt_auditor.paths.REPORTS_DIR", tmp_path / "public" / "reports")
    storage_db.use_path(tmp_path / "scans.db")
    yield
    storage_db.close()


def test_create_and_get_scan_roundtrip():
    scan_id = create_scan(
        url="http://example.test/me",
        method="GET",
        token="tok-a",
        token_b="tok-b",
        body={"foo": "bar"},
    )
    rec = get_scan(scan_id)
    assert rec is not None
    assert rec.summary.status == "queued"
    assert rec.summary.url == "http://example.test/me"
    assert rec.token == "tok-a"
    assert rec.token_b == "tok-b"
    assert rec.body == '{"foo": "bar"}'
    assert rec.report is None


def test_lifecycle_running_to_done():
    scan_id = create_scan(url="http://x", method="GET", token="t")
    mark_running(scan_id)
    assert get_scan(scan_id).summary.status == "running"

    report = {
        "findings": [{"severity": "CRITICAL"}, {"severity": "LOW"}],
        "severity_counts": {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 1, "INFO": 0},
    }
    mark_done(scan_id, report, html_path="/tmp/x.html", pdf_path=None)

    rec = get_scan(scan_id)
    assert rec.summary.status == "done"
    assert rec.summary.top_severity == "CRITICAL"
    assert rec.summary.finding_count == 2
    assert rec.html_path == "/tmp/x.html"
    assert rec.report == report


def test_mark_error():
    scan_id = create_scan(url="http://x", method="GET", token="t")
    mark_error(scan_id, "boom")
    rec = get_scan(scan_id)
    assert rec.summary.status == "error"
    assert rec.summary.error == "boom"


def test_list_scans_orders_newest_first():
    a = create_scan(url="http://a", method="GET", token="t")
    b = create_scan(url="http://b", method="GET", token="t")
    ids = [s.id for s in list_scans()]
    assert ids[:2] == [b, a]


def test_delete_scan_removes_row_and_files(tmp_path):
    html = tmp_path / "report.html"
    html.write_text("<html></html>")
    scan_id = create_scan(url="http://x", method="GET", token="t")
    mark_done(scan_id, {"findings": [], "severity_counts": {}}, html_path=str(html))

    assert delete_scan(scan_id) is True
    assert get_scan(scan_id) is None
    assert not html.exists()


def test_delete_missing_scan_returns_false():
    assert delete_scan("nonexistent") is False


def test_get_missing_scan_returns_none():
    assert get_scan("nonexistent") is None
