from __future__ import annotations

import logging
from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, Response

from .. import __version__
from ..config import ScanConfig
from ..jwt_utils import decode_without_verify
from ..llm.enrich import commentate_jwt, enrich_report
from ..llm.ollama_client import OllamaClient
from ..models import ScanTarget
from ..report import html as html_report
from ..report import pdf as pdf_report
from ..runner import run_scan
from ..storage import repo
from .schemas import (
    HealthResponse,
    InspectJwtRequest,
    InspectJwtResponse,
    ScanCreatedResponse,
    ScanRequest,
    ScanStatusResponse,
    ScanSummaryResponse,
)
from .tasks import spawn

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api")


def _build_config(req: ScanRequest) -> ScanConfig:
    return ScanConfig(
        aggressive=req.aggressive,
        llm_enabled=req.llm_enabled,
        only=set(req.only or []),
        skip=set(req.skip or []),
    )


def _run_scan_task(scan_id: str, req: ScanRequest) -> None:
    repo.mark_running(scan_id)
    try:
        config = _build_config(req)
        target = ScanTarget(url=req.url, method=req.method, body=req.body)
        report = run_scan(target, req.token, token_b=req.token_b, config=config)
        report.scan_id = scan_id

        if req.llm_enabled:
            client = OllamaClient()
            if client.is_available():
                try:
                    enrich_report(report, client)
                    report.llm_available = True
                except Exception as exc:
                    logger.warning("LLM enrichment failed for %s: %s", scan_id, exc)

        html_path = html_report.render_and_write(report, scan_id)
        pdf_path: Path | None = None
        try:
            pdf_path = pdf_report.render_and_write(report, scan_id)
        except RuntimeError as exc:
            logger.info("PDF generation skipped for %s: %s", scan_id, exc)

        repo.mark_done(
            scan_id,
            report.to_dict(),
            html_path=str(html_path),
            pdf_path=str(pdf_path) if pdf_path else None,
        )
    except Exception as exc:
        logger.exception("Scan %s failed", scan_id)
        repo.mark_error(scan_id, str(exc))


@router.post("/scan", response_model=ScanCreatedResponse)
def create_scan(req: ScanRequest) -> ScanCreatedResponse:
    scan_id = repo.create_scan(
        url=req.url,
        method=req.method,
        token=req.token,
        token_b=req.token_b,
        body=req.body,
    )
    spawn(lambda: _run_scan_task(scan_id, req))
    return ScanCreatedResponse(scan_id=scan_id)


@router.get("/scans", response_model=list[ScanSummaryResponse])
def list_scans(limit: int = 50) -> list[ScanSummaryResponse]:
    return [ScanSummaryResponse(**s.__dict__) for s in repo.list_scans(limit=limit)]


@router.get("/scans/{scan_id}", response_model=ScanStatusResponse)
def get_scan_status(scan_id: str) -> ScanStatusResponse:
    record = repo.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return ScanStatusResponse(
        scan_id=scan_id,
        status=record.summary.status,
        error=record.summary.error,
        html_path=record.html_path,
        pdf_path=record.pdf_path,
    )


@router.get("/scans/{scan_id}/report")
def get_scan_report(scan_id: str) -> JSONResponse:
    record = repo.get_scan(scan_id)
    if record is None or record.report is None:
        raise HTTPException(status_code=404, detail="Report not ready")
    return JSONResponse(content=record.report)


@router.get("/scans/{scan_id}/report.html", response_class=HTMLResponse)
def get_scan_report_html(scan_id: str) -> HTMLResponse:
    record = repo.get_scan(scan_id)
    if record is None or record.report is None:
        raise HTTPException(status_code=404, detail="Report not ready")
    if record.html_path and Path(record.html_path).exists():
        return HTMLResponse(content=Path(record.html_path).read_text(encoding="utf-8"))
    raise HTTPException(status_code=404, detail="HTML report file missing")


@router.get("/scans/{scan_id}/report.pdf")
def get_scan_report_pdf(scan_id: str) -> Response:
    record = repo.get_scan(scan_id)
    if record is None or record.report is None:
        raise HTTPException(status_code=404, detail="Report not ready")
    if not record.pdf_path or not Path(record.pdf_path).exists():
        raise HTTPException(status_code=503, detail="PDF not generated (WeasyPrint may be missing)")
    return Response(
        content=Path(record.pdf_path).read_bytes(),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="scan-{scan_id[:8]}.pdf"'},
    )


@router.delete("/scans/{scan_id}")
def delete_scan_endpoint(scan_id: str) -> dict:
    ok = repo.delete_scan(scan_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Scan not found")
    return {"deleted": scan_id}


@router.post("/llm/inspect-jwt", response_model=InspectJwtResponse)
def inspect_jwt(req: InspectJwtRequest) -> InspectJwtResponse:
    try:
        d = decode_without_verify(req.token)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    client = OllamaClient()
    commentary: str | None = None
    if client.is_available():
        try:
            commentary = commentate_jwt(client, d.header, d.payload)
        except Exception:
            commentary = None
    return InspectJwtResponse(header=d.header, payload=d.payload, commentary=commentary)


@router.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(ok=True, ollama_available=OllamaClient().is_available(), version=__version__)
