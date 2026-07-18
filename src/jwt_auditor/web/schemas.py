from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    url: str = Field(..., description="Target endpoint URL")
    method: str = Field("GET")
    token: str
    token_b: str | None = None
    body: dict | list | str | None = None
    aggressive: bool = True
    llm_enabled: bool = True
    only: list[str] | None = None
    skip: list[str] | None = None


class ScanCreatedResponse(BaseModel):
    scan_id: str


class ScanStatusResponse(BaseModel):
    scan_id: str
    status: Literal["queued", "running", "done", "error"]
    error: str | None = None
    html_path: str | None = None
    pdf_path: str | None = None


class ScanSummaryResponse(BaseModel):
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


class HealthResponse(BaseModel):
    ok: bool
    ollama_available: bool
    version: str


class InspectJwtRequest(BaseModel):
    token: str


class InspectJwtResponse(BaseModel):
    header: dict[str, Any]
    payload: dict[str, Any]
    commentary: str | None = None
