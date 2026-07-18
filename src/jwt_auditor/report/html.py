from __future__ import annotations

from importlib import resources
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from ..models import Report
from ..paths import REPORTS_DIR, ensure_dirs
from .filename import report_filename


def _env() -> Environment:
    template_dir = resources.files("jwt_auditor.report").joinpath("templates")
    env = Environment(
        loader=FileSystemLoader(str(template_dir)),
        autoescape=select_autoescape(["html", "j2"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["sev_class"] = _sev_class
    return env


def _sev_class(sev: str) -> str:
    return f"sev-{sev.lower()}"


def render(report: Report) -> str:
    return _env().get_template("report.html.j2").render(report=report)


def render_and_write(report: Report, scan_id: str, out_dir: Path | None = None) -> Path:
    ensure_dirs()
    target_dir = Path(out_dir) if out_dir else REPORTS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    name = report_filename(report.target.url, target_dir, "html")
    path = target_dir / name
    path.write_text(render(report), encoding="utf-8")
    return path
