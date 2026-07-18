from __future__ import annotations

from importlib import resources
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from ..models import Report
from ..paths import REPORTS_DIR, ensure_dirs
from .filename import report_filename


def _render_html(report: Report) -> str:
    template_dir = resources.files("jwt_auditor.report").joinpath("templates")
    env = Environment(
        loader=FileSystemLoader(str(template_dir)),
        autoescape=select_autoescape(["html", "j2"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    return env.get_template("report.pdf.j2").render(report=report)


def render(report: Report) -> bytes:
    try:
        from weasyprint import HTML
    except (ImportError, OSError) as exc:
        raise RuntimeError(
            "WeasyPrint is not available. On macOS: `brew install pango`. "
            "On Debian/Ubuntu: `apt install libpango-1.0-0 libpangoft2-1.0-0`. "
            f"Underlying error: {exc}"
        )
    html_str = _render_html(report)
    return HTML(string=html_str).write_pdf()


def render_to_file(report: Report, path: Path) -> Path:
    path.write_bytes(render(report))
    return path


def render_and_write(report: Report, scan_id: str, out_dir: Path | None = None) -> Path:
    ensure_dirs()
    target_dir = Path(out_dir) if out_dir else REPORTS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    name = report_filename(report.target.url, target_dir, "pdf")
    path = target_dir / name
    path.write_bytes(render(report))
    return path
