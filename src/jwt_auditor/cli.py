from __future__ import annotations

import argparse
import json as jsonlib
import sys
import time
import webbrowser
from datetime import datetime
from pathlib import Path

import httpx
from rich.console import Console
from rich.table import Table

from . import __version__, daemon
from .paths import PROJECT_ROOT

console = Console()

BASE_URL = daemon.DEFAULT_URL

FLAG_TABLE: list[tuple[str, str]] = [
    ("--url URL", "Target endpoint URL (required for scan)"),
    ("--token TOKEN", "JWT for user A (required for scan)"),
    ("--token-b TOKEN", "Optional second JWT - enables two-token BOLA"),
    ("--method M", "HTTP method (default GET)"),
    ("--body JSON", "Request body for POST/PUT/PATCH"),
    ("--wordlist PATH", "Extra HMAC wordlist (merged with bundled). Repeatable."),
    ("--safe", "Disable brute-force + mutation attacks"),
    ("--only NAMES", "Run only these checks (comma-separated)"),
    ("--skip NAMES", "Skip these checks (comma-separated)"),
    ("--no-llm", "Disable Ollama enrichment"),
    ("--llm-model NAME", "Override Ollama model (default gemma3:4b)"),
    ("--pdf", "Also generate PDF alongside HTML"),
    ("--open", "Open the rendered report in your browser"),
    ("--list", "List past scans from the database"),
    ("--filter TEXT", "With --list: filter by URL substring (case-insensitive)"),
    ("--min-severity S", "With --list: keep scans whose top severity is at least S"),
    ("--show ID", "Print / open a past scan report"),
    ("--delete ID", "Remove a scan and its report files (asks y/N)"),
    ("-y, --yes", "With --delete: skip the confirmation prompt"),
    ("--serve", "Run the daemon in the foreground (for debugging)"),
    ("--stop", "Stop the background daemon"),
    ("--flags", "Print every flag with a one-line description"),
    ("--man", "Print the full manual"),
    ("--version", "Print version"),
]

SEV_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SEV_COLOUR = {
    "CRITICAL": "red", "HIGH": "orange3", "MEDIUM": "yellow",
    "LOW": "cyan", "INFO": "dim",
}


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="auditor",
        add_help=True,
        description="JWT & API Security Auditor - one CLI for scans, history, and reports.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--url")
    p.add_argument("--token")
    p.add_argument("--token-b", dest="token_b")
    p.add_argument("--method", default="GET")
    p.add_argument("--body")
    p.add_argument("--wordlist", action="append", default=[])
    p.add_argument("--safe", action="store_true")
    p.add_argument("--only")
    p.add_argument("--skip")
    p.add_argument("--no-llm", dest="llm", action="store_false")
    p.set_defaults(llm=True)
    p.add_argument("--llm-model", dest="llm_model", default="gemma3:4b")
    p.add_argument("--pdf", action="store_true")
    p.add_argument("--open", dest="open_browser", action="store_true")

    p.add_argument("--list", dest="list_scans", action="store_true")
    p.add_argument("--filter", dest="filter_text", metavar="TEXT")
    p.add_argument(
        "--min-severity", dest="min_severity",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
    )
    p.add_argument("--show", metavar="ID")
    p.add_argument("--delete", metavar="ID")
    p.add_argument("-y", "--yes", dest="assume_yes", action="store_true")
    p.add_argument("--serve", action="store_true")
    p.add_argument("--stop", action="store_true")
    p.add_argument("--flags", action="store_true")
    p.add_argument("--man", action="store_true")
    p.add_argument("--version", action="store_true")
    return p


def app() -> None:
    args = _build_parser().parse_args()

    if args.version:
        print(f"jwt-auditor {__version__}")
        return
    if args.flags:
        _print_flags()
        return
    if args.man:
        _print_man()
        return
    if args.serve:
        _serve_foreground()
        return
    if args.stop:
        _do_stop()
        return
    if args.list_scans:
        _do_list(filter_text=args.filter_text, min_severity=args.min_severity)
        return
    if args.show:
        _do_show(args.show, open_browser=args.open_browser)
        return
    if args.delete:
        _do_delete(args.delete, assume_yes=args.assume_yes)
        return

    if not args.url or not args.token:
        console.print("[yellow]No action.[/yellow] Try `auditor --man` for the manual or `auditor --flags` for options.")
        console.print("Quickest scan: [cyan]auditor --url URL --token JWT[/cyan]")
        sys.exit(2)

    _do_scan(args)


def _print_flags() -> None:
    table = Table(title="auditor flags", show_header=True, header_style="bold cyan")
    table.add_column("Flag", style="bold")
    table.add_column("Purpose")
    for flag, desc in FLAG_TABLE:
        table.add_row(flag, desc)
    console.print(table)


def _print_man() -> None:
    manual = PROJECT_ROOT / "Man.md"
    if manual.exists():
        console.print(manual.read_text(encoding="utf-8"))
    else:
        console.print(f"[red]Manual not found[/red] at {manual}. See ReadMe.md instead.")


def _ensure_daemon() -> None:
    try:
        daemon.ensure_running(BASE_URL)
    except RuntimeError as exc:
        console.print(f"[red]{exc}[/red]")
        sys.exit(3)


def _serve_foreground() -> None:
    import uvicorn
    from .paths import ensure_dirs
    ensure_dirs()
    console.print(f"[bold]Serving[/bold] on {BASE_URL} (Ctrl+C to stop)")
    uvicorn.run(
        "jwt_auditor.web.main:app",
        host=daemon.DEFAULT_HOST,
        port=daemon.DEFAULT_PORT,
        log_level="info",
    )


def _do_stop() -> None:
    if daemon.stop():
        console.print("[green]Stopped[/green] the auditor daemon.")
    else:
        console.print("[dim]No daemon PID file found - nothing to stop.[/dim]")


def _do_list(filter_text: str | None = None, min_severity: str | None = None) -> None:
    _ensure_daemon()
    r = httpx.get(f"{BASE_URL}/api/scans", timeout=5.0, params={"limit": 200})
    r.raise_for_status()
    rows = r.json()
    total = len(rows)

    if filter_text:
        needle = filter_text.lower()
        rows = [row for row in rows if needle in (row.get("url") or "").lower()]
    if min_severity:
        floor = SEV_ORDER[min_severity]
        rows = [
            row for row in rows
            if SEV_ORDER.get((row.get("top_severity") or "INFO"), 0) >= floor
        ]

    if not rows:
        if filter_text or min_severity:
            console.print(
                f"[dim]No scans match those filters "
                f"({total} scans in DB).[/dim]"
            )
        else:
            console.print(
                "[dim]No scans yet. Run `auditor --url URL --token JWT` to create one.[/dim]"
            )
        return

    title = f"Recent scans ({len(rows)}"
    if filter_text or min_severity:
        title += f" of {total} shown"
        bits = []
        if filter_text:
            bits.append(f"url~{filter_text!r}")
        if min_severity:
            bits.append(f">={min_severity}")
        title += f", filter: {' & '.join(bits)}"
    title += ")"

    table = Table(title=title, show_header=True, header_style="bold")
    table.add_column("ID", style="dim")
    table.add_column("When")
    table.add_column("Dur", justify="right")
    table.add_column("Method")
    table.add_column("URL")
    table.add_column("Status")
    table.add_column("Top")
    table.add_column("#", justify="right")
    for row in rows:
        when = datetime.fromtimestamp(row["created_at"]).strftime("%Y-%m-%d %H:%M")
        dur = ""
        if row.get("completed_at"):
            dur = f"{row['completed_at'] - row['created_at']:.1f}s"
        sev = row.get("top_severity") or "-"
        sev_colour = SEV_COLOUR.get(sev, "white")
        table.add_row(
            row["id"][:8],
            when,
            dur,
            row["method"],
            row["url"],
            row["status"],
            f"[{sev_colour}]{sev}[/{sev_colour}]",
            str(row.get("finding_count", 0)),
        )
    console.print(table)


def _resolve_scan_id(scan_id: str) -> tuple[str, dict]:
    r = httpx.get(f"{BASE_URL}/api/scans/{scan_id}", timeout=5.0)
    if r.status_code == 200:
        return scan_id, r.json()
    listing = httpx.get(f"{BASE_URL}/api/scans", timeout=5.0, params={"limit": 200}).json()
    matches = [s for s in listing if s["id"].startswith(scan_id)]
    if len(matches) == 1:
        full = matches[0]["id"]
        r = httpx.get(f"{BASE_URL}/api/scans/{full}", timeout=5.0)
        return full, r.json()
    if len(matches) > 1:
        console.print(f"[red]Ambiguous ID[/red] '{scan_id}': matches {len(matches)} scans.")
        sys.exit(4)
    console.print(f"[red]No scan found[/red] with ID starting '{scan_id}'.")
    sys.exit(4)


def _do_show(scan_id: str, open_browser: bool = False) -> None:
    _ensure_daemon()
    scan_id, status = _resolve_scan_id(scan_id)
    if status["status"] != "done":
        console.print(f"[yellow]Scan {scan_id[:8]} is {status['status']}[/yellow]")
        if status.get("error"):
            console.print(f"[red]Error:[/red] {status['error']}")
        return

    report = httpx.get(f"{BASE_URL}/api/scans/{scan_id}/report", timeout=5.0).json()

    target = report.get("target", {})
    console.print(f"[bold]{target.get('method', 'GET')} {target.get('url', '')}[/bold]")
    started = report.get("started_at")
    finished = report.get("finished_at")
    if started and finished:
        try:
            dt_s = datetime.fromisoformat(started)
            dt_f = datetime.fromisoformat(finished)
            secs = (dt_f - dt_s).total_seconds()
            console.print(
                f"[dim]scan {scan_id[:8]}   started {dt_s.strftime('%Y-%m-%d %H:%M:%S')}"
                f"   duration {secs:.1f}s   {len(report.get('checks_run', []))} checks[/dim]"
            )
        except Exception:
            pass

    summary = report.get("executive_summary")
    if summary:
        console.print()
        console.print("[bold]Executive summary[/bold]")
        trimmed = summary if len(summary) <= 400 else summary[:400].rstrip() + "..."
        console.print(trimmed)

    console.print()
    _print_report_summary(report)

    html_path = status.get("html_path")
    pdf_path = status.get("pdf_path")
    if html_path and Path(html_path).exists():
        console.print(f"[green]HTML:[/green] {html_path}")
        if open_browser:
            webbrowser.open(Path(html_path).as_uri())
    if pdf_path and Path(pdf_path).exists():
        console.print(f"[green]PDF:[/green]  {pdf_path}")


def _do_delete(scan_id: str, assume_yes: bool = False) -> None:
    _ensure_daemon()
    full_id, status = _resolve_scan_id(scan_id)

    listing = httpx.get(f"{BASE_URL}/api/scans", timeout=5.0, params={"limit": 200}).json()
    summary = next((s for s in listing if s["id"] == full_id), None)

    if not assume_yes:
        label = full_id[:8]
        if summary:
            label += f"  {summary['method']} {summary['url']}"
        console.print(f"Delete scan {label}? [y/N] ", end="")
        try:
            answer = input().strip().lower()
        except (EOFError, KeyboardInterrupt):
            console.print()
            answer = ""
        if answer not in {"y", "yes"}:
            console.print("[dim]cancelled[/dim]")
            return

    r = httpx.delete(f"{BASE_URL}/api/scans/{full_id}", timeout=5.0)
    if r.status_code == 404:
        console.print(f"[red]No scan[/red] with ID '{scan_id}'.")
        sys.exit(4)
    r.raise_for_status()
    console.print(f"[green]Deleted[/green] scan {full_id[:8]}.")


def _do_scan(args: argparse.Namespace) -> None:
    _ensure_daemon()

    body_val: object | None = args.body
    if args.body:
        try:
            body_val = jsonlib.loads(args.body)
        except jsonlib.JSONDecodeError:
            pass

    payload = {
        "url": args.url,
        "method": args.method,
        "token": args.token,
        "token_b": args.token_b,
        "body": body_val,
        "aggressive": not args.safe,
        "llm_enabled": args.llm,
        "only": args.only.split(",") if args.only else None,
        "skip": args.skip.split(",") if args.skip else None,
    }

    console.print(f"[bold]Scanning[/bold] {args.method} {args.url}")
    if args.safe:
        console.print("[yellow]Safe mode[/yellow]: brute-force and mutation attacks disabled")

    r = httpx.post(f"{BASE_URL}/api/scan", json=payload, timeout=30.0)
    r.raise_for_status()
    scan_id = r.json()["scan_id"]
    console.print(f"[dim]scan_id: {scan_id}[/dim]")

    with console.status("[bold cyan]Running checks...[/bold cyan]"):
        while True:
            time.sleep(0.5)
            s = httpx.get(f"{BASE_URL}/api/scans/{scan_id}", timeout=5.0).json()
            if s["status"] in {"done", "error"}:
                break

    if s["status"] == "error":
        console.print(f"[red]Scan failed[/red]: {s.get('error')}")
        sys.exit(2)

    report = httpx.get(f"{BASE_URL}/api/scans/{scan_id}/report", timeout=10.0).json()
    _print_report_summary(report)

    html_path_str = s.get("html_path")
    pdf_path_str = s.get("pdf_path")
    html_path = Path(html_path_str) if html_path_str else None
    pdf_path = Path(pdf_path_str) if pdf_path_str else None

    if html_path and html_path.exists():
        console.print(f"[green]HTML report:[/green] {html_path}")
    if pdf_path and pdf_path.exists():
        console.print(f"[green]PDF report:[/green]  {pdf_path}")
    elif args.pdf:
        console.print("[yellow]PDF requested but not generated[/yellow] (WeasyPrint deps may be missing - `brew install pango` on macOS).")

    if args.open_browser and html_path and html_path.exists():
        webbrowser.open(html_path.as_uri())

    counts = report.get("severity_counts", {})
    if counts.get("CRITICAL", 0) + counts.get("HIGH", 0) > 0:
        sys.exit(1)


def _print_report_summary(report: dict) -> None:
    counts = report.get("severity_counts", {})
    table = Table(title="Scan Summary", show_header=True, header_style="bold")
    table.add_column("Severity", justify="left")
    table.add_column("Count", justify="right")
    for label in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        colour = SEV_COLOUR[label]
        table.add_row(f"[{colour}]{label}[/{colour}]", str(counts.get(label, 0)))
    console.print(table)

    findings = report.get("findings", [])
    clean_checks = [r for r in report.get("check_results", []) if r.get("status") == "clean"]
    if clean_checks:
        console.print()
        console.print(f"[green]No issue found in {len(clean_checks)} completed checks.[/green]")
        for result in clean_checks:
            console.print(f"  [dim]✓ {result['check']}: {result['method']}[/dim]")
    if findings:
        console.print()
        console.print(f"[bold]Findings ({len(findings)})[/bold]")
        for f in sorted(findings, key=lambda x: SEV_ORDER.get(x["severity"], 0), reverse=True):
            colour = SEV_COLOUR.get(f["severity"], "white")
            console.print(
                f"  [{colour}][{f['severity']:<8}][/{colour}] {f['title']}  [dim]({f['check']})[/dim]"
            )


if __name__ == "__main__":
    app()
