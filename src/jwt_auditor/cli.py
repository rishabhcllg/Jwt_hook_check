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
    ("--llm-model NAME", "Override Ollama model (default gemma:4b)"),
    ("--pdf", "Also generate PDF alongside HTML"),
    ("--open", "Open the rendered report in your browser"),
    ("--list", "List past scans from the database"),
    ("--show ID", "Print / open a past scan report"),
    ("--delete ID", "Remove a scan from the database + delete its report files"),
    ("--serve", "Run the daemon in the foreground (for debugging)"),
    ("--stop", "Stop the background daemon"),
    ("--flags", "Print every flag with a one-line description"),
    ("--man", "Print the full manual"),
    ("--version", "Print version"),
]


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
    p.add_argument("--llm-model", dest="llm_model", default="gemma:4b")
    p.add_argument("--pdf", action="store_true")
    p.add_argument("--open", dest="open_browser", action="store_true")

    p.add_argument("--list", dest="list_scans", action="store_true")
    p.add_argument("--show", metavar="ID")
    p.add_argument("--delete", metavar="ID")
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
        _do_list()
        return
    if args.show:
        _do_show(args.show, open_browser=args.open_browser)
        return
    if args.delete:
        _do_delete(args.delete)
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


def _do_list() -> None:
    _ensure_daemon()
    r = httpx.get(f"{BASE_URL}/api/scans", timeout=5.0)
    r.raise_for_status()
    rows = r.json()
    if not rows:
        console.print("[dim]No scans yet. Run `auditor --url URL --token JWT` to create one.[/dim]")
        return
    table = Table(title=f"Recent scans ({len(rows)})", show_header=True, header_style="bold")
    table.add_column("ID", style="dim")
    table.add_column("When")
    table.add_column("Method")
    table.add_column("URL")
    table.add_column("Status")
    table.add_column("Top")
    table.add_column("#")
    for row in rows:
        when = datetime.fromtimestamp(row["created_at"]).strftime("%Y-%m-%d %H:%M")
        sev = row.get("top_severity") or "-"
        sev_colour = {"CRITICAL": "red", "HIGH": "orange3", "MEDIUM": "yellow",
                      "LOW": "cyan", "INFO": "dim"}.get(sev, "white")
        table.add_row(
            row["id"][:8],
            when,
            row["method"],
            row["url"],
            row["status"],
            f"[{sev_colour}]{sev}[/{sev_colour}]",
            str(row.get("finding_count", 0)),
        )
    console.print(table)


def _do_show(scan_id: str, open_browser: bool = False) -> None:
    _ensure_daemon()
    r = httpx.get(f"{BASE_URL}/api/scans/{scan_id}", timeout=5.0)
    if r.status_code == 404:
        listing = httpx.get(f"{BASE_URL}/api/scans", timeout=5.0).json()
        matches = [s for s in listing if s["id"].startswith(scan_id)]
        if len(matches) == 1:
            scan_id = matches[0]["id"]
            r = httpx.get(f"{BASE_URL}/api/scans/{scan_id}", timeout=5.0)
        elif len(matches) > 1:
            console.print(f"[red]Ambiguous ID[/red] '{scan_id}': matches {len(matches)} scans.")
            sys.exit(4)
        else:
            console.print(f"[red]No scan found[/red] with ID starting '{scan_id}'.")
            sys.exit(4)
    status = r.json()
    if status["status"] != "done":
        console.print(f"[yellow]Scan {scan_id[:8]} is {status['status']}[/yellow]")
        if status.get("error"):
            console.print(f"[red]Error:[/red] {status['error']}")
        return

    report = httpx.get(f"{BASE_URL}/api/scans/{scan_id}/report", timeout=5.0).json()
    _print_report_summary(report)

    html_path = PROJECT_ROOT / "public" / "reports" / f"{scan_id}.html"
    if html_path.exists():
        console.print(f"[green]HTML:[/green] {html_path}")
        if open_browser:
            webbrowser.open(html_path.as_uri())
    pdf_path = PROJECT_ROOT / "public" / "reports" / f"{scan_id}.pdf"
    if pdf_path.exists():
        console.print(f"[green]PDF:[/green]  {pdf_path}")


def _do_delete(scan_id: str) -> None:
    _ensure_daemon()
    r = httpx.delete(f"{BASE_URL}/api/scans/{scan_id}", timeout=5.0)
    if r.status_code == 404:
        console.print(f"[red]No scan[/red] with ID '{scan_id}'.")
        sys.exit(4)
    r.raise_for_status()
    console.print(f"[green]Deleted[/green] scan {scan_id[:8]}.")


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

    html_path = PROJECT_ROOT / "public" / "reports" / f"{scan_id}.html"
    pdf_path = PROJECT_ROOT / "public" / "reports" / f"{scan_id}.pdf"
    if html_path.exists():
        console.print(f"[green]HTML report:[/green] {html_path}")
    if pdf_path.exists():
        console.print(f"[green]PDF report:[/green]  {pdf_path}")
    elif args.pdf:
        console.print("[yellow]PDF requested but not generated[/yellow] (WeasyPrint deps may be missing - `brew install pango` on macOS).")

    if args.open_browser and html_path.exists():
        webbrowser.open(html_path.as_uri())

    counts = report.get("severity_counts", {})
    if counts.get("CRITICAL", 0) + counts.get("HIGH", 0) > 0:
        sys.exit(1)


def _print_report_summary(report: dict) -> None:
    counts = report.get("severity_counts", {})
    table = Table(title="Scan Summary", show_header=True, header_style="bold")
    table.add_column("Severity", justify="left")
    table.add_column("Count", justify="right")
    for label, colour in [
        ("CRITICAL", "red"), ("HIGH", "orange3"),
        ("MEDIUM", "yellow"), ("LOW", "cyan"), ("INFO", "dim"),
    ]:
        table.add_row(f"[{colour}]{label}[/{colour}]", str(counts.get(label, 0)))
    console.print(table)

    findings = report.get("findings", [])
    if findings:
        console.print()
        sev_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
        for f in sorted(findings, key=lambda x: sev_order.get(x["severity"], 0), reverse=True):
            colour = {
                "CRITICAL": "red", "HIGH": "orange3", "MEDIUM": "yellow",
                "LOW": "cyan", "INFO": "dim",
            }[f["severity"]]
            console.print(f"[{colour}][{f['severity']}][/{colour}] {f['title']}  [dim]({f['check']})[/dim]")


if __name__ == "__main__":
    app()
