from __future__ import annotations

import argparse
import sys
import time

from rich.console import Console
from rich.table import Table

from . import daemon
from .desktop import server_control


console = Console()


AUDITOR_LABEL = "auditor daemon"


def _services_status() -> list[tuple[str, int, bool, str]]:
    rows: list[tuple[str, int, bool, str]] = []
    rows.append((
        AUDITOR_LABEL,
        daemon.DEFAULT_PORT,
        daemon.health_ok(),
        f"http://127.0.0.1:{daemon.DEFAULT_PORT}",
    ))
    for app in server_control.DEMO_APPS:
        rows.append((
            app.label,
            app.port,
            server_control.is_running(app.port),
            f"http://127.0.0.1:{app.port}",
        ))
    return rows


def _print_status_table(rows: list[tuple[str, int, bool, str]]) -> None:
    table = Table(show_header=True, header_style="bold", title="Services")
    table.add_column("Service")
    table.add_column("Port", justify="right")
    table.add_column("URL")
    table.add_column("Status")
    for name, port, running, url in rows:
        badge = "[green]running[/green]" if running else "[dim]stopped[/dim]"
        table.add_row(name, str(port), url, badge)
    console.print(table)


def _print_credentials() -> None:
    table = Table(show_header=True, header_style="bold", title="Default credentials (all bundled demos)")
    table.add_column("User")
    table.add_column("Password")
    table.add_row("user-1", "pass1")
    table.add_row("user-2", "pass2")
    console.print(table)


def _print_quick_usage() -> None:
    console.print()
    console.print("[bold]Quick usage[/bold]")
    console.print("  Fetch tokens:  [cyan]curl http://127.0.0.1:5556/tokens[/cyan]")
    console.print("  Login:         [cyan]curl -X POST http://127.0.0.1:5556/login -H 'Content-Type: application/json' -d '{\"username\":\"user-1\",\"password\":\"pass1\"}'[/cyan]")
    console.print("  CLI scan:      [cyan]./auditor --url http://127.0.0.1:5556/accounts/1002 --token JWT[/cyan]")
    console.print("  Desktop GUI:   [cyan]./auditor-app[/cyan]")


def _start_all() -> None:
    console.print("[bold cyan]Starting services...[/bold cyan]")

    started_daemon = False
    if not daemon.health_ok():
        console.print(f"  starting {AUDITOR_LABEL}...")
        try:
            daemon.ensure_running()
            started_daemon = True
        except RuntimeError as exc:
            console.print(f"  [red]{AUDITOR_LABEL} failed:[/red] {exc}")
    else:
        console.print(f"  {AUDITOR_LABEL} already running")

    for app in server_control.DEMO_APPS:
        if server_control.is_running(app.port):
            console.print(f"  {app.label} already running on :{app.port}")
            continue
        console.print(f"  starting {app.label} on :{app.port}...")
        ok, msg = server_control.start(app.slug)
        if not ok:
            console.print(f"    [red]failed:[/red] {msg}")

    time.sleep(1.0)
    for app in server_control.DEMO_APPS:
        deadline = time.monotonic() + 4.0
        while time.monotonic() < deadline:
            if server_control.is_running(app.port):
                break
            time.sleep(0.2)

    console.print()
    _print_status_table(_services_status())
    console.print()
    _print_credentials()
    _print_quick_usage()


def _stop_all() -> None:
    console.print("[bold cyan]Stopping services...[/bold cyan]")

    for app in server_control.DEMO_APPS:
        if not server_control.is_running(app.port):
            console.print(f"  {app.label} was not running")
            continue
        ok, msg = server_control.stop(app.slug)
        if ok:
            console.print(f"  stopped {app.label} on :{app.port}")
        else:
            console.print(f"  [yellow]could not stop {app.label}:[/yellow] {msg}")

    if daemon.health_ok() or daemon.PID_FILE.exists():
        if daemon.stop():
            console.print(f"  stopped {AUDITOR_LABEL}")
        else:
            console.print(f"  [dim]{AUDITOR_LABEL}: no PID file, nothing to stop[/dim]")
    else:
        console.print(f"  {AUDITOR_LABEL} was not running")

    time.sleep(0.4)
    console.print()
    _print_status_table(_services_status())


def _print_status() -> None:
    _print_status_table(_services_status())
    console.print()
    _print_credentials()
    _print_quick_usage()


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="auditor-daemon",
        description="Lifecycle manager for the auditor daemon and bundled demo servers.",
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--start", action="store_true", help="Start daemon + all 4 demo servers")
    group.add_argument("--stop", action="store_true", help="Stop daemon + all 4 demo servers")
    group.add_argument("--status", action="store_true", help="Show what is running (default)")
    group.add_argument("--restart", action="store_true", help="Stop then start everything")

    args = parser.parse_args()
    if args.start:
        _start_all()
    elif args.stop:
        _stop_all()
    elif args.restart:
        _stop_all()
        console.print()
        _start_all()
    else:
        _print_status()


if __name__ == "__main__":
    main()
