from __future__ import annotations

import threading
import webbrowser
from datetime import datetime
from pathlib import Path
from typing import Any

import customtkinter as ctk

from ...paths import REPORTS_DIR
from ..api_client import ApiClient
from ..state import AppState
from ..theme import BG_CARD, BG_MAIN, FG_MUTED, SEVERITY_COLOURS
from ..widgets.finding_card import FindingCard


SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


class ReportsScreen(ctk.CTkFrame):
    def __init__(self, master, state: AppState, api: ApiClient) -> None:
        super().__init__(master, fg_color=BG_MAIN)
        self._state = state
        self._api = api
        self._spinner_after: str | None = None
        self._spinner_ticks = 0

        self._scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        self._scroll.pack(fill="both", expand=True, padx=24, pady=20)

        self._state.subscribe("scan_status", self._on_scan_status)
        self._state.subscribe("report_loaded", self._on_report_loaded)
        self._render()
        self._resume_if_needed()

    def _resume_if_needed(self) -> None:
        scan_id = self._state.scan_id
        if not scan_id:
            return
        already_shown = (
            self._state.report is not None
            and self._state.report_scan_id == scan_id
        )
        if already_shown:
            return
        if self._state.scan_status in {"queued", "running", "loading"}:
            self._poll(scan_id)
        elif self._state.scan_status == "done":
            self.load_scan(scan_id)

    def destroy(self) -> None:
        self._state.unsubscribe("scan_status", self._on_scan_status)
        self._state.unsubscribe("report_loaded", self._on_report_loaded)
        self._stop_spinner()
        super().destroy()

    def start_polling_scan(self, scan_id: str) -> None:
        self._state.set_scan_status(scan_id, "queued")
        self._poll(scan_id)

    def load_scan(self, scan_id: str) -> None:
        self._state.set_scan_status(scan_id, "loading")

        def worker():
            try:
                report = self._api.get_report(scan_id)
                status = self._api.get_status(scan_id)
            except Exception as exc:
                msg = str(exc)
                self._safe_after(lambda m=msg: self._show_error(m))
                return
            html_path = status.get("html_path") if isinstance(status, dict) else None
            pdf_path = status.get("pdf_path") if isinstance(status, dict) else None
            self._safe_after(
                lambda: self._state.set_report(scan_id, report, html_path, pdf_path)
            )
        threading.Thread(target=worker, daemon=True).start()

    def _poll(self, scan_id: str) -> None:
        def worker():
            try:
                s = self._api.get_status(scan_id)
            except Exception as exc:
                msg = str(exc)
                self._safe_after(lambda m=msg: self._show_error(m))
                return
            status = s.get("status", "?")
            self._safe_after(lambda st=status: self._state.set_scan_status(scan_id, st))
            if status == "done":
                self._safe_after(lambda: self.load_scan(scan_id))
            elif status == "error":
                err = s.get("error") or "scan failed"
                self._safe_after(lambda m=err: self._show_error(m))
            else:
                self._safe_after(lambda: self._poll(scan_id), delay_ms=700)
        threading.Thread(target=worker, daemon=True).start()

    def _safe_after(self, callback, delay_ms: int = 0) -> None:
        try:
            if self.winfo_exists():
                self.after(delay_ms, callback)
        except Exception:
            pass


    def _on_scan_status(self) -> None:
        self._render()

    def _on_report_loaded(self) -> None:
        self._render()

    def _render(self) -> None:
        self._stop_spinner()
        for w in self._scroll.winfo_children():
            w.destroy()

        status = self._state.scan_status
        report = self._state.report

        if status in {"queued", "running", "loading"} and (
            report is None or self._state.report_scan_id != self._state.scan_id
        ):
            self._render_scanning()
            return

        if report is None:
            self._render_empty()
            return

        self._render_report(report)

    def _render_empty(self) -> None:
        wrap = ctk.CTkFrame(self._scroll, fg_color="transparent")
        wrap.pack(expand=True, pady=80)
        ctk.CTkLabel(
            wrap, text="No scan loaded",
            font=ctk.CTkFont(size=20, weight="bold"),
        ).pack(pady=(0, 6))
        ctk.CTkLabel(
            wrap,
            text="Start one from New Scan or pick one from History.",
            text_color=FG_MUTED,
            font=ctk.CTkFont(size=12),
        ).pack()

    def _render_scanning(self) -> None:
        card = ctk.CTkFrame(self._scroll, fg_color=BG_CARD, corner_radius=8)
        card.pack(fill="x", pady=(60, 0))

        ctk.CTkLabel(
            card, text="Scanning",
            font=ctk.CTkFont(size=18, weight="bold"),
        ).pack(pady=(20, 4))

        target = self._state.target
        target_line = ""
        if target is not None:
            target_line = f"{target.method} {target.url}"
        ctk.CTkLabel(
            card, text=target_line,
            text_color=FG_MUTED,
            font=ctk.CTkFont(family="Menlo", size=11),
        ).pack(pady=(0, 6))

        self._spinner_label = ctk.CTkLabel(
            card, text=".",
            text_color="#60a5fa",
            font=ctk.CTkFont(size=22, weight="bold"),
        )
        self._spinner_label.pack(pady=(0, 16))

        status_line = self._state.scan_status or "waiting"
        ctk.CTkLabel(
            card,
            text=f"status: {status_line}    scan id: {(self._state.scan_id or '-')[:8]}",
            text_color=FG_MUTED,
            font=ctk.CTkFont(size=10),
        ).pack(pady=(0, 10))

        actions = ctk.CTkFrame(card, fg_color="transparent")
        actions.pack(pady=(0, 16))
        ctk.CTkButton(
            actions, text="Check status", width=120, height=28,
            command=self._resume_if_needed,
        ).pack(side="left", padx=(0, 6))

        self._spinner_ticks = 0
        self._tick_spinner()

    def _tick_spinner(self) -> None:
        dots = "." * (1 + (self._spinner_ticks % 3))
        try:
            self._spinner_label.configure(text=dots)
        except Exception:
            return
        self._spinner_ticks += 1
        self._spinner_after = self.after(400, self._tick_spinner)

    def _stop_spinner(self) -> None:
        if self._spinner_after is not None:
            try:
                self.after_cancel(self._spinner_after)
            except Exception:
                pass
            self._spinner_after = None

    def _show_error(self, msg: str) -> None:
        self._stop_spinner()
        for w in self._scroll.winfo_children():
            w.destroy()
        card = ctk.CTkFrame(self._scroll, fg_color=BG_CARD, corner_radius=8)
        card.pack(fill="x", pady=(60, 0))
        ctk.CTkLabel(
            card, text="Scan failed",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color="#dc2626",
        ).pack(pady=(20, 6))
        ctk.CTkLabel(
            card, text=msg,
            text_color=FG_MUTED,
            wraplength=640, justify="left",
            font=ctk.CTkFont(size=11),
        ).pack(padx=20, pady=(0, 20))

    def _render_report(self, report: dict[str, Any]) -> None:
        target = report.get("target", {})
        counts = report.get("severity_counts", {})
        findings = report.get("findings", [])
        scan_id = self._state.report_scan_id or report.get("scan_id") or ""

        top = ctk.CTkFrame(self._scroll, fg_color="transparent")
        top.pack(fill="x", pady=(0, 10))
        ctk.CTkLabel(
            top, text="Report",
            font=ctk.CTkFont(size=22, weight="bold"),
            anchor="w",
        ).pack(side="left")

        actions = ctk.CTkFrame(top, fg_color="transparent")
        actions.pack(side="right")
        ctk.CTkButton(
            actions, text="Open HTML", width=110, height=30,
            command=lambda: self._open_file("html", scan_id),
        ).pack(side="left", padx=(0, 6))
        ctk.CTkButton(
            actions, text="Open PDF", width=110, height=30,
            fg_color="#334155", hover_color="#475569",
            command=lambda: self._open_file("pdf", scan_id),
        ).pack(side="left")

        meta = ctk.CTkFrame(self._scroll, fg_color=BG_CARD, corner_radius=8)
        meta.pack(fill="x", pady=(0, 12))

        ctk.CTkLabel(
            meta, text=f"{target.get('method', 'GET')} {target.get('url', '')}",
            font=ctk.CTkFont(family="Menlo", size=12),
            anchor="w",
        ).pack(fill="x", padx=12, pady=(10, 2))

        started = _fmt_time(report.get("started_at"))
        finished = _fmt_time(report.get("finished_at"))
        duration = _duration(report.get("started_at"), report.get("finished_at"))
        checks = len(report.get("checks_run", []))
        check_results = report.get("check_results", [])

        meta_line = f"scan {scan_id[:8]}    started {started}"
        if finished:
            meta_line += f"    finished {finished}"
        if duration:
            meta_line += f"    ({duration})"
        meta_line += f"    {checks} checks"

        ctk.CTkLabel(
            meta, text=meta_line,
            text_color=FG_MUTED, font=ctk.CTkFont(size=10),
            anchor="w",
        ).pack(fill="x", padx=12, pady=(0, 10))

        summary = report.get("executive_summary")
        if summary:
            exec_frame = ctk.CTkFrame(self._scroll, fg_color=BG_CARD, corner_radius=8)
            exec_frame.pack(fill="x", pady=(0, 12))
            ctk.CTkLabel(
                exec_frame, text="Executive summary",
                font=ctk.CTkFont(size=12, weight="bold"),
                text_color=FG_MUTED, anchor="w",
            ).pack(fill="x", padx=12, pady=(10, 4))
            ctk.CTkLabel(
                exec_frame, text=summary,
                wraplength=820, justify="left", anchor="w",
                font=ctk.CTkFont(size=12),
            ).pack(fill="x", padx=12, pady=(0, 12))

        chips = ctk.CTkFrame(self._scroll, fg_color="transparent")
        chips.pack(fill="x", pady=(0, 12))
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            colour = SEVERITY_COLOURS[sev]
            cnt = counts.get(sev, 0)
            chip = ctk.CTkFrame(chips, fg_color=colour, corner_radius=6)
            chip.pack(side="left", padx=(0, 8))
            ctk.CTkLabel(
                chip, text=f"  {sev}  {cnt}  ",
                text_color="white",
                font=ctk.CTkFont(size=11, weight="bold"),
            ).pack(padx=4, pady=4)

        prio = [f for f in findings if SEV_ORDER.get(f["severity"], 0) >= 3]
        if prio:
            action_card = ctk.CTkFrame(self._scroll, fg_color="#422006", corner_radius=8)
            action_card.pack(fill="x", pady=(0, 12))
            ctk.CTkLabel(
                action_card, text="Prioritised action list",
                font=ctk.CTkFont(size=12, weight="bold"),
                text_color="#fde68a", anchor="w",
            ).pack(fill="x", padx=12, pady=(10, 4))
            prio_sorted = sorted(
                prio, key=lambda x: SEV_ORDER.get(x["severity"], 0), reverse=True,
            )
            for i, f in enumerate(prio_sorted, 1):
                ctk.CTkLabel(
                    action_card,
                    text=f"{i}. [{f['severity']}] {f.get('title', '')}",
                    text_color="#fef3c7", anchor="w", justify="left",
                    wraplength=820,
                    font=ctk.CTkFont(size=11),
                ).pack(fill="x", padx=16, pady=1)
            ctk.CTkLabel(action_card, text="", height=4).pack()

        if check_results:
            coverage = ctk.CTkFrame(self._scroll, fg_color=BG_CARD, corner_radius=8)
            coverage.pack(fill="x", pady=(0, 12))
            ctk.CTkLabel(
                coverage, text="Check coverage",
                font=ctk.CTkFont(size=12, weight="bold"),
                text_color=FG_MUTED, anchor="w",
            ).pack(fill="x", padx=12, pady=(10, 4))
            for result in check_results:
                status = result.get("status", "")
                outcome = "No issue found" if status == "clean" else (
                    f"{result.get('finding_count', 0)} finding(s)" if status == "findings" else "Could not complete"
                )
                ctk.CTkLabel(
                    coverage,
                    text=f"{outcome} — {result.get('check', '')}\n{result.get('method', '')}",
                    wraplength=820, justify="left", anchor="w",
                    font=ctk.CTkFont(size=11),
                    text_color="#86efac" if status == "clean" else FG_MUTED,
                ).pack(fill="x", padx=12, pady=3)
            ctk.CTkLabel(coverage, text="", height=4).pack()

        ctk.CTkLabel(
            self._scroll,
            text=f"Findings ({len(findings)})",
            font=ctk.CTkFont(size=14, weight="bold"),
            anchor="w",
        ).pack(fill="x", pady=(4, 6))

        if not findings:
            ctk.CTkLabel(
                self._scroll, text="No findings. See Check coverage above for the tests performed.",
                text_color=FG_MUTED,
                font=ctk.CTkFont(size=12),
            ).pack(pady=20)
            return

        findings_sorted = sorted(
            findings, key=lambda x: SEV_ORDER.get(x["severity"], 0), reverse=True,
        )
        for f in findings_sorted:
            card = FindingCard(self._scroll, f)
            card.pack(fill="x", pady=4)

    def _open_file(self, kind: str, scan_id: str) -> None:
        if not scan_id:
            return
        stored = (
            self._state.report_html_path if kind == "html"
            else self._state.report_pdf_path
        )
        candidates: list[Path] = []
        if stored:
            candidates.append(Path(stored))
        candidates.append(REPORTS_DIR / f"{scan_id}.{kind}")
        for path in candidates:
            if path.exists():
                webbrowser.open(path.as_uri())
                return


def _fmt_time(value: str | None) -> str:
    if not value:
        return ""
    try:
        dt = datetime.fromisoformat(value)
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return value


def _duration(start: str | None, end: str | None) -> str:
    if not (start and end):
        return ""
    try:
        s = datetime.fromisoformat(start)
        e = datetime.fromisoformat(end)
        secs = (e - s).total_seconds()
        return f"{secs:.1f}s"
    except Exception:
        return ""
