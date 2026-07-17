from __future__ import annotations

import json
import threading
import webbrowser
from datetime import datetime
from pathlib import Path
from typing import Any

import customtkinter as ctk

from .. import __version__
from ..paths import REPORTS_DIR
from .api_client import ApiClient
from .theme import BG_CARD, BG_MAIN, BG_SIDEBAR, FG_MUTED, SEVERITY_COLOURS, STATUS_COLOURS
from .widgets.finding_card import FindingCard
from .widgets.jwt_inspector import JwtInspector

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


class AuditorApp(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        self.title(f"JWT & API Security Auditor  v{__version__}")
        self.geometry("1280x820")
        self.minsize(1000, 640)
        self.configure(fg_color=BG_MAIN)

        self.api = ApiClient()
        self._current_scan_id: str | None = None
        self._current_report: dict[str, Any] | None = None

        self._build_layout()
        self._start_daemon_and_refresh()
        self._schedule_health_poll()


    def _build_layout(self) -> None:
        self.grid_columnconfigure(0, weight=0, minsize=280)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self._build_sidebar()
        self._build_main_area()
        self._build_statusbar()

    def _build_sidebar(self) -> None:
        sidebar = ctk.CTkFrame(self, fg_color=BG_SIDEBAR, corner_radius=0)
        sidebar.grid(row=0, column=0, sticky="nsew")
        sidebar.grid_rowconfigure(1, weight=1)
        sidebar.grid_columnconfigure(0, weight=1)

        header = ctk.CTkFrame(sidebar, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", padx=12, pady=(14, 8))
        ctk.CTkLabel(
            header,
            text="Recent scans",
            font=ctk.CTkFont(size=14, weight="bold"),
        ).pack(side="left")
        ctk.CTkButton(
            header,
            text="↻",
            width=28,
            height=24,
            fg_color="transparent",
            hover_color="#1e293b",
            command=self._refresh_history,
        ).pack(side="right")

        self._history_frame = ctk.CTkScrollableFrame(sidebar, fg_color="transparent")
        self._history_frame.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 8))

    def _build_main_area(self) -> None:
        main = ctk.CTkFrame(self, fg_color=BG_MAIN, corner_radius=0)
        main.grid(row=0, column=1, sticky="nsew")
        main.grid_columnconfigure(0, weight=1)
        main.grid_rowconfigure(1, weight=1)

        form = ctk.CTkFrame(main, fg_color=BG_CARD, corner_radius=8)
        form.grid(row=0, column=0, sticky="ew", padx=16, pady=(16, 8))
        form.grid_columnconfigure(1, weight=1)

        def label(text, row, col=0):
            return ctk.CTkLabel(form, text=text, font=ctk.CTkFont(size=11, weight="bold"),
                                text_color=FG_MUTED, anchor="w").grid(
                row=row, column=col, sticky="w", padx=(12, 6), pady=(6, 2))

        label("Method", 0, 0)
        self._method_var = ctk.StringVar(value="GET")
        ctk.CTkOptionMenu(
            form, variable=self._method_var,
            values=["GET", "POST", "PUT", "PATCH", "DELETE"], width=110,
        ).grid(row=1, column=0, padx=(12, 6), pady=(0, 8), sticky="w")

        label("Target URL", 0, 1)
        self._url_entry = ctk.CTkEntry(
            form, placeholder_text="http://localhost:5555/me",
            font=ctk.CTkFont(family="Menlo", size=12),
        )
        self._url_entry.grid(row=1, column=1, padx=(6, 12), pady=(0, 8), sticky="ew")
        self._url_entry.insert(0, "http://localhost:5555/me")

        label("JWT (user A)", 2, 0)
        self._token_a = ctk.CTkTextbox(
            form, height=68, font=ctk.CTkFont(family="Menlo", size=10),
        )
        self._token_a.grid(row=3, column=0, columnspan=2, padx=12, pady=(0, 4), sticky="ew")
        self._token_a.bind("<KeyRelease>", lambda e: self._on_token_change())

        self._jwt_inspector = JwtInspector(form, ai_fetcher=self.api.inspect_jwt)
        self._jwt_inspector.grid(row=4, column=0, columnspan=2, padx=12, pady=(0, 8), sticky="ew")

        label("JWT (user B) - optional, enables two-token BOLA", 5, 0)
        self._token_b = ctk.CTkTextbox(
            form, height=48, font=ctk.CTkFont(family="Menlo", size=10),
        )
        self._token_b.grid(row=6, column=0, columnspan=2, padx=12, pady=(0, 8), sticky="ew")

        label("Body (JSON, for POST/PUT/PATCH)", 7, 0)
        self._body = ctk.CTkTextbox(
            form, height=48, font=ctk.CTkFont(family="Menlo", size=10),
        )
        self._body.grid(row=8, column=0, columnspan=2, padx=12, pady=(0, 8), sticky="ew")

        opts = ctk.CTkFrame(form, fg_color="transparent")
        opts.grid(row=9, column=0, columnspan=2, sticky="ew", padx=12, pady=(0, 12))

        self._aggressive_var = ctk.BooleanVar(value=True)
        self._llm_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(opts, text="Aggressive (brute-force + mutations)",
                        variable=self._aggressive_var).pack(side="left", padx=(0, 12))
        ctk.CTkCheckBox(opts, text="Enrich with local Ollama",
                        variable=self._llm_var).pack(side="left")

        self._run_btn = ctk.CTkButton(
            opts, text="Run scan", command=self._on_run_clicked,
            width=140, height=32, font=ctk.CTkFont(size=13, weight="bold"),
        )
        self._run_btn.pack(side="right")

        self._results_frame = ctk.CTkFrame(main, fg_color=BG_MAIN, corner_radius=0)
        self._results_frame.grid(row=1, column=0, sticky="nsew", padx=16, pady=(0, 8))
        self._results_frame.grid_columnconfigure(0, weight=1)
        self._results_frame.grid_rowconfigure(1, weight=1)

        self._summary_bar = ctk.CTkFrame(self._results_frame, fg_color=BG_CARD, height=48, corner_radius=6)
        self._summary_bar.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        self._render_summary(None)

        self._findings_scroll = ctk.CTkScrollableFrame(
            self._results_frame, fg_color="transparent", label_text="",
        )
        self._findings_scroll.grid(row=1, column=0, sticky="nsew")

    def _build_statusbar(self) -> None:
        bar = ctk.CTkFrame(self, fg_color=BG_SIDEBAR, height=28, corner_radius=0)
        bar.grid(row=1, column=0, columnspan=2, sticky="ew")
        self._status_label = ctk.CTkLabel(
            bar, text="idle", text_color=FG_MUTED, anchor="w",
            font=ctk.CTkFont(size=10),
        )
        self._status_label.pack(side="left", padx=10, pady=4)

        self._ollama_dot = ctk.CTkLabel(bar, text="●", text_color="#64748b",
                                        font=ctk.CTkFont(size=14))
        self._ollama_dot.pack(side="right", padx=(0, 4))
        ctk.CTkLabel(bar, text="Ollama", text_color=FG_MUTED,
                     font=ctk.CTkFont(size=10)).pack(side="right", padx=(0, 4))


    def _start_daemon_and_refresh(self) -> None:
        self._set_status("starting daemon...")

        def worker():
            try:
                self.api.ensure_daemon()
                self.after(0, lambda: self._set_status("connected"))
                self.after(0, self._refresh_history)
            except Exception as exc:
                self.after(0, lambda: self._set_status(f"daemon error: {exc}"))

        threading.Thread(target=worker, daemon=True).start()

    def _schedule_health_poll(self) -> None:
        def worker():
            health = self.api.health()
            colour = "#16a34a" if health and health.get("ollama_available") else "#475569"
            self.after(0, lambda: self._ollama_dot.configure(text_color=colour))
        threading.Thread(target=worker, daemon=True).start()
        self.after(10000, self._schedule_health_poll)


    def _refresh_history(self) -> None:
        def worker():
            try:
                scans = self.api.list_scans(limit=100)
            except Exception:
                scans = []
            self.after(0, lambda: self._render_history(scans))
        threading.Thread(target=worker, daemon=True).start()

    def _render_history(self, scans: list[dict[str, Any]]) -> None:
        for w in self._history_frame.winfo_children():
            w.destroy()

        if not scans:
            ctk.CTkLabel(self._history_frame, text="No scans yet.",
                         text_color=FG_MUTED).pack(pady=20)
            return

        for s in scans:
            self._render_history_row(s)

    def _render_history_row(self, s: dict[str, Any]) -> None:
        row = ctk.CTkFrame(self._history_frame, fg_color=BG_CARD, corner_radius=6)
        row.pack(fill="x", pady=3, padx=2)

        top = ctk.CTkFrame(row, fg_color="transparent")
        top.pack(fill="x", padx=8, pady=(6, 2))
        when = datetime.fromtimestamp(s["created_at"]).strftime("%m-%d %H:%M")
        ctk.CTkLabel(top, text=when, font=ctk.CTkFont(size=10), text_color=FG_MUTED).pack(side="left")
        status = s.get("status", "?")
        ctk.CTkLabel(top, text=status, text_color=STATUS_COLOURS.get(status, FG_MUTED),
                     font=ctk.CTkFont(size=10, weight="bold")).pack(side="right")

        url = s.get("url", "")
        display_url = url if len(url) < 34 else url[:31] + "..."
        ctk.CTkLabel(row, text=f"{s.get('method','')} {display_url}",
                     font=ctk.CTkFont(family="Menlo", size=11), anchor="w").pack(
            fill="x", padx=8, pady=(0, 2))

        bottom = ctk.CTkFrame(row, fg_color="transparent")
        bottom.pack(fill="x", padx=8, pady=(0, 6))
        sev = s.get("top_severity") or "-"
        colour = SEVERITY_COLOURS.get(sev, FG_MUTED)
        ctk.CTkLabel(
            bottom, text=f" {sev} ", fg_color=colour, text_color="white",
            corner_radius=3, font=ctk.CTkFont(size=9, weight="bold"),
        ).pack(side="left")
        ctk.CTkLabel(bottom, text=f"{s.get('finding_count', 0)} findings",
                     text_color=FG_MUTED, font=ctk.CTkFont(size=10)).pack(side="left", padx=(6, 0))

        ctk.CTkButton(bottom, text="Open", width=48, height=22,
                      command=lambda sid=s["id"]: self._load_scan(sid)).pack(side="right")


    def _on_token_change(self) -> None:
        token = self._token_a.get("1.0", "end").strip()
        self._jwt_inspector.update_token(token)

    def _on_run_clicked(self) -> None:
        url = self._url_entry.get().strip()
        token = self._token_a.get("1.0", "end").strip()
        token_b = self._token_b.get("1.0", "end").strip() or None
        body_raw = self._body.get("1.0", "end").strip()
        body: Any = None
        if body_raw:
            try:
                body = json.loads(body_raw)
            except json.JSONDecodeError:
                body = body_raw

        if not url or not token:
            self._set_status("URL and JWT are required")
            return

        payload = {
            "url": url,
            "method": self._method_var.get(),
            "token": token,
            "token_b": token_b,
            "body": body,
            "aggressive": self._aggressive_var.get(),
            "llm_enabled": self._llm_var.get(),
        }
        self._run_btn.configure(state="disabled", text="Running...")
        self._set_status("submitting scan...")

        def worker():
            try:
                scan_id = self.api.create_scan(payload)
            except Exception as exc:
                self.after(0, lambda: self._scan_failed(str(exc)))
                return
            self.after(0, lambda: self._poll_scan(scan_id))

        threading.Thread(target=worker, daemon=True).start()

    def _poll_scan(self, scan_id: str) -> None:
        def worker():
            try:
                s = self.api.get_status(scan_id)
            except Exception as exc:
                self.after(0, lambda: self._scan_failed(str(exc)))
                return
            status = s.get("status")
            self.after(0, lambda: self._set_status(f"scan {scan_id[:8]} {status}"))
            if status in {"done", "error"}:
                self.after(0, lambda: self._scan_completed(scan_id, s))
            else:
                self.after(600, lambda: self._poll_scan(scan_id))

        threading.Thread(target=worker, daemon=True).start()

    def _scan_completed(self, scan_id: str, status: dict[str, Any]) -> None:
        self._run_btn.configure(state="normal", text="Run scan")
        self._refresh_history()
        if status.get("status") == "error":
            self._scan_failed(status.get("error") or "unknown error")
            return
        self._load_scan(scan_id)

    def _scan_failed(self, msg: str) -> None:
        self._run_btn.configure(state="normal", text="Run scan")
        self._set_status(f"failed: {msg}")

    def _load_scan(self, scan_id: str) -> None:
        self._set_status(f"loading {scan_id[:8]}...")

        def worker():
            try:
                report = self.api.get_report(scan_id)
            except Exception as exc:
                self.after(0, lambda: self._set_status(f"load failed: {exc}"))
                return
            self.after(0, lambda: self._render_report(scan_id, report))

        threading.Thread(target=worker, daemon=True).start()

    def _render_report(self, scan_id: str, report: dict[str, Any]) -> None:
        self._current_scan_id = scan_id
        self._current_report = report
        self._render_summary(report)

        for w in self._findings_scroll.winfo_children():
            w.destroy()

        findings = report.get("findings", [])
        if not findings:
            ctk.CTkLabel(self._findings_scroll, text="No findings.",
                         text_color=FG_MUTED).pack(pady=20)
        else:
            sev_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
            for f in sorted(findings, key=lambda x: sev_order.get(x["severity"], 0), reverse=True):
                card = FindingCard(self._findings_scroll, f)
                card.pack(fill="x", pady=4, padx=4)

        self._set_status(f"loaded {scan_id[:8]} - {len(findings)} findings")

    def _render_summary(self, report: dict[str, Any] | None) -> None:
        for w in self._summary_bar.winfo_children():
            w.destroy()

        counts = (report or {}).get("severity_counts", {})
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            colour = SEVERITY_COLOURS[sev]
            cnt = counts.get(sev, 0)
            chip = ctk.CTkFrame(self._summary_bar, fg_color=colour, corner_radius=4)
            chip.pack(side="left", padx=(8, 4), pady=8)
            ctk.CTkLabel(
                chip, text=f" {sev}  {cnt} ",
                text_color="white",
                font=ctk.CTkFont(size=11, weight="bold"),
            ).pack(padx=4, pady=2)

        actions = ctk.CTkFrame(self._summary_bar, fg_color="transparent")
        actions.pack(side="right", padx=8)
        ctk.CTkButton(actions, text="Open HTML", width=100, height=28,
                      command=self._open_html).pack(side="left", padx=(0, 6))
        ctk.CTkButton(actions, text="Open PDF", width=90, height=28,
                      fg_color="#334155", hover_color="#475569",
                      command=self._open_pdf).pack(side="left")

    def _open_html(self) -> None:
        if not self._current_scan_id:
            return
        path = REPORTS_DIR / f"{self._current_scan_id}.html"
        if path.exists():
            webbrowser.open(Path(path).as_uri())
        else:
            self._set_status("HTML report file missing")

    def _open_pdf(self) -> None:
        if not self._current_scan_id:
            return
        path = REPORTS_DIR / f"{self._current_scan_id}.pdf"
        if path.exists():
            webbrowser.open(Path(path).as_uri())
        else:
            self._set_status("PDF not available (WeasyPrint deps missing?)")


    def _set_status(self, text: str) -> None:
        self._status_label.configure(text=text)


def main() -> None:
    app = AuditorApp()
    app.mainloop()


if __name__ == "__main__":
    main()
