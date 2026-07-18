from __future__ import annotations

import re
import threading
import webbrowser
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

import customtkinter as ctk

from ...paths import REPORTS_DIR
from ..api_client import ApiClient
from ..state import AppState
from ..theme import BG_CARD, BG_MAIN, FG_MUTED, SEVERITY_COLOURS
from ..widgets.finding_card import FindingCard


_TARGET_STEM = re.compile(r"^(?P<stem>[a-z0-9.\-]+?-\d+)\.(?:html|pdf)$")
SEV_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


class FilesScreen(ctk.CTkFrame):
    def __init__(self, master, state: AppState, api: ApiClient) -> None:
        super().__init__(master, fg_color=BG_MAIN)
        self._state = state
        self._api = api
        self._current_path: Path | None = None
        self._selected_row: ctk.CTkFrame | None = None
        self._scan_index: dict[str, dict[str, Any]] = {}

        self.grid_columnconfigure(0, weight=0, minsize=340)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self._build_left()
        self._build_right()
        self.refresh()

    def _build_left(self) -> None:
        left = ctk.CTkFrame(self, fg_color=BG_MAIN)
        left.grid(row=0, column=0, sticky="nsew", padx=(20, 8), pady=20)
        left.grid_rowconfigure(2, weight=1)
        left.grid_columnconfigure(0, weight=1)

        header = ctk.CTkFrame(left, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", pady=(0, 6))

        ctk.CTkLabel(
            header, text="Report files",
            font=ctk.CTkFont(size=18, weight="bold"),
            anchor="w",
        ).pack(side="left")

        self._count_label = ctk.CTkLabel(
            header, text="", text_color=FG_MUTED,
            font=ctk.CTkFont(size=11),
        )
        self._count_label.pack(side="left", padx=(8, 0))

        ctk.CTkButton(
            header, text="Refresh", width=80, height=26,
            command=self.refresh,
        ).pack(side="right")

        ctk.CTkLabel(
            left,
            text=f"{REPORTS_DIR}",
            text_color=FG_MUTED,
            font=ctk.CTkFont(family="Menlo", size=9),
            anchor="w",
            wraplength=310, justify="left",
        ).grid(row=1, column=0, sticky="ew", pady=(0, 8))

        self._list_frame = ctk.CTkScrollableFrame(left, fg_color="transparent")
        self._list_frame.grid(row=2, column=0, sticky="nsew")

    def _build_right(self) -> None:
        right = ctk.CTkFrame(self, fg_color=BG_MAIN)
        right.grid(row=0, column=1, sticky="nsew", padx=(0, 20), pady=20)
        right.grid_rowconfigure(1, weight=1)
        right.grid_columnconfigure(0, weight=1)

        top = ctk.CTkFrame(right, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", pady=(0, 6))

        self._preview_title = ctk.CTkLabel(
            top, text="No file selected",
            font=ctk.CTkFont(size=13, weight="bold"),
            anchor="w",
        )
        self._preview_title.pack(side="left")

        self._open_ext_btn = ctk.CTkButton(
            top, text="Open externally", width=140, height=28,
            state="disabled",
            command=self._open_current_externally,
        )
        self._open_ext_btn.pack(side="right")

        self._preview = ctk.CTkScrollableFrame(right, fg_color=BG_CARD)
        self._preview.grid(row=1, column=0, sticky="nsew")

        self._render_placeholder()

    def refresh(self) -> None:
        for w in self._list_frame.winfo_children():
            w.destroy()

        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        files = sorted(
            [p for p in REPORTS_DIR.iterdir() if p.is_file() and p.suffix in {".html", ".pdf"}],
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        self._count_label.configure(text=f"{len(files)} files")

        if not files:
            ctk.CTkLabel(
                self._list_frame,
                text="No report files yet. Run a scan first.",
                text_color=FG_MUTED,
                font=ctk.CTkFont(size=12),
                wraplength=280, justify="left",
            ).pack(pady=20, padx=8)
            self._refresh_scan_index()
            return

        groups: dict[str, list[Path]] = defaultdict(list)
        for f in files:
            m = _TARGET_STEM.match(f.name)
            key = m.group("stem").rsplit("-", 1)[0] if m else "other"
            groups[key].append(f)

        for group_key in sorted(groups.keys()):
            self._render_group(group_key, groups[group_key])

        self._refresh_scan_index()

    def _refresh_scan_index(self) -> None:
        def worker():
            try:
                scans = self._api.list_scans(limit=200)
            except Exception:
                scans = []
            index: dict[str, dict[str, Any]] = {}
            for s in scans:
                for key in ("html_path", "pdf_path"):
                    p = s.get(key)
                    if p:
                        index[str(Path(p).name)] = s
            try:
                if self.winfo_exists():
                    self.after(0, lambda: setattr(self, "_scan_index", index))
            except Exception:
                pass
        threading.Thread(target=worker, daemon=True).start()

    def _render_group(self, group_key: str, files: list[Path]) -> None:
        header = ctk.CTkFrame(self._list_frame, fg_color="transparent")
        header.pack(fill="x", pady=(8, 2), padx=2)
        ctk.CTkLabel(
            header, text=group_key,
            font=ctk.CTkFont(size=10, weight="bold"),
            text_color="#a78bfa",
            anchor="w",
        ).pack(side="left")
        ctk.CTkLabel(
            header, text=f"{len(files)}",
            font=ctk.CTkFont(size=10),
            text_color=FG_MUTED,
        ).pack(side="right")

        for f in files:
            self._render_row(f)

    def _render_row(self, path: Path) -> None:
        row = ctk.CTkFrame(self._list_frame, fg_color=BG_CARD, corner_radius=4)
        row.pack(fill="x", pady=1, padx=2)

        clickable = [row]

        top = ctk.CTkFrame(row, fg_color="transparent")
        top.pack(fill="x", padx=8, pady=(6, 0))
        clickable.append(top)

        name_lbl = ctk.CTkLabel(
            top, text=path.name,
            font=ctk.CTkFont(family="Menlo", size=11),
            anchor="w",
        )
        name_lbl.pack(side="left")
        clickable.append(name_lbl)

        kind_bg = "#334155" if path.suffix == ".html" else "#7c2d12"
        kind_lbl = ctk.CTkLabel(
            top, text=path.suffix[1:].upper(),
            fg_color=kind_bg, text_color="white",
            corner_radius=3,
            font=ctk.CTkFont(size=8, weight="bold"),
        )
        kind_lbl.pack(side="right")
        clickable.append(kind_lbl)

        meta = ctk.CTkFrame(row, fg_color="transparent")
        meta.pack(fill="x", padx=8, pady=(0, 6))
        clickable.append(meta)

        size_str = _human_size(path.stat().st_size)
        when = datetime.fromtimestamp(path.stat().st_mtime).strftime("%m-%d %H:%M")
        meta_lbl = ctk.CTkLabel(
            meta, text=f"{size_str} - {when}",
            text_color=FG_MUTED, font=ctk.CTkFont(size=9),
            anchor="w",
        )
        meta_lbl.pack(side="left")
        clickable.append(meta_lbl)

        for widget in clickable:
            widget.bind("<Button-1>", lambda _e, p=path, r=row: self._select(p, r))

    def _select(self, path: Path, row: ctk.CTkFrame) -> None:
        if self._selected_row is not None:
            try:
                self._selected_row.configure(fg_color=BG_CARD)
            except Exception:
                pass
        try:
            row.configure(fg_color="#1e40af")
        except Exception:
            pass
        self._selected_row = row
        self._current_path = path
        self._preview_title.configure(text=path.name)
        self._open_ext_btn.configure(state="normal")

        for w in self._preview.winfo_children():
            w.destroy()

        scan = self._scan_index.get(path.name)
        if scan is not None:
            self._render_loading()
            self._fetch_and_render(scan["id"], path)
        elif path.suffix == ".pdf":
            self._render_pdf_placeholder()
        else:
            self._render_source_view(path)

    def _fetch_and_render(self, scan_id: str, path: Path) -> None:
        def worker():
            try:
                report = self._api.get_report(scan_id)
            except Exception as exc:
                msg = str(exc)
                self._safe_after(lambda m=msg: self._render_error(m))
                return
            self._safe_after(lambda: self._render_report(report, path))
        threading.Thread(target=worker, daemon=True).start()

    def _safe_after(self, callback) -> None:
        try:
            if self.winfo_exists():
                self.after(0, callback)
        except Exception:
            pass


    def _render_placeholder(self) -> None:
        ctk.CTkLabel(
            self._preview,
            text="Pick a file from the left to preview it here.",
            text_color=FG_MUTED,
            font=ctk.CTkFont(size=12),
        ).pack(pady=80)

    def _render_loading(self) -> None:
        ctk.CTkLabel(
            self._preview, text="Loading report...",
            text_color=FG_MUTED, font=ctk.CTkFont(size=12),
        ).pack(pady=80)

    def _render_pdf_placeholder(self) -> None:
        wrap = ctk.CTkFrame(self._preview, fg_color="transparent")
        wrap.pack(pady=60, padx=20)
        ctk.CTkLabel(
            wrap, text="PDF preview",
            font=ctk.CTkFont(size=14, weight="bold"),
        ).pack(pady=(0, 4))
        ctk.CTkLabel(
            wrap,
            text="Tk cannot render PDF natively.\nClick 'Open externally' to view.",
            text_color=FG_MUTED,
            font=ctk.CTkFont(size=11),
            justify="center",
        ).pack()

    def _render_error(self, msg: str) -> None:
        for w in self._preview.winfo_children():
            w.destroy()
        ctk.CTkLabel(
            self._preview, text="Preview failed",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color="#dc2626",
        ).pack(pady=(60, 4))
        ctk.CTkLabel(
            self._preview, text=msg,
            text_color=FG_MUTED, font=ctk.CTkFont(size=11),
            wraplength=520, justify="center",
        ).pack()

    def _render_source_view(self, path: Path) -> None:
        wrap = ctk.CTkFrame(self._preview, fg_color="transparent")
        wrap.pack(fill="both", expand=True, padx=10, pady=10)

        ctk.CTkLabel(
            wrap,
            text="No matching scan in the DB - showing raw HTML source.\n"
                 "Click 'Open externally' to view the rendered report.",
            text_color=FG_MUTED, font=ctk.CTkFont(size=10),
            justify="left", anchor="w",
        ).pack(fill="x", pady=(0, 6))

        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except Exception as exc:
            self._render_error(str(exc))
            return

        box = ctk.CTkTextbox(
            wrap, font=ctk.CTkFont(family="Menlo", size=10),
            fg_color="#020617", wrap="none",
        )
        box.pack(fill="both", expand=True)
        box.insert("1.0", content[:200000])
        box.configure(state="disabled")

    def _render_report(self, report: dict[str, Any], path: Path) -> None:
        for w in self._preview.winfo_children():
            w.destroy()

        target = report.get("target", {})
        counts = report.get("severity_counts", {})
        findings = report.get("findings", [])

        header = ctk.CTkFrame(self._preview, fg_color="transparent")
        header.pack(fill="x", padx=12, pady=(12, 4))
        ctk.CTkLabel(
            header, text=f"{target.get('method', 'GET')} {target.get('url', '')}",
            font=ctk.CTkFont(family="Menlo", size=12),
            anchor="w",
        ).pack(side="left")

        started = report.get("started_at", "")
        finished = report.get("finished_at", "")
        dur = ""
        if started and finished:
            try:
                s = datetime.fromisoformat(started)
                f = datetime.fromisoformat(finished)
                dur = f"  {(f - s).total_seconds():.1f}s"
            except Exception:
                pass
        ctk.CTkLabel(
            self._preview,
            text=f"file: {path.name}   findings: {len(findings)}{dur}",
            text_color=FG_MUTED, font=ctk.CTkFont(size=10),
            anchor="w",
        ).pack(fill="x", padx=12)

        chips = ctk.CTkFrame(self._preview, fg_color="transparent")
        chips.pack(fill="x", padx=12, pady=(10, 6))
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            colour = SEVERITY_COLOURS[sev]
            cnt = counts.get(sev, 0)
            chip = ctk.CTkFrame(chips, fg_color=colour, corner_radius=4)
            chip.pack(side="left", padx=(0, 6))
            ctk.CTkLabel(
                chip, text=f"  {sev}  {cnt}  ",
                text_color="white",
                font=ctk.CTkFont(size=10, weight="bold"),
            ).pack(padx=3, pady=3)

        summary = report.get("executive_summary")
        if summary:
            summary_frame = ctk.CTkFrame(self._preview, fg_color="#020617", corner_radius=4)
            summary_frame.pack(fill="x", padx=12, pady=(4, 10))
            ctk.CTkLabel(
                summary_frame, text="Executive summary",
                font=ctk.CTkFont(size=10, weight="bold"),
                text_color=FG_MUTED, anchor="w",
            ).pack(fill="x", padx=8, pady=(6, 2))
            ctk.CTkLabel(
                summary_frame, text=summary,
                wraplength=560, justify="left", anchor="w",
                font=ctk.CTkFont(size=11),
            ).pack(fill="x", padx=8, pady=(0, 8))

        check_results = report.get("check_results", [])
        if check_results:
            coverage = ctk.CTkFrame(self._preview, fg_color="#020617", corner_radius=4)
            coverage.pack(fill="x", padx=12, pady=(4, 10))
            ctk.CTkLabel(
                coverage, text="Check coverage",
                font=ctk.CTkFont(size=10, weight="bold"),
                text_color=FG_MUTED, anchor="w",
            ).pack(fill="x", padx=8, pady=(6, 2))
            for result in check_results:
                status = result.get("status", "")
                outcome = "No issue found" if status == "clean" else (
                    f"{result.get('finding_count', 0)} finding(s)" if status == "findings" else "Could not complete"
                )
                ctk.CTkLabel(
                    coverage,
                    text=f"{outcome} — {result.get('check', '')}\n{result.get('method', '')}",
                    wraplength=560, justify="left", anchor="w",
                    font=ctk.CTkFont(size=10),
                    text_color="#86efac" if status == "clean" else FG_MUTED,
                ).pack(fill="x", padx=8, pady=2)
            ctk.CTkLabel(coverage, text="", height=3).pack()

        ctk.CTkLabel(
            self._preview, text=f"Findings ({len(findings)})",
            font=ctk.CTkFont(size=12, weight="bold"),
            anchor="w",
        ).pack(fill="x", padx=12, pady=(4, 4))

        if not findings:
            ctk.CTkLabel(
                self._preview, text="No findings. See Check coverage for the tests performed.",
                text_color=FG_MUTED, font=ctk.CTkFont(size=11),
            ).pack(pady=10)
            return

        sorted_findings = sorted(
            findings, key=lambda x: SEV_ORDER.get(x["severity"], 0), reverse=True,
        )
        for f in sorted_findings:
            card = FindingCard(self._preview, f)
            card.pack(fill="x", padx=12, pady=3)

    def _open_current_externally(self) -> None:
        if self._current_path is None:
            return
        webbrowser.open(self._current_path.as_uri())


def _human_size(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n / (1024 * 1024):.1f} MB"
