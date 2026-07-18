from __future__ import annotations

import threading
from datetime import datetime
from typing import Any, Callable

import customtkinter as ctk

from ..api_client import ApiClient
from ..state import AppState
from ..theme import BG_CARD, BG_MAIN, FG_MUTED, SEVERITY_COLOURS, STATUS_COLOURS


SEV_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SEV_LEVELS = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


class HistoryScreen(ctk.CTkFrame):
    def __init__(
        self,
        master,
        state: AppState,
        api: ApiClient,
        on_open_scan: Callable[[str], None],
    ) -> None:
        super().__init__(master, fg_color=BG_MAIN)
        self._state = state
        self._api = api
        self._on_open_scan = on_open_scan
        self._all_scans: list[dict[str, Any]] = []
        self._search = ""
        self._min_severity = "ALL"
        self._confirm_pending: dict[str, str] = {}
        self._sev_buttons: dict[str, ctk.CTkButton] = {}

        header = ctk.CTkFrame(self, fg_color="transparent")
        header.pack(fill="x", padx=24, pady=(20, 4))

        ctk.CTkLabel(
            header, text="Scan history",
            font=ctk.CTkFont(size=22, weight="bold"),
            anchor="w",
        ).pack(side="left")

        self._empty_msg = ctk.CTkLabel(
            header, text="",
            text_color=FG_MUTED,
            font=ctk.CTkFont(size=11),
        )
        self._empty_msg.pack(side="left", padx=(12, 0))

        ctk.CTkButton(
            header, text="Refresh", width=90, height=30,
            command=self._refresh,
        ).pack(side="right")

        controls = ctk.CTkFrame(self, fg_color="transparent")
        controls.pack(fill="x", padx=24, pady=(0, 8))

        self._search_var = ctk.StringVar(value="")
        entry = ctk.CTkEntry(
            controls,
            placeholder_text="Search URL (case-insensitive)",
            textvariable=self._search_var,
            font=ctk.CTkFont(size=12),
            height=32,
        )
        entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        entry.bind("<KeyRelease>", self._on_search)

        for level in SEV_LEVELS:
            btn = ctk.CTkButton(
                controls, text=level, width=72, height=28,
                fg_color="#1f2937", hover_color="#334155",
                font=ctk.CTkFont(size=10, weight="bold"),
                command=lambda lv=level: self._set_severity(lv),
            )
            btn.pack(side="left", padx=(0, 4))
            self._sev_buttons[level] = btn
        self._highlight_active_sev()

        self._list_frame = ctk.CTkScrollableFrame(self, fg_color="transparent")
        self._list_frame.pack(fill="both", expand=True, padx=24, pady=(0, 20))

        self._refresh()

    def refresh(self) -> None:
        self._refresh()

    def _refresh(self) -> None:
        def worker():
            try:
                scans = self._api.list_scans(limit=200)
            except Exception:
                scans = []
            self._safe_after(lambda: self._store_and_render(scans))
        threading.Thread(target=worker, daemon=True).start()

    def _safe_after(self, callback) -> None:
        try:
            if self.winfo_exists():
                self.after(0, callback)
        except Exception:
            pass

    def _store_and_render(self, scans: list[dict[str, Any]]) -> None:
        self._all_scans = scans
        self._confirm_pending.clear()
        self._render_filtered()

    def _render_filtered(self) -> None:
        for w in self._list_frame.winfo_children():
            w.destroy()

        rows = self._apply_filters(self._all_scans)
        total = len(self._all_scans)

        if not self._all_scans:
            self._empty_msg.configure(text="")
            ctk.CTkLabel(
                self._list_frame, text="No scans yet. Run one from New Scan.",
                text_color=FG_MUTED,
                font=ctk.CTkFont(size=12),
            ).pack(pady=40)
            return

        if not rows:
            self._empty_msg.configure(
                text=f"0 of {total} match current filter",
            )
            ctk.CTkLabel(
                self._list_frame, text="No scans match this search / severity.",
                text_color=FG_MUTED,
                font=ctk.CTkFont(size=12),
            ).pack(pady=40)
            return

        if len(rows) == total:
            self._empty_msg.configure(text=f"{total} scans")
        else:
            self._empty_msg.configure(text=f"{len(rows)} of {total} shown")

        for s in rows:
            self._row(s)

    def _apply_filters(self, scans: list[dict[str, Any]]) -> list[dict[str, Any]]:
        needle = self._search.strip().lower()
        floor = SEV_ORDER.get(self._min_severity, -1) if self._min_severity != "ALL" else -1
        out = []
        for s in scans:
            if needle and needle not in (s.get("url") or "").lower():
                continue
            if floor >= 0:
                sev = s.get("top_severity") or "INFO"
                if SEV_ORDER.get(sev, 0) < floor:
                    continue
            out.append(s)
        return out

    def _on_search(self, _event=None) -> None:
        self._search = self._search_var.get()
        self._render_filtered()

    def _set_severity(self, level: str) -> None:
        self._min_severity = level
        self._highlight_active_sev()
        self._render_filtered()

    def _highlight_active_sev(self) -> None:
        for level, btn in self._sev_buttons.items():
            if level == self._min_severity:
                colour = SEVERITY_COLOURS.get(level, "#1e40af") if level != "ALL" else "#1e40af"
                btn.configure(fg_color=colour, text_color="white")
            else:
                btn.configure(fg_color="#1f2937", text_color="#cbd5e1")

    def _row(self, s: dict[str, Any]) -> None:
        card = ctk.CTkFrame(self._list_frame, fg_color=BG_CARD, corner_radius=8)
        card.pack(fill="x", pady=4)

        left = ctk.CTkFrame(card, fg_color="transparent")
        left.pack(side="left", fill="x", expand=True, padx=12, pady=10)

        top = ctk.CTkFrame(left, fg_color="transparent")
        top.pack(fill="x", anchor="w")

        sev = s.get("top_severity") or "-"
        sev_color = SEVERITY_COLOURS.get(sev, FG_MUTED)
        ctk.CTkLabel(
            top, text=f" {sev} ",
            fg_color=sev_color, text_color="white",
            corner_radius=3,
            font=ctk.CTkFont(size=10, weight="bold"),
        ).pack(side="left", padx=(0, 8))

        ctk.CTkLabel(
            top, text=f"{s.get('method', '')} {s.get('url', '')}",
            font=ctk.CTkFont(family="Menlo", size=12),
            anchor="w",
        ).pack(side="left", fill="x", expand=True)

        meta = ctk.CTkFrame(left, fg_color="transparent")
        meta.pack(fill="x", anchor="w", pady=(4, 0))

        when = datetime.fromtimestamp(s["created_at"]).strftime("%Y-%m-%d %H:%M")
        ctk.CTkLabel(
            meta, text=when,
            text_color=FG_MUTED, font=ctk.CTkFont(size=10),
        ).pack(side="left")

        if s.get("completed_at"):
            dur = f"{s['completed_at'] - s['created_at']:.1f}s"
            ctk.CTkLabel(
                meta, text=f"  {dur}",
                text_color=FG_MUTED, font=ctk.CTkFont(size=10),
            ).pack(side="left")

        status = s.get("status", "?")
        ctk.CTkLabel(
            meta, text=f"  {status}",
            text_color=STATUS_COLOURS.get(status, FG_MUTED),
            font=ctk.CTkFont(size=10, weight="bold"),
        ).pack(side="left")

        ctk.CTkLabel(
            meta, text=f"  {s.get('finding_count', 0)} findings",
            text_color=FG_MUTED, font=ctk.CTkFont(size=10),
        ).pack(side="left")

        right = ctk.CTkFrame(card, fg_color="transparent")
        right.pack(side="right", padx=12)

        scan_id = s["id"]
        ctk.CTkButton(
            right, text="Open", width=70, height=28,
            command=lambda sid=scan_id: self._on_open_scan(sid),
        ).pack(side="left", padx=(0, 6))

        pending = scan_id in self._confirm_pending
        del_btn = ctk.CTkButton(
            right, text="Confirm?" if pending else "Delete", width=80, height=28,
            fg_color="#dc2626" if pending else "#334155",
            hover_color="#b91c1c" if pending else "#475569",
        )
        del_btn.configure(command=lambda sid=scan_id, b=del_btn: self._delete_click(sid, b))
        del_btn.pack(side="left")

    def _delete_click(self, scan_id: str, btn: ctk.CTkButton) -> None:
        if scan_id in self._confirm_pending:
            self._confirm_pending.pop(scan_id, None)
            self._perform_delete(scan_id)
            return

        self._confirm_pending[scan_id] = "pending"
        try:
            btn.configure(text="Confirm?", fg_color="#dc2626", hover_color="#b91c1c")
        except Exception:
            return

        def revert():
            if self._confirm_pending.get(scan_id) != "pending":
                return
            self._confirm_pending.pop(scan_id, None)
            try:
                if btn.winfo_exists():
                    btn.configure(text="Delete", fg_color="#334155", hover_color="#475569")
            except Exception:
                pass

        try:
            self.after(3000, revert)
        except Exception:
            pass

    def _perform_delete(self, scan_id: str) -> None:
        def worker():
            try:
                self._api.delete_scan(scan_id)
            except Exception:
                pass
            self._safe_after(self._refresh)
        threading.Thread(target=worker, daemon=True).start()
