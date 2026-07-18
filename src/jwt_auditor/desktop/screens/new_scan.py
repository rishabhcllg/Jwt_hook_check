from __future__ import annotations

import json
import threading
from typing import Any, Callable

import customtkinter as ctk

from ..api_client import ApiClient
from ..state import AppState
from ..theme import BG_CARD, BG_MAIN, FG_MUTED
from ..widgets.jwt_inspector import JwtInspector


class NewScanScreen(ctk.CTkFrame):
    def __init__(
        self,
        master,
        state: AppState,
        api: ApiClient,
        on_scan_started: Callable[[str], None],
        on_switch_targets: Callable[[], None],
    ) -> None:
        super().__init__(master, fg_color=BG_MAIN)
        self._state = state
        self._api = api
        self._on_scan_started = on_scan_started
        self._on_switch_targets = on_switch_targets

        self._empty_frame: ctk.CTkFrame | None = None
        self._form_frame: ctk.CTkFrame | None = None

        self._state.subscribe("target_changed", self._rebuild)
        self._rebuild()

    def destroy(self) -> None:
        self._state.unsubscribe("target_changed", self._rebuild)
        super().destroy()

    def _rebuild(self) -> None:
        for w in self.winfo_children():
            w.destroy()
        if self._state.target is None:
            self._build_empty()
        else:
            self._build_form()

    def _build_empty(self) -> None:
        wrap = ctk.CTkFrame(self, fg_color="transparent")
        wrap.pack(expand=True)

        ctk.CTkLabel(
            wrap, text="Pick a target first",
            font=ctk.CTkFont(size=20, weight="bold"),
        ).pack(pady=(0, 8))
        ctk.CTkLabel(
            wrap,
            text="Choose a demo server or add your own URL on the Targets screen.",
            text_color=FG_MUTED,
            font=ctk.CTkFont(size=12),
        ).pack(pady=(0, 16))
        ctk.CTkButton(
            wrap, text="Go to Targets", width=160, height=36,
            command=self._on_switch_targets,
        ).pack()

    def _build_form(self) -> None:
        scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=24, pady=20)

        target = self._state.target
        assert target is not None

        header = ctk.CTkFrame(scroll, fg_color=BG_CARD, corner_radius=8)
        header.pack(fill="x", pady=(0, 14))
        chip_row = ctk.CTkFrame(header, fg_color="transparent")
        chip_row.pack(fill="x", padx=12, pady=10)
        ctk.CTkLabel(
            chip_row, text="●", text_color="#16a34a",
            font=ctk.CTkFont(size=14),
        ).pack(side="left", padx=(0, 6))
        ctk.CTkLabel(
            chip_row,
            text=f"{target.name}",
            font=ctk.CTkFont(size=13, weight="bold"),
        ).pack(side="left")
        ctk.CTkLabel(
            chip_row, text=f"  {target.method} {target.url}",
            text_color=FG_MUTED,
            font=ctk.CTkFont(family="Menlo", size=11),
        ).pack(side="left")
        ctk.CTkButton(
            chip_row, text="Change", width=80, height=26,
            fg_color="transparent", border_width=1, border_color=FG_MUTED,
            hover_color="#1e293b",
            command=self._on_switch_targets,
        ).pack(side="right")

        ctk.CTkLabel(
            scroll, text="Target URL",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=FG_MUTED, anchor="w",
        ).pack(fill="x", pady=(6, 2))

        url_row = ctk.CTkFrame(scroll, fg_color="transparent")
        url_row.pack(fill="x", pady=(0, 12))

        self._method_var = ctk.StringVar(value=target.method)
        ctk.CTkOptionMenu(
            url_row, variable=self._method_var,
            values=["GET", "POST", "PUT", "PATCH", "DELETE"],
            width=100,
        ).pack(side="left", padx=(0, 8))

        self._url_entry = ctk.CTkEntry(
            url_row, font=ctk.CTkFont(family="Menlo", size=12),
        )
        self._url_entry.pack(side="left", fill="x", expand=True)
        self._url_entry.insert(0, target.url)
        self._url_entry.bind("<KeyRelease>", lambda _: self._refresh_analyze_state())

        ctk.CTkLabel(
            scroll, text="JWT (user A)",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=FG_MUTED, anchor="w",
        ).pack(fill="x", pady=(6, 2))

        self._token_a = ctk.CTkTextbox(
            scroll, height=72,
            font=ctk.CTkFont(family="Menlo", size=10),
        )
        self._token_a.pack(fill="x", pady=(0, 6))
        self._token_a.bind("<KeyRelease>", lambda _: self._on_token_change())
        if self._state.prefill_token_a:
            self._token_a.insert("1.0", self._state.prefill_token_a)

        self._jwt_inspector = JwtInspector(scroll, ai_fetcher=self._api.inspect_jwt)
        self._jwt_inspector.pack(fill="x", pady=(0, 12))
        if self._state.prefill_token_a:
            self._jwt_inspector.update_token(self._state.prefill_token_a)

        ctk.CTkLabel(
            scroll, text="JWT (user B) - optional, enables two-token BOLA check",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=FG_MUTED, anchor="w",
        ).pack(fill="x", pady=(6, 2))
        self._token_b = ctk.CTkTextbox(
            scroll, height=54,
            font=ctk.CTkFont(family="Menlo", size=10),
        )
        self._token_b.pack(fill="x", pady=(0, 12))
        if self._state.prefill_token_b:
            self._token_b.insert("1.0", self._state.prefill_token_b)

        ctk.CTkLabel(
            scroll, text="Body (JSON, for POST/PUT/PATCH)",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=FG_MUTED, anchor="w",
        ).pack(fill="x", pady=(6, 2))
        self._body = ctk.CTkTextbox(
            scroll, height=54,
            font=ctk.CTkFont(family="Menlo", size=10),
        )
        self._body.pack(fill="x", pady=(0, 12))

        opts = ctk.CTkFrame(scroll, fg_color="transparent")
        opts.pack(fill="x", pady=(6, 14))

        self._aggressive_var = ctk.BooleanVar(value=True)
        self._llm_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            opts, text="Aggressive (brute-force + mutations)",
            variable=self._aggressive_var,
        ).pack(side="left", padx=(0, 12))
        ctk.CTkCheckBox(
            opts, text="Enrich with local Ollama",
            variable=self._llm_var,
        ).pack(side="left")

        action_row = ctk.CTkFrame(scroll, fg_color="transparent")
        action_row.pack(fill="x", pady=(6, 24))

        self._analyze_hint = ctk.CTkLabel(
            action_row,
            text="Analyze becomes available once a URL and JWT (user A) are set.",
            text_color=FG_MUTED,
            font=ctk.CTkFont(size=11),
        )
        self._analyze_hint.pack(side="left")

        self._analyze_btn = ctk.CTkButton(
            action_row, text="Analyze", width=160, height=38,
            font=ctk.CTkFont(size=14, weight="bold"),
            command=self._on_analyze,
        )
        self._analyze_btn.pack(side="right")
        self._refresh_analyze_state()

    def _on_token_change(self) -> None:
        token = self._token_a.get("1.0", "end").strip()
        self._jwt_inspector.update_token(token)
        self._refresh_analyze_state()

    def _refresh_analyze_state(self) -> None:
        url_ok = bool(self._url_entry.get().strip())
        token_ok = bool(self._token_a.get("1.0", "end").strip())
        if url_ok and token_ok:
            self._analyze_btn.configure(state="normal")
            self._analyze_hint.configure(
                text="Ready to analyze.", text_color="#16a34a",
            )
        else:
            self._analyze_btn.configure(state="disabled")
            missing = []
            if not url_ok:
                missing.append("URL")
            if not token_ok:
                missing.append("JWT (user A)")
            self._analyze_hint.configure(
                text=f"Add {' and '.join(missing)} to enable Analyze.",
                text_color=FG_MUTED,
            )

    def _on_analyze(self) -> None:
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

        payload = {
            "url": url,
            "method": self._method_var.get(),
            "token": token,
            "token_b": token_b,
            "body": body,
            "aggressive": self._aggressive_var.get(),
            "llm_enabled": self._llm_var.get(),
        }
        self._analyze_btn.configure(state="disabled", text="Submitting...")

        def worker():
            try:
                scan_id = self._api.create_scan(payload)
            except Exception as exc:
                msg = str(exc)
                self.after(0, lambda m=msg: self._analyze_failed(m))
                return
            self.after(0, lambda sid=scan_id: self._analyze_started(sid))

        threading.Thread(target=worker, daemon=True).start()

    def _analyze_started(self, scan_id: str) -> None:
        self._analyze_btn.configure(state="normal", text="Analyze")
        self._state.set_scan_status(scan_id, "queued")
        self._on_scan_started(scan_id)

    def _analyze_failed(self, msg: str) -> None:
        self._analyze_btn.configure(state="normal", text="Analyze")
        self._analyze_hint.configure(text=f"submit failed: {msg}", text_color="#dc2626")
