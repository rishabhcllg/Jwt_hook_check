from __future__ import annotations

import json
import threading
from typing import Callable

import customtkinter as ctk

from ...jwt_utils import decode_without_verify
from ..theme import BG_CARD, FG_MUTED


class JwtInspector(ctk.CTkFrame):
    def __init__(self, master, ai_fetcher: Callable[[str], dict | None] | None = None) -> None:
        super().__init__(master, fg_color=BG_CARD, corner_radius=6)
        self._ai_fetcher = ai_fetcher
        self._last_token = ""

        ctk.CTkLabel(
            self,
            text="Decoded token",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=FG_MUTED,
            anchor="w",
        ).pack(fill="x", padx=8, pady=(4, 2))

        self._body = ctk.CTkTextbox(
            self,
            height=110,
            font=ctk.CTkFont(family="Menlo", size=10),
            fg_color="#020617",
        )
        self._body.pack(fill="x", padx=8, pady=(0, 4))
        self._body.configure(state="disabled")

        self._ai_label = ctk.CTkLabel(
            self,
            text="",
            wraplength=560,
            justify="left",
            anchor="w",
            text_color="#60a5fa",
        )
        self._ai_label.pack(fill="x", padx=8, pady=(0, 6))

    def update_token(self, token: str) -> None:
        token = token.strip()
        if token == self._last_token:
            return
        self._last_token = token
        self._render(token)

    def _render(self, token: str) -> None:
        self._body.configure(state="normal")
        self._body.delete("1.0", "end")
        self._ai_label.configure(text="")

        if not token:
            self._body.configure(state="disabled")
            return

        try:
            d = decode_without_verify(token)
        except ValueError as exc:
            self._body.insert("1.0", f"invalid: {exc}")
            self._body.configure(state="disabled")
            return

        pretty = (
            f"header:  {json.dumps(d.header)}\n"
            f"payload: {json.dumps(d.payload, indent=2)}\n"
        )
        self._body.insert("1.0", pretty)
        self._body.configure(state="disabled")

        if self._ai_fetcher:
            threading.Thread(target=self._fetch_ai, args=(token,), daemon=True).start()

    def _fetch_ai(self, token: str) -> None:
        try:
            resp = self._ai_fetcher(token) if self._ai_fetcher else None
        except Exception:
            return
        if token != self._last_token:
            return
        commentary = (resp or {}).get("commentary")
        if not commentary:
            return

        def apply():
            try:
                if self._ai_label.winfo_exists():
                    self._ai_label.configure(text=f"AI: {commentary}")
            except Exception:
                pass

        try:
            self.after(0, apply)
        except Exception:
            pass
