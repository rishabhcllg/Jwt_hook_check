from __future__ import annotations

from typing import Callable

import customtkinter as ctk

from ..theme import BG_SIDEBAR, FG_MUTED


NAV_ITEMS: list[tuple[str, str]] = [
    ("targets",  "Targets"),
    ("new_scan", "New Scan"),
    ("history",  "History"),
    ("reports",  "Reports"),
    ("files",    "Files"),
]


class SidebarNav(ctk.CTkFrame):
    def __init__(
        self,
        master,
        on_navigate: Callable[[str], None],
        width: int = 200,
    ) -> None:
        super().__init__(master, fg_color=BG_SIDEBAR, corner_radius=0, width=width)
        self.grid_propagate(False)
        self._on_navigate = on_navigate
        self._buttons: dict[str, ctk.CTkButton] = {}
        self._active: str | None = None
        self._badges: dict[str, ctk.CTkLabel] = {}

        title = ctk.CTkLabel(
            self,
            text="JWT Auditor",
            font=ctk.CTkFont(size=15, weight="bold"),
            anchor="w",
        )
        title.pack(fill="x", padx=16, pady=(16, 16))

        for key, label in NAV_ITEMS:
            row = ctk.CTkFrame(self, fg_color="transparent")
            row.pack(fill="x", padx=8, pady=1)

            btn = ctk.CTkButton(
                row,
                text=f"  {label}",
                anchor="w",
                height=36,
                corner_radius=6,
                fg_color="transparent",
                text_color="#e2e8f0",
                hover_color="#1e293b",
                font=ctk.CTkFont(size=13),
                command=lambda k=key: self._on_navigate(k),
            )
            btn.pack(side="left", fill="x", expand=True)
            self._buttons[key] = btn

            badge = ctk.CTkLabel(
                row,
                text="",
                text_color="#e2e8f0",
                font=ctk.CTkFont(size=10, weight="bold"),
                width=24,
            )
            badge.pack(side="right", padx=(0, 6))
            self._badges[key] = badge

        self._footer = ctk.CTkFrame(self, fg_color="transparent")
        self._footer.pack(side="bottom", fill="x", padx=12, pady=10)

        self._daemon_row = ctk.CTkFrame(self._footer, fg_color="transparent")
        self._daemon_row.pack(fill="x")
        self._daemon_dot = ctk.CTkLabel(
            self._daemon_row, text="●", text_color="#64748b",
            font=ctk.CTkFont(size=13),
        )
        self._daemon_dot.pack(side="left")
        ctk.CTkLabel(
            self._daemon_row, text=" daemon",
            text_color=FG_MUTED, font=ctk.CTkFont(size=10),
        ).pack(side="left")

        self._ollama_row = ctk.CTkFrame(self._footer, fg_color="transparent")
        self._ollama_row.pack(fill="x", pady=(2, 0))
        self._ollama_dot = ctk.CTkLabel(
            self._ollama_row, text="●", text_color="#64748b",
            font=ctk.CTkFont(size=13),
        )
        self._ollama_dot.pack(side="left")
        ctk.CTkLabel(
            self._ollama_row, text=" ollama",
            text_color=FG_MUTED, font=ctk.CTkFont(size=10),
        ).pack(side="left")

    def set_active(self, key: str) -> None:
        self._active = key
        for k, btn in self._buttons.items():
            if k == key:
                btn.configure(fg_color="#1e40af", text_color="white")
            else:
                btn.configure(fg_color="transparent", text_color="#e2e8f0")

    def set_badge(self, key: str, text: str, color: str | None = None) -> None:
        if key not in self._badges:
            return
        self._badges[key].configure(text=text)
        if color:
            self._badges[key].configure(text_color=color)

    def set_daemon(self, ok: bool) -> None:
        self._daemon_dot.configure(text_color="#16a34a" if ok else "#dc2626")

    def set_ollama(self, ok: bool) -> None:
        self._ollama_dot.configure(text_color="#16a34a" if ok else "#64748b")
