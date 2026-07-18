from __future__ import annotations

from typing import Callable

import customtkinter as ctk

from ..server_control import DemoApp
from ..theme import BG_CARD, FG_MUTED


class ServerCard(ctk.CTkFrame):
    def __init__(
        self,
        master,
        app: DemoApp,
        on_start: Callable[[str], None],
        on_stop: Callable[[str], None],
        on_use: Callable[[str], None],
    ) -> None:
        super().__init__(master, fg_color=BG_CARD, corner_radius=8)
        self._app = app
        self._on_start = on_start
        self._on_stop = on_stop
        self._on_use = on_use
        self._running: bool | None = None
        self._busy = False

        row = ctk.CTkFrame(self, fg_color="transparent")
        row.pack(fill="x", padx=12, pady=10)

        left = ctk.CTkFrame(row, fg_color="transparent")
        left.pack(side="left", fill="x", expand=True)

        title_row = ctk.CTkFrame(left, fg_color="transparent")
        title_row.pack(fill="x", anchor="w")

        self._dot = ctk.CTkLabel(
            title_row, text="●", text_color="#64748b",
            font=ctk.CTkFont(size=15),
        )
        self._dot.pack(side="left", padx=(0, 6))

        ctk.CTkLabel(
            title_row, text=app.label,
            font=ctk.CTkFont(size=14, weight="bold"),
            anchor="w",
        ).pack(side="left")

        self._status_label = ctk.CTkLabel(
            title_row, text="stopped",
            text_color=FG_MUTED,
            font=ctk.CTkFont(size=10, weight="bold"),
        )
        self._status_label.pack(side="left", padx=(8, 0))

        ctk.CTkLabel(
            left, text=f"http://localhost:{app.port}",
            text_color=FG_MUTED,
            font=ctk.CTkFont(family="Menlo", size=11),
            anchor="w",
        ).pack(fill="x", pady=(2, 0))

        right = ctk.CTkFrame(row, fg_color="transparent")
        right.pack(side="right")

        self._start_btn = ctk.CTkButton(
            right, text="Start", width=70, height=28,
            fg_color="#16a34a", hover_color="#15803d",
            command=self._start_clicked,
        )
        self._stop_btn = ctk.CTkButton(
            right, text="Stop", width=70, height=28,
            fg_color="#dc2626", hover_color="#b91c1c",
            command=self._stop_clicked,
        )
        self._use_btn = ctk.CTkButton(
            right, text="Use as target", width=120, height=28,
            command=self._use_clicked,
        )
        self._use_btn.pack(side="right", padx=(6, 0))

    def set_running(self, running: bool) -> None:
        if running == self._running:
            return
        self._running = running
        if running:
            self._dot.configure(text_color="#16a34a")
            self._status_label.configure(text="running", text_color="#16a34a")
            self._start_btn.pack_forget()
            self._stop_btn.pack(side="right")
        else:
            self._dot.configure(text_color="#64748b")
            self._status_label.configure(text="stopped", text_color=FG_MUTED)
            self._stop_btn.pack_forget()
            self._start_btn.pack(side="right")

    def set_busy(self, busy: bool, label: str = "") -> None:
        self._busy = busy
        state = "disabled" if busy else "normal"
        self._start_btn.configure(state=state)
        self._stop_btn.configure(state=state)
        if busy and label:
            self._status_label.configure(text=label, text_color="#eab308")

    def _start_clicked(self) -> None:
        self.set_busy(True, "starting...")
        self._on_start(self._app.slug)

    def _stop_clicked(self) -> None:
        self.set_busy(True, "stopping...")
        self._on_stop(self._app.slug)

    def _use_clicked(self) -> None:
        self._on_use(self._app.slug)
