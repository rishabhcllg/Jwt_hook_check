from __future__ import annotations

import threading

import customtkinter as ctk
import httpx

from .. import server_control
from ..server_control import DEMO_APPS
from ..state import AppState, Target
from ..theme import BG_CARD, BG_MAIN, FG_MUTED
from ..widgets.server_card import ServerCard


class TargetsScreen(ctk.CTkFrame):
    def __init__(self, master, state: AppState) -> None:
        super().__init__(master, fg_color=BG_MAIN)
        self._state = state
        self._cards: dict[str, ServerCard] = {}

        scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=24, pady=20)

        ctk.CTkLabel(
            scroll, text="Choose a target",
            font=ctk.CTkFont(size=22, weight="bold"),
            anchor="w",
        ).pack(fill="x", pady=(0, 6))

        ctk.CTkLabel(
            scroll,
            text="Start a bundled demo server (including a secure comparison target), or point the scanner at your own URL.",
            text_color=FG_MUTED,
            font=ctk.CTkFont(size=12),
            anchor="w",
            wraplength=820,
            justify="left",
        ).pack(fill="x", pady=(0, 18))

        ctk.CTkLabel(
            scroll, text="Demo servers",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color=FG_MUTED,
            anchor="w",
        ).pack(fill="x", pady=(0, 6))

        for app in DEMO_APPS:
            card = ServerCard(
                scroll, app,
                on_start=self._start,
                on_stop=self._stop,
                on_use=self._use,
            )
            card.pack(fill="x", pady=4)
            self._cards[app.slug] = card

        divider = ctk.CTkFrame(scroll, fg_color="#1f2937", height=1)
        divider.pack(fill="x", pady=(24, 18))

        ctk.CTkLabel(
            scroll, text="Custom target",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color=FG_MUTED,
            anchor="w",
        ).pack(fill="x", pady=(0, 6))

        custom = ctk.CTkFrame(scroll, fg_color=BG_CARD, corner_radius=8)
        custom.pack(fill="x")

        row1 = ctk.CTkFrame(custom, fg_color="transparent")
        row1.pack(fill="x", padx=12, pady=(12, 6))
        self._method_var = ctk.StringVar(value="GET")
        ctk.CTkOptionMenu(
            row1, variable=self._method_var,
            values=["GET", "POST", "PUT", "PATCH", "DELETE"],
            width=100,
        ).pack(side="left", padx=(0, 8))

        self._url_entry = ctk.CTkEntry(
            row1, placeholder_text="http://example.com/api/resource/1",
            font=ctk.CTkFont(family="Menlo", size=12),
        )
        self._url_entry.pack(side="left", fill="x", expand=True)

        row2 = ctk.CTkFrame(custom, fg_color="transparent")
        row2.pack(fill="x", padx=12, pady=(0, 12))
        self._custom_err = ctk.CTkLabel(
            row2, text="", text_color="#dc2626",
            font=ctk.CTkFont(size=10),
        )
        self._custom_err.pack(side="left")
        ctk.CTkButton(
            row2, text="Use this URL", width=130, height=30,
            command=self._use_custom,
        ).pack(side="right")

        self._selected_frame = ctk.CTkFrame(scroll, fg_color="transparent")
        self._selected_frame.pack(fill="x", pady=(18, 0))
        self._selected_label = ctk.CTkLabel(
            self._selected_frame, text="",
            text_color="#16a34a",
            font=ctk.CTkFont(size=12, weight="bold"),
            anchor="w",
        )
        self._selected_label.pack(fill="x")
        self._refresh_selected_indicator()

        self._state.subscribe("server_status", self._on_status)
        self._state.subscribe("target_changed", self._refresh_selected_indicator)
        self._on_status()

    def destroy(self) -> None:
        self._state.unsubscribe("server_status", self._on_status)
        self._state.unsubscribe("target_changed", self._refresh_selected_indicator)
        super().destroy()

    def _on_status(self) -> None:
        for slug, running in self._state.server_status.items():
            card = self._cards.get(slug)
            if card is not None:
                card.set_busy(False)
                card.set_running(running)

    def _refresh_selected_indicator(self) -> None:
        target = self._state.target
        if target is None:
            self._selected_label.configure(text="No target selected yet.", text_color=FG_MUTED)
        else:
            self._selected_label.configure(
                text=f"Selected: {target.name} - {target.method} {target.url}",
                text_color="#16a34a",
            )

    def _start(self, slug: str) -> None:
        def worker():
            server_control.start(slug)
            self.after(400, self._poll_once)
        threading.Thread(target=worker, daemon=True).start()

    def _stop(self, slug: str) -> None:
        def worker():
            server_control.stop(slug)
            self.after(200, self._poll_once)
        threading.Thread(target=worker, daemon=True).start()

    def _poll_once(self) -> None:
        def worker():
            status = server_control.poll_all()
            self.after(0, lambda: self._state.set_server_status(status))
        threading.Thread(target=worker, daemon=True).start()

    def _use(self, slug: str) -> None:
        app = server_control.by_slug(slug)
        if app is None:
            return
        self._state.set_target(Target(
            name=app.label,
            url=f"http://localhost:{app.port}/",
            method="GET",
        ))
        if app.slug == "secure_api":
            self._fetch_secure_demo_tokens(app.port)
        else:
            self._fetch_tokens(app.port)

    def _fetch_tokens(self, port: int) -> None:
        def worker():
            try:
                r = httpx.get(f"http://127.0.0.1:{port}/tokens", timeout=2.0)
                if r.status_code != 200:
                    return
                data = r.json()
                a = data.get("user_a")
                b = data.get("user_b")
            except Exception:
                return
            self.after(0, lambda: self._state.set_prefill_tokens(a, b))
        threading.Thread(target=worker, daemon=True).start()

    def _fetch_secure_demo_tokens(self, port: int) -> None:
        """Log in as the two local demo users without adding a token dump route."""
        def worker():
            try:
                with httpx.Client(timeout=2.0) as client:
                    tokens = []
                    for username, password in (("user-1", "pass1"), ("user-2", "pass2")):
                        response = client.post(
                            f"http://127.0.0.1:{port}/login",
                            json={"username": username, "password": password},
                        )
                        if response.status_code != 200:
                            return
                        token = response.json().get("access_token")
                        if not isinstance(token, str) or not token:
                            return
                        tokens.append(token)
            except Exception:
                return
            self.after(0, lambda: self._state.set_prefill_tokens(*tokens))

        threading.Thread(target=worker, daemon=True).start()

    def _use_custom(self) -> None:
        url = self._url_entry.get().strip()
        if not url:
            self._custom_err.configure(text="URL is required")
            return
        if not (url.startswith("http://") or url.startswith("https://")):
            self._custom_err.configure(text="must start with http:// or https://")
            return
        self._custom_err.configure(text="")
        self._state.set_target(Target(
            name="Custom",
            url=url,
            method=self._method_var.get(),
        ))
