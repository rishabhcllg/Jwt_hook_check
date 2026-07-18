from __future__ import annotations

import threading

import customtkinter as ctk

from .. import __version__
from . import server_control
from .api_client import ApiClient
from .screens.files import FilesScreen
from .screens.history import HistoryScreen
from .screens.new_scan import NewScanScreen
from .screens.reports import ReportsScreen
from .screens.targets import TargetsScreen
from .state import AppState
from .theme import BG_MAIN
from .widgets.sidebar_nav import SidebarNav

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


class AuditorApp(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        self.title(f"JWT & API Security Auditor  v{__version__}")
        self.geometry("1280x820")
        self.minsize(1080, 680)
        self.configure(fg_color=BG_MAIN)

        self.api = ApiClient()
        self.app_state = AppState()

        self._current_screen: ctk.CTkFrame | None = None
        self._current_key: str | None = None

        self.grid_columnconfigure(0, weight=0, minsize=200)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self.sidebar = SidebarNav(self, on_navigate=self._navigate)
        self.sidebar.grid(row=0, column=0, sticky="nsew")

        self.content = ctk.CTkFrame(self, fg_color=BG_MAIN, corner_radius=0)
        self.content.grid(row=0, column=1, sticky="nsew")
        self.content.grid_columnconfigure(0, weight=1)
        self.content.grid_rowconfigure(0, weight=1)

        self.app_state.subscribe("target_changed", self._update_badges)
        self.app_state.subscribe("server_status", self._update_badges)
        self.app_state.subscribe("report_loaded", self._update_badges)

        self._navigate("targets")

        self._start_daemon()
        self._poll_servers_loop()
        self._poll_health_loop()

    def _navigate(self, key: str) -> None:
        if key == self._current_key and self._current_screen is not None:
            return

        if self._current_screen is not None:
            self._current_screen.destroy()
            self._current_screen = None

        screen: ctk.CTkFrame
        if key == "targets":
            screen = TargetsScreen(self.content, self.app_state)
        elif key == "new_scan":
            screen = NewScanScreen(
                self.content, self.app_state, self.api,
                on_scan_started=self._on_scan_started,
                on_switch_targets=lambda: self._navigate("targets"),
            )
        elif key == "history":
            screen = HistoryScreen(
                self.content, self.app_state, self.api,
                on_open_scan=self._on_open_from_history,
            )
        elif key == "reports":
            screen = ReportsScreen(self.content, self.app_state, self.api)
        elif key == "files":
            screen = FilesScreen(self.content, self.app_state, self.api)
        else:
            screen = TargetsScreen(self.content, self.app_state)
            key = "targets"

        screen.grid(row=0, column=0, sticky="nsew")
        self._current_screen = screen
        self._current_key = key
        self.sidebar.set_active(key)

    def _on_scan_started(self, scan_id: str) -> None:
        self._navigate("reports")
        if isinstance(self._current_screen, ReportsScreen):
            self._current_screen.start_polling_scan(scan_id)

    def _on_open_from_history(self, scan_id: str) -> None:
        self._navigate("reports")
        if isinstance(self._current_screen, ReportsScreen):
            self._current_screen.load_scan(scan_id)


    def _update_badges(self) -> None:
        running_count = sum(1 for v in self.app_state.server_status.values() if v)
        total = len(self.app_state.server_status) or 4
        self.sidebar.set_badge(
            "targets",
            f"{running_count}/{total}",
            color="#16a34a" if running_count else "#64748b",
        )
        target_key = "●" if self.app_state.target is not None else ""
        self.sidebar.set_badge(
            "new_scan",
            target_key,
            color="#16a34a" if self.app_state.target is not None else "#64748b",
        )

    def _start_daemon(self) -> None:
        def worker():
            try:
                self.api.ensure_daemon()
                self.after(0, lambda: self.app_state.set_health(True, self.app_state.ollama_available))
                self.after(0, lambda: self.sidebar.set_daemon(True))
            except Exception:
                self.after(0, lambda: self.sidebar.set_daemon(False))
        threading.Thread(target=worker, daemon=True).start()

    def _poll_health_loop(self) -> None:
        def worker():
            health = self.api.health()
            ok = bool(health)
            ollama = bool(health and health.get("ollama_available"))
            self.after(0, lambda: self.sidebar.set_daemon(ok))
            self.after(0, lambda: self.sidebar.set_ollama(ollama))
            self.after(0, lambda: self.app_state.set_health(ok, ollama))
        threading.Thread(target=worker, daemon=True).start()
        self.after(10000, self._poll_health_loop)

    def _poll_servers_loop(self) -> None:
        def worker():
            status = server_control.poll_all()
            self.after(0, lambda: self.app_state.set_server_status(status))
        threading.Thread(target=worker, daemon=True).start()
        self.after(3000, self._poll_servers_loop)


def main() -> None:
    app = AuditorApp()
    app.mainloop()


if __name__ == "__main__":
    main()
