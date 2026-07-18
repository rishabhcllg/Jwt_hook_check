from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass
class Target:
    name: str
    url: str
    method: str = "GET"


Listener = Callable[[], None]


class AppState:
    def __init__(self) -> None:
        self.target: Target | None = None
        self.prefill_token_a: str | None = None
        self.prefill_token_b: str | None = None
        self.scan_id: str | None = None
        self.report: dict[str, Any] | None = None
        self.report_scan_id: str | None = None
        self.report_html_path: str | None = None
        self.report_pdf_path: str | None = None
        self.scan_status: str | None = None
        self.server_status: dict[str, bool] = {}
        self.ollama_available: bool = False
        self.daemon_ok: bool = False
        self._listeners: dict[str, list[Listener]] = {}

    def subscribe(self, event: str, cb: Listener) -> None:
        self._listeners.setdefault(event, []).append(cb)

    def unsubscribe(self, event: str, cb: Listener) -> None:
        if event in self._listeners and cb in self._listeners[event]:
            self._listeners[event].remove(cb)

    def emit(self, event: str) -> None:
        for cb in list(self._listeners.get(event, [])):
            try:
                cb()
            except Exception:
                pass

    def set_target(self, target: Target) -> None:
        self.target = target
        self.prefill_token_a = None
        self.prefill_token_b = None
        self.emit("target_changed")

    def set_prefill_tokens(self, token_a: str | None, token_b: str | None) -> None:
        self.prefill_token_a = token_a
        self.prefill_token_b = token_b
        self.emit("target_changed")

    def clear_target(self) -> None:
        self.target = None
        self.prefill_token_a = None
        self.prefill_token_b = None
        self.emit("target_changed")

    def set_scan_status(self, scan_id: str, status: str) -> None:
        self.scan_id = scan_id
        self.scan_status = status
        self.emit("scan_status")

    def set_report(
        self,
        scan_id: str,
        report: dict[str, Any],
        html_path: str | None = None,
        pdf_path: str | None = None,
    ) -> None:
        self.report = report
        self.report_scan_id = scan_id
        self.report_html_path = html_path
        self.report_pdf_path = pdf_path
        self.scan_status = "done"
        self.emit("report_loaded")

    def set_server_status(self, status: dict[str, bool]) -> None:
        self.server_status = status
        self.emit("server_status")

    def set_health(self, daemon_ok: bool, ollama: bool) -> None:
        self.daemon_ok = daemon_ok
        self.ollama_available = ollama
        self.emit("health_changed")
