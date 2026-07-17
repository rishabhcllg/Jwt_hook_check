from __future__ import annotations

import json
from typing import Any

import customtkinter as ctk

from ..theme import BG_CARD, FG_MUTED, SEVERITY_COLOURS


class FindingCard(ctk.CTkFrame):
    def __init__(self, master, finding: dict[str, Any]) -> None:
        super().__init__(master, fg_color=BG_CARD, corner_radius=6)
        self._expanded = False
        self._finding = finding
        self._build()

    def _build(self) -> None:
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.pack(fill="x", padx=8, pady=(6, 2))

        sev = self._finding.get("severity", "INFO")
        colour = SEVERITY_COLOURS.get(sev, FG_MUTED)
        badge = ctk.CTkLabel(
            header,
            text=f" {sev} ",
            fg_color=colour,
            text_color="white",
            corner_radius=3,
            font=ctk.CTkFont(size=10, weight="bold"),
        )
        badge.pack(side="left", padx=(0, 8))

        title = ctk.CTkLabel(
            header,
            text=self._finding.get("title", ""),
            font=ctk.CTkFont(size=13, weight="bold"),
            anchor="w",
        )
        title.pack(side="left", fill="x", expand=True)

        check_lbl = ctk.CTkLabel(
            header,
            text=self._finding.get("check", ""),
            text_color=FG_MUTED,
            font=ctk.CTkFont(size=10),
        )
        check_lbl.pack(side="right")

        self._toggle_btn = ctk.CTkButton(
            self,
            text="Show details",
            command=self._toggle,
            height=22,
            fg_color="transparent",
            text_color=FG_MUTED,
            hover_color="#334155",
        )
        self._toggle_btn.pack(fill="x", padx=8, pady=(0, 4))

        self._details_frame = ctk.CTkFrame(self, fg_color="transparent")

    def _toggle(self) -> None:
        if self._expanded:
            self._details_frame.pack_forget()
            self._toggle_btn.configure(text="Show details")
            self._expanded = False
        else:
            self._populate_details()
            self._details_frame.pack(fill="x", padx=8, pady=(0, 6))
            self._toggle_btn.configure(text="Hide details")
            self._expanded = True

    def _populate_details(self) -> None:
        for child in self._details_frame.winfo_children():
            child.destroy()

        desc = self._finding.get("description", "")
        if desc:
            ctk.CTkLabel(
                self._details_frame,
                text=desc,
                wraplength=560,
                justify="left",
                anchor="w",
            ).pack(fill="x", pady=(2, 4))

        narr = self._finding.get("narrative") or ""
        if narr:
            ctk.CTkLabel(
                self._details_frame,
                text=f"AI: {narr}",
                wraplength=560,
                justify="left",
                anchor="w",
                text_color="#60a5fa",
            ).pack(fill="x", pady=(2, 4))

        rem = self._finding.get("remediation_ai") or self._finding.get("remediation", "")
        if rem:
            ctk.CTkLabel(
                self._details_frame,
                text=f"Fix: {rem}",
                wraplength=560,
                justify="left",
                anchor="w",
                text_color="#86efac",
            ).pack(fill="x", pady=(2, 4))

        evidence = self._finding.get("evidence") or {}
        if evidence:
            box = ctk.CTkTextbox(
                self._details_frame,
                height=140,
                font=ctk.CTkFont(family="Menlo", size=10),
                fg_color="#020617",
            )
            box.pack(fill="x", pady=(4, 0))
            box.insert("1.0", json.dumps(evidence, indent=2)[:4000])
            box.configure(state="disabled")

        meta = []
        if self._finding.get("owasp_ref"):
            meta.append(f"OWASP: {self._finding['owasp_ref']}")
        if self._finding.get("cwe"):
            meta.append(f"CWE: {self._finding['cwe']}")
        if meta:
            ctk.CTkLabel(
                self._details_frame,
                text=" |".join(meta),
                text_color=FG_MUTED,
                font=ctk.CTkFont(size=10),
                anchor="w",
            ).pack(fill="x", pady=(4, 0))
