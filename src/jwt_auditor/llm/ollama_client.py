from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

import httpx


class LLMClient(Protocol):
    def generate(self, prompt: str, *, model: str | None = None) -> str: ...
    def is_available(self) -> bool: ...


@dataclass
class OllamaClient:
    base_url: str = "http://localhost:11434"
    model: str = "gemma3:4b"
    timeout: float = 30.0

    def is_available(self) -> bool:
        try:
            r = httpx.get(f"{self.base_url}/api/tags", timeout=2.0)
            return r.status_code == 200
        except Exception:
            return False

    def generate(self, prompt: str, *, model: str | None = None) -> str:
        payload = {
            "model": model or self.model,
            "prompt": prompt,
            "stream": False,
            "options": {"temperature": 0.2, "num_predict": 350},
        }
        try:
            r = httpx.post(f"{self.base_url}/api/generate", json=payload, timeout=self.timeout)
            r.raise_for_status()
            data = r.json()
            return (data.get("response") or "").strip()
        except Exception as exc:
            return f"[LLM error: {exc}]"
