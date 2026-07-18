from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class ScanConfig:
    aggressive: bool = True
    timeout: float = 10.0
    max_requests_per_second: float = 10.0
    wordlist_paths: list[Path] = field(default_factory=list)
    only: set[str] = field(default_factory=set)
    skip: set[str] = field(default_factory=set)
    llm_enabled: bool = True
    llm_model: str = "gemma3:4b"
    llm_base_url: str = "http://localhost:11434"
    llm_timeout: float = 30.0
    verify_tls: bool = True

    def check_enabled(self, name: str) -> bool:
        if self.only and name not in self.only:
            return False
        if name in self.skip:
            return False
        return True
