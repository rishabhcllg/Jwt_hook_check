from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol, TYPE_CHECKING

if TYPE_CHECKING:
    import httpx
    from ..config import ScanConfig
    from ..jwt_utils import DecodedJWT
    from ..models import Finding, ScanTarget


@dataclass
class ScanContext:
    target: "ScanTarget"
    token: str
    decoded: "DecodedJWT"
    token_b: str | None = None
    decoded_b: "DecodedJWT | None" = None
    config: "ScanConfig" = None
    http: "httpx.Client" = None
    baseline: dict[str, Any] = field(default_factory=dict)
    cracked_secret: str | None = None


class Check(Protocol):
    name: str
    category: str
    aggressive_only: bool

    def run(self, ctx: ScanContext) -> list["Finding"]: ...
