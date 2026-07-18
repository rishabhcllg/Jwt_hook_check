from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlparse


def report_filename(url: str, out_dir: Path, kind: str) -> str:
    parsed = urlparse(url)
    host = _sanitize(parsed.hostname or "target")
    port = parsed.port
    stem = f"{host}-{port}" if port else host
    seq = _next_seq(out_dir, stem, kind)
    return f"{stem}-{seq:03d}.{kind}"


def _sanitize(s: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9.-]", "-", s).strip("-").lower()
    return cleaned or "target"


def _next_seq(out_dir: Path, stem: str, kind: str) -> int:
    if not out_dir.exists():
        return 1
    same_kind = re.compile(rf"^{re.escape(stem)}-(\d+)\.{re.escape(kind)}$")
    any_kind = re.compile(rf"^{re.escape(stem)}-(\d+)\.(?:html|pdf)$")
    max_same = 0
    max_any = 0
    for entry in out_dir.iterdir():
        m = same_kind.match(entry.name)
        if m:
            max_same = max(max_same, int(m.group(1)))
        m = any_kind.match(entry.name)
        if m:
            max_any = max(max_any, int(m.group(1)))
    if max_any > max_same:
        return max_any
    return max_any + 1
