from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
AUDITOR = REPO / "auditor"


def _run(*args, env=None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(AUDITOR), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
    )


def test_flags_lists_every_option():
    r = _run("--flags")
    assert r.returncode == 0, r.stderr
    for needle in ("--url", "--token", "--list", "--show", "--man", "--serve"):
        assert needle in r.stdout, f"{needle} missing from --flags output"


def test_version_prints_number():
    r = _run("--version")
    assert r.returncode == 0
    assert "jwt-auditor" in r.stdout
    assert "0." in r.stdout


def test_man_prints_manual_when_docs_exist():
    r = _run("--man")
    assert r.returncode == 0
    assert len(r.stdout.strip()) > 0


def test_no_args_shows_hint():
    r = _run()
    assert r.returncode == 2
    combined = r.stdout + r.stderr
    assert "--man" in combined or "--flags" in combined
