from __future__ import annotations

import importlib
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .base import Check

CHECKS: list["Check"] = []


def register(check: "Check") -> "Check":
    CHECKS.append(check)
    return check


_CHECK_MODULES = [
    "jwt_header_sanity",
    "jwt_alg_none",
    "jwt_signature_strip",
    "jwt_alg_confusion",
    "jwt_weak_secret",
    "jwt_expiry",
    "jwt_kid_injection",
    "api_missing_authn",
    "api_bola",
    "api_excessive_data",
    "api_broken_function_auth",
    "api_mass_assignment",
    "api_security_misconfig",
    "api_improper_inventory",
]


def _import_all_checks() -> None:
    for name in _CHECK_MODULES:
        try:
            importlib.import_module(f".{name}", package=__name__)
        except ImportError:
            pass


_import_all_checks()
