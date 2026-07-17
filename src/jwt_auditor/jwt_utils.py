from __future__ import annotations

import base64
import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any

import jwt as pyjwt


@dataclass
class DecodedJWT:
    header: dict[str, Any]
    payload: dict[str, Any]
    signature: bytes
    raw: str

    @property
    def alg(self) -> str:
        return str(self.header.get("alg", "")).upper()

    @property
    def kid(self) -> str | None:
        v = self.header.get("kid")
        return str(v) if v is not None else None


def _b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def decode_without_verify(token: str) -> DecodedJWT:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError(f"Invalid JWT: expected 3 segments, got {len(parts)}")
    header = json.loads(_b64url_decode(parts[0]))
    try:
        payload = json.loads(_b64url_decode(parts[1]))
    except json.JSONDecodeError:
        payload = {}
    signature = _b64url_decode(parts[2]) if parts[2] else b""
    return DecodedJWT(header=header, payload=payload, signature=signature, raw=token)


def encode_unsigned_none(header: dict[str, Any], payload: dict[str, Any]) -> str:
    h = {**header, "alg": "none"}
    header_b = _b64url_encode(json.dumps(h, separators=(",", ":"), sort_keys=True).encode())
    payload_b = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    return f"{header_b}.{payload_b}."


def encode_hs(header: dict[str, Any], payload: dict[str, Any], secret: str | bytes, alg: str = "HS256") -> str:
    return pyjwt.encode(payload, secret, algorithm=alg, headers=header)


_HS_ALG_TO_HASH = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}


def encode_hs_raw(header: dict[str, Any], payload: dict[str, Any], secret: bytes, alg: str = "HS256") -> str:
    h = {**header, "alg": alg}
    header_b = _b64url_encode(json.dumps(h, separators=(",", ":"), sort_keys=True).encode())
    payload_b = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    hash_fn = _HS_ALG_TO_HASH.get(alg, hashlib.sha256)
    sig = hmac.new(secret, f"{header_b}.{payload_b}".encode(), hash_fn).digest()
    return f"{header_b}.{payload_b}.{_b64url_encode(sig)}"


def verify_hs_secret(token: str, secret: str | bytes, alg: str = "HS256") -> bool:
    try:
        pyjwt.decode(
            token,
            secret,
            algorithms=[alg],
            options={"verify_exp": False, "verify_aud": False, "verify_iss": False, "verify_nbf": False},
        )
        return True
    except Exception:
        return False


def strip_signature(token: str) -> str:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Invalid JWT")
    return f"{parts[0]}.{parts[1]}."


def replace_header(token: str, **updates: Any) -> str:
    d = decode_without_verify(token)
    header = {**d.header, **updates}
    header_b = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode())
    parts = token.split(".")
    return f"{header_b}.{parts[1]}."


def replace_payload_claims(token: str, **claims: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    d = decode_without_verify(token)
    return d.header, {**d.payload, **claims}


def hs_sign_with_public_key(payload: dict[str, Any], header: dict[str, Any], public_key_pem: bytes) -> str:
    return encode_hs_raw(header, payload, public_key_pem, alg="HS256")
