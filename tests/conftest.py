
from __future__ import annotations

from dataclasses import dataclass

import jwt as pyjwt
import pytest

from jwt_auditor.config import ScanConfig
from jwt_auditor.http_client import ThrottledClient
from jwt_auditor.jwt_utils import encode_hs

SAMPLE_SECRET = "secret123"


@pytest.fixture
def hs256_token() -> str:
    return encode_hs(
        {"typ": "JWT", "kid": "test-key"},
        {"sub": "user-1", "role": "user", "exp": 9999999999, "iat": 1700000000},
        SAMPLE_SECRET,
    )


@pytest.fixture
def hs256_token_b() -> str:
    return encode_hs(
        {"typ": "JWT"},
        {"sub": "user-2", "role": "user", "exp": 9999999999, "iat": 1700000000},
        SAMPLE_SECRET,
    )


@pytest.fixture
def unknown_secret_token() -> str:
    return encode_hs(
        {"typ": "JWT"},
        {"sub": "user-9", "exp": 9999999999},
        "not-in-any-wordlist-9f8a6b2e4d7c3a1b5e9f",
    )


@pytest.fixture
def rs256_keypair():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem


@pytest.fixture
def rs256_token(rs256_keypair) -> str:
    priv_pem, _ = rs256_keypair
    return pyjwt.encode(
        {"sub": "user-rs", "exp": 9999999999},
        priv_pem,
        algorithm="RS256",
        headers={"typ": "JWT"},
    )


@pytest.fixture
def default_config() -> ScanConfig:
    return ScanConfig(aggressive=True, llm_enabled=False, max_requests_per_second=0)


@pytest.fixture
def safe_config() -> ScanConfig:
    return ScanConfig(aggressive=False, llm_enabled=False, max_requests_per_second=0)


@dataclass
class FakeLLM:

    canned: str = "AI narrative goes here."

    def generate(self, prompt: str, *, model: str | None = None) -> str:
        return self.canned

    def is_available(self) -> bool:
        return True


@pytest.fixture
def fake_llm() -> FakeLLM:
    return FakeLLM()


@pytest.fixture
def throttled_client() -> ThrottledClient:
    import httpx
    return ThrottledClient(client=httpx.Client(timeout=5))
