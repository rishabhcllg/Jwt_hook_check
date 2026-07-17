
from __future__ import annotations

import base64
import json

import httpx
import pytest
import respx

from jwt_auditor.checks.base import ScanContext
from jwt_auditor.checks.jwt_alg_confusion import JwtAlgConfusionCheck
from jwt_auditor.checks.jwt_alg_none import JwtAlgNoneCheck
from jwt_auditor.checks.jwt_expiry import JwtExpiryCheck
from jwt_auditor.checks.jwt_header_sanity import JwtHeaderSanityCheck
from jwt_auditor.checks.jwt_kid_injection import JwtKidInjectionCheck
from jwt_auditor.checks.jwt_signature_strip import JwtSignatureStripCheck
from jwt_auditor.checks.jwt_weak_secret import JwtWeakSecretCheck
from jwt_auditor.http_client import ThrottledClient
from jwt_auditor.jwt_utils import decode_without_verify, encode_hs
from jwt_auditor.models import ScanTarget

TARGET = "http://api.test/me"


def _ctx(token: str, config, *, token_b: str | None = None) -> ScanContext:
    client = httpx.Client(timeout=5)
    return ScanContext(
        target=ScanTarget(url=TARGET, method="GET"),
        token=token,
        decoded=decode_without_verify(token),
        token_b=token_b,
        decoded_b=decode_without_verify(token_b) if token_b else None,
        config=config,
        http=ThrottledClient(client=client),
    )


def test_alg_none_flagged_when_accepted(hs256_token, default_config):
    with respx.mock(assert_all_called=False) as router:
        router.get(TARGET).mock(return_value=httpx.Response(200, json={"user": "u"}))
        ctx = _ctx(hs256_token, default_config)
        findings = JwtAlgNoneCheck().run(ctx)
        assert len(findings) == 1
        assert findings[0].severity.label == "CRITICAL"


def test_alg_none_not_flagged_when_rejected(hs256_token, default_config):
    with respx.mock(assert_all_called=False) as router:
        def _handler(request: httpx.Request) -> httpx.Response:
            auth = request.headers.get("authorization", "")
            token = auth.removeprefix("Bearer ")
            if token.endswith(".") and len(token.rsplit(".", 1)[-1]) == 0:
                return httpx.Response(401)
            return httpx.Response(200, json={"user": "u"})
        router.get(TARGET).mock(side_effect=_handler)

        ctx = _ctx(hs256_token, default_config)
        assert JwtAlgNoneCheck().run(ctx) == []


def test_alg_none_skipped_when_baseline_rejects(hs256_token, default_config):
    with respx.mock(assert_all_called=False) as router:
        router.get(TARGET).mock(return_value=httpx.Response(401))
        ctx = _ctx(hs256_token, default_config)
        assert JwtAlgNoneCheck().run(ctx) == []


def test_signature_strip_flagged(hs256_token, default_config):
    with respx.mock(assert_all_called=False) as router:
        router.get(TARGET).mock(return_value=httpx.Response(200))
        ctx = _ctx(hs256_token, default_config)
        findings = JwtSignatureStripCheck().run(ctx)
        assert len(findings) == 1


def test_signature_strip_not_flagged(hs256_token, default_config):
    with respx.mock(assert_all_called=False) as router:
        def _handler(request):
            token = request.headers.get("authorization", "").removeprefix("Bearer ")
            parts = token.split(".")
            if len(parts) == 3 and parts[2] == "":
                return httpx.Response(401)
            return httpx.Response(200)
        router.get(TARGET).mock(side_effect=_handler)
        ctx = _ctx(hs256_token, default_config)
        assert JwtSignatureStripCheck().run(ctx) == []


def test_weak_secret_cracks_bundled_wordlist(hs256_token, default_config):
    ctx = _ctx(hs256_token, default_config)
    findings = JwtWeakSecretCheck().run(ctx)
    assert len(findings) == 1
    assert findings[0].evidence["cracked_secret"] == "secret123"
    assert ctx.cracked_secret == "secret123"


def test_weak_secret_not_flagged_when_strong(unknown_secret_token, default_config):
    ctx = _ctx(unknown_secret_token, default_config)
    assert JwtWeakSecretCheck().run(ctx) == []


def test_weak_secret_skipped_for_rs256(rs256_token, default_config):
    ctx = _ctx(rs256_token, default_config)
    assert JwtWeakSecretCheck().run(ctx) == []


def test_expiry_flagged_when_server_ignores_exp(hs256_token, default_config):
    with respx.mock(assert_all_called=False) as router:
        router.get(TARGET).mock(return_value=httpx.Response(200))
        ctx = _ctx(hs256_token, default_config)
        ctx.cracked_secret = "secret123"
        findings = JwtExpiryCheck().run(ctx)
        assert len(findings) == 1
        assert findings[0].severity.label == "HIGH"


def test_expiry_not_flagged_when_server_rejects_expired(hs256_token, default_config):
    with respx.mock(assert_all_called=False) as router:
        def _handler(request):
            token = request.headers.get("authorization", "").removeprefix("Bearer ")
            try:
                _, payload_b, _ = token.split(".")
                pad = "=" * (-len(payload_b) % 4)
                payload = json.loads(base64.urlsafe_b64decode(payload_b + pad))
                import time
                if payload.get("exp", 9999999999) < time.time():
                    return httpx.Response(401)
            except Exception:
                pass
            return httpx.Response(200)
        router.get(TARGET).mock(side_effect=_handler)
        ctx = _ctx(hs256_token, default_config)
        ctx.cracked_secret = "secret123"
        assert JwtExpiryCheck().run(ctx) == []


def test_kid_injection_flagged_when_accepted(hs256_token, default_config):
    with respx.mock(assert_all_called=False) as router:
        router.get(TARGET).mock(return_value=httpx.Response(200))
        ctx = _ctx(hs256_token, default_config)
        findings = JwtKidInjectionCheck().run(ctx)
        assert any(f.severity.label == "HIGH" for f in findings)


def test_kid_injection_verbose_error(hs256_token, default_config):
    with respx.mock(assert_all_called=False) as router:
        def _handler(request):
            token = request.headers.get("authorization", "").removeprefix("Bearer ")
            header_b = token.split(".", 1)[0]
            pad = "=" * (-len(header_b) % 4)
            header = json.loads(base64.urlsafe_b64decode(header_b + pad))
            kid = header.get("kid", "")
            if kid and kid != "test-key":
                return httpx.Response(500, text="Traceback (most recent call last): sqlstate 42000")
            return httpx.Response(200)
        router.get(TARGET).mock(side_effect=_handler)
        ctx = _ctx(hs256_token, default_config)
        findings = JwtKidInjectionCheck().run(ctx)
        assert any("Verbose error" in f.title for f in findings)


def test_header_sanity_flags_missing_exp():
    from jwt_auditor.config import ScanConfig
    tok = encode_hs({"typ": "JWT"}, {"sub": "u"}, "secret123")
    ctx = _ctx(tok, ScanConfig(llm_enabled=False))
    findings = JwtHeaderSanityCheck().run(ctx)
    assert any("no expiry" in f.title.lower() for f in findings)


def test_header_sanity_flags_long_ttl():
    import time
    from jwt_auditor.config import ScanConfig
    tok = encode_hs(
        {"typ": "JWT"},
        {"sub": "u", "exp": int(time.time()) + 86400 * 365, "iss": "x", "aud": "y"},
        "secret123",
    )
    ctx = _ctx(tok, ScanConfig(llm_enabled=False))
    findings = JwtHeaderSanityCheck().run(ctx)
    assert any("long TTL" in f.title for f in findings)


def test_alg_confusion_flagged(rs256_token, rs256_keypair, default_config):
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization

    _, pub_pem = rs256_keypair
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    pub = load_pem_public_key(pub_pem)
    assert isinstance(pub, rsa.RSAPublicKey)
    nums = pub.public_numbers()

    def _to_b64url_int(i: int) -> str:
        b = i.to_bytes((i.bit_length() + 7) // 8, "big")
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

    jwks = {"keys": [{"kty": "RSA", "n": _to_b64url_int(nums.n), "e": _to_b64url_int(nums.e), "kid": "test"}]}

    with respx.mock(assert_all_called=False) as router:
        router.get("http://api.test/.well-known/jwks.json").mock(return_value=httpx.Response(200, json=jwks))
        router.get("http://api.test/jwks.json").mock(return_value=httpx.Response(404))
        router.get(TARGET).mock(return_value=httpx.Response(200))
        ctx = _ctx(rs256_token, default_config)
        findings = JwtAlgConfusionCheck().run(ctx)
        assert any(f.severity.label == "CRITICAL" for f in findings)


def test_alg_confusion_skipped_for_hs256(hs256_token, default_config):
    ctx = _ctx(hs256_token, default_config)
    assert JwtAlgConfusionCheck().run(ctx) == []
