from __future__ import annotations

import pytest

from jwt_auditor.jwt_utils import (
    decode_without_verify,
    encode_hs,
    encode_unsigned_none,
    hs_sign_with_public_key,
    replace_header,
    strip_signature,
    verify_hs_secret,
)


def test_decode_roundtrip():
    token = encode_hs({"typ": "JWT"}, {"sub": "abc", "n": 1}, "s3cret")
    d = decode_without_verify(token)
    assert d.alg == "HS256"
    assert d.payload["sub"] == "abc"
    assert d.payload["n"] == 1
    assert d.signature


def test_decode_rejects_malformed():
    with pytest.raises(ValueError):
        decode_without_verify("not.a.jwt.4parts")


def test_encode_unsigned_none_has_empty_sig():
    tok = encode_unsigned_none({"typ": "JWT"}, {"sub": "abc"})
    assert tok.endswith(".")
    d = decode_without_verify(tok)
    assert d.header["alg"] == "none"
    assert d.signature == b""


def test_strip_signature():
    tok = encode_hs({"typ": "JWT"}, {"a": 1}, "s")
    stripped = strip_signature(tok)
    assert stripped.endswith(".")
    assert stripped.count(".") == 2


def test_replace_header_preserves_payload():
    tok = encode_hs({"typ": "JWT"}, {"a": 1}, "s")
    mutated = replace_header(tok, kid="../../etc/passwd")
    d = decode_without_verify(mutated)
    assert d.header["kid"] == "../../etc/passwd"
    assert d.payload["a"] == 1


def test_verify_hs_secret_positive():
    tok = encode_hs({"typ": "JWT"}, {"sub": "x"}, "correct-secret")
    assert verify_hs_secret(tok, "correct-secret") is True


def test_verify_hs_secret_negative():
    tok = encode_hs({"typ": "JWT"}, {"sub": "x"}, "correct-secret")
    assert verify_hs_secret(tok, "wrong-secret") is False


def test_algorithm_confusion_signer(rs256_keypair):
    import hashlib
    import hmac as _hmac

    from jwt_auditor.jwt_utils import _b64url_decode

    _, pub_pem = rs256_keypair
    tok = hs_sign_with_public_key({"sub": "u"}, {"typ": "JWT"}, pub_pem)
    d = decode_without_verify(tok)
    assert d.alg == "HS256"

    header_b, payload_b, sig_b = tok.split(".")
    expected = _hmac.new(pub_pem, f"{header_b}.{payload_b}".encode(), hashlib.sha256).digest()
    assert _b64url_decode(sig_b) == expected
