from __future__ import annotations

import httpx
import pytest
import respx

from jwt_auditor.checks.api_bola import ApiBolaCheck
from jwt_auditor.checks.api_broken_function_auth import ApiBrokenFunctionAuthCheck
from jwt_auditor.checks.api_excessive_data import ApiExcessiveDataCheck
from jwt_auditor.checks.api_improper_inventory import ApiImproperInventoryCheck
from jwt_auditor.checks.api_mass_assignment import ApiMassAssignmentCheck
from jwt_auditor.checks.api_missing_authn import ApiMissingAuthnCheck
from jwt_auditor.checks.api_security_misconfig import ApiSecurityMisconfigCheck
from jwt_auditor.checks.base import ScanContext
from jwt_auditor.http_client import ThrottledClient
from jwt_auditor.jwt_utils import decode_without_verify
from jwt_auditor.models import ScanTarget

TARGET = "http://api.test/me"


def _ctx(token, config, *, method="GET", body=None, url=TARGET, token_b=None):
    client = httpx.Client(timeout=5)
    return ScanContext(
        target=ScanTarget(url=url, method=method, body=body),
        token=token,
        decoded=decode_without_verify(token),
        token_b=token_b,
        decoded_b=decode_without_verify(token_b) if token_b else None,
        config=config,
        http=ThrottledClient(client=client),
    )


def test_missing_authn_flagged(hs256_token, default_config):
    with respx.mock(assert_all_called=False) as router:
        router.get(TARGET).mock(return_value=httpx.Response(200, json={"ok": True}))
        ctx = _ctx(hs256_token, default_config)
        findings = ApiMissingAuthnCheck().run(ctx)
        assert len(findings) == 3


def test_missing_authn_not_flagged(hs256_token, default_config):
    with respx.mock(assert_all_called=False) as router:
        def _h(request):
            auth = request.headers.get("authorization", "")
            if not auth or "not.a.real" in auth or auth == "Bearer null":
                return httpx.Response(401)
            return httpx.Response(200)
        router.get(TARGET).mock(side_effect=_h)
        ctx = _ctx(hs256_token, default_config)
        assert ApiMissingAuthnCheck().run(ctx) == []


def test_bola_two_token_identical_bodies(hs256_token, hs256_token_b, default_config):
    with respx.mock(assert_all_called=False) as router:
        router.get(TARGET).mock(return_value=httpx.Response(200, json={"user_id": "user-1", "email": "a@x"}))
        ctx = _ctx(hs256_token, default_config, token_b=hs256_token_b)
        findings = ApiBolaCheck().run(ctx)
        assert len(findings) == 1
        assert findings[0].severity.label == "CRITICAL"


def test_bola_two_token_properly_scoped(hs256_token, hs256_token_b, default_config):
    with respx.mock(assert_all_called=False) as router:
        def _h(request):
            auth = request.headers.get("authorization", "")
            if hs256_token_b in auth:
                return httpx.Response(200, json={"user_id": "user-2", "email": "b@x"})
            return httpx.Response(200, json={"user_id": "user-1", "email": "a@x"})
        router.get(TARGET).mock(side_effect=_h)
        ctx = _ctx(hs256_token, default_config, token_b=hs256_token_b)
        assert ApiBolaCheck().run(ctx) == []


def test_bola_single_token_path_mutation(hs256_token, default_config):
    url = "http://api.test/users/123"
    with respx.mock(assert_all_called=False) as router:
        router.get(url).mock(return_value=httpx.Response(200, json={"user_id": "123"}))
        router.get("http://api.test/users/124").mock(return_value=httpx.Response(200, json={"user_id": "124"}))
        ctx = _ctx(hs256_token, default_config, url=url)
        findings = ApiBolaCheck().run(ctx)
        assert any("path ID mutation" in f.title for f in findings)


def test_excessive_data_flagged(hs256_token, default_config):
    with respx.mock(assert_all_called=False) as router:
        router.get(TARGET).mock(return_value=httpx.Response(
            200, json={"id": 1, "email": "u@x", "password_hash": "$2b$..."},
        ))
        ctx = _ctx(hs256_token, default_config)
        findings = ApiExcessiveDataCheck().run(ctx)
        assert len(findings) == 1
        assert "password_hash" in findings[0].title


def test_excessive_data_not_flagged(hs256_token, default_config):
    with respx.mock(assert_all_called=False) as router:
        router.get(TARGET).mock(return_value=httpx.Response(200, json={"id": 1, "email": "u@x"}))
        ctx = _ctx(hs256_token, default_config)
        assert ApiExcessiveDataCheck().run(ctx) == []


def test_broken_function_auth_verb_tampering(hs256_token, default_config):
    with respx.mock(assert_all_called=False) as router:
        router.get(TARGET).mock(return_value=httpx.Response(200))
        router.put(TARGET).mock(return_value=httpx.Response(200))
        router.delete(TARGET).mock(return_value=httpx.Response(405))
        router.patch(TARGET).mock(return_value=httpx.Response(405))
        router.get(url__regex=r"http://api.test/(admin|internal|debug|actuator).*").mock(
            return_value=httpx.Response(404)
        )
        ctx = _ctx(hs256_token, default_config)
        findings = ApiBrokenFunctionAuthCheck().run(ctx)
        assert any("Verb tampering: PUT" in f.title for f in findings)


def test_broken_function_auth_admin_route(hs256_token, default_config):
    with respx.mock(assert_all_called=False) as router:
        router.get(TARGET).mock(return_value=httpx.Response(200))
        router.put(TARGET).mock(return_value=httpx.Response(405))
        router.delete(TARGET).mock(return_value=httpx.Response(405))
        router.patch(TARGET).mock(return_value=httpx.Response(405))
        router.get("http://api.test/admin").mock(return_value=httpx.Response(200, text="Admin panel"))
        router.get(url__regex=r".*").mock(return_value=httpx.Response(404))
        ctx = _ctx(hs256_token, default_config)
        findings = ApiBrokenFunctionAuthCheck().run(ctx)
        assert any("/admin" in f.title for f in findings)


def test_mass_assignment_flagged(hs256_token, default_config):
    with respx.mock(assert_all_called=False) as router:
        first = {"called": 0}

        def _h(request):
            first["called"] += 1
            import json as _json
            body = _json.loads(request.content or b"{}")
            if body.get("is_admin"):
                return httpx.Response(200, json={"id": 1, "is_admin": True})
            return httpx.Response(200, json={"id": 1})
        router.post(TARGET).mock(side_effect=_h)
        ctx = _ctx(hs256_token, default_config, method="POST", body={"name": "u"})
        findings = ApiMassAssignmentCheck().run(ctx)
        assert len(findings) == 1


def test_mass_assignment_skipped_for_get(hs256_token, default_config):
    ctx = _ctx(hs256_token, default_config, method="GET")
    assert ApiMassAssignmentCheck().run(ctx) == []


def test_security_misconfig_leaks_server_and_cors(hs256_token, default_config):
    with respx.mock(assert_all_called=False) as router:
        router.get(TARGET).mock(return_value=httpx.Response(
            200,
            headers={
                "Server": "nginx/1.24.0",
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Credentials": "true",
            },
        ))
        ctx = _ctx(hs256_token, default_config)
        findings = ApiSecurityMisconfigCheck().run(ctx)
        titles = " ".join(f.title for f in findings)
        assert "Server" in titles
        assert "CORS" in titles


def test_improper_inventory_flags_open_openapi(hs256_token, default_config):
    with respx.mock(assert_all_called=False) as router:
        router.get(url__regex=r".*openapi.json$").mock(
            return_value=httpx.Response(200, text='{"openapi":"3.0.0","paths":{"/x":{}}}' * 5),
        )
        router.get(url__regex=r".*").mock(return_value=httpx.Response(404))
        ctx = _ctx(hs256_token, default_config)
        findings = ApiImproperInventoryCheck().run(ctx)
        assert any("openapi.json" in f.title for f in findings)
