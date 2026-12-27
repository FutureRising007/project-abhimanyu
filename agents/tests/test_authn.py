"""Auth-bootstrap tool + ScopedClient default-header tests.

Offline only: all HTTP runs through a real `ScopedClient` over `httpx.MockTransport`
(no network, no LLM, provider keys never read). Proves §2.1 of
docs/IMPLEMENTATION_METHODS_GAP_CLOSURE.md:

  * a target-agnostic session is established from a JSON token, a bare-JWT body, or a
    Set-Cookie, and register-then-login / login-only both work;
  * the credential is installed as a ScopedClient default header so EVERY later request
    on the run carries it, without editing each attack tool;
  * fail-closed: a login failure yields established:False and NO default header, and a
    scope/proxy policy error is re-raised (never swallowed into a false negative);
  * the raw credential value is never echoed back to the caller/LLM.
"""
from __future__ import annotations

import json

import httpx
import pytest

from src.harness.toolbox import ToolContext
from src.httpc import ScopedClient, ScopeProxyRequiredError
from src.squads import build_default_toolbox

# A syntactically valid JWT (header.payload.signature) that matches webexploit._JWT_RE.
_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYSJ9.c2lnbmF0dXJlX3Rlc3Q"


def _tool():
    return build_default_toolbox().get("auth_bootstrap")


def _client(handler, *, proxy="http://proxy.test:8081", allow_direct=False):
    return ScopedClient("http://t.local:3000", proxy=proxy, allow_direct=allow_direct,
                        transport=httpx.MockTransport(handler))


async def _run(handler, args=None, monkeypatch=None):
    if monkeypatch is not None:
        monkeypatch.delenv("SCOPE_PROXY_URL", raising=False)
    c = _client(handler)
    ctx = ToolContext(client=c, blackboard={})
    out = await _tool().func(ctx, args or {})
    return out, ctx, c


def test_tool_is_registered():
    assert "auth_bootstrap" in build_default_toolbox().names()


@pytest.mark.asyncio
async def test_json_token_establishes_bearer_session(monkeypatch):
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/register"):
            return httpx.Response(201, json={"message": "created"})
        if req.url.path.endswith("/login"):
            return httpx.Response(200, json={"auth_token": "abc123def456ghi"})
        return httpx.Response(404)

    out, ctx, c = await _run(handler, monkeypatch=monkeypatch)
    assert out == {"established": True, "how": "bearer", "username": out["username"]}
    assert ctx.client.default_headers.get("Authorization") == "Bearer abc123def456ghi"
    assert ctx.blackboard["session"]["established"] is True
    assert ctx.blackboard["session"]["how"] == "bearer"
    # credential value never echoed to the caller / LLM
    assert "abc123def456ghi" not in json.dumps(out)
    await c.aclose()


@pytest.mark.asyncio
async def test_bare_jwt_body_establishes_bearer_session(monkeypatch):
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/register"):
            return httpx.Response(200, text="ok")
        return httpx.Response(200, text=f"session started {_JWT}")

    out, ctx, c = await _run(handler, monkeypatch=monkeypatch)
    assert out["established"] is True and out["how"] == "bearer"
    assert ctx.client.default_headers.get("Authorization") == f"Bearer {_JWT}"
    await c.aclose()


@pytest.mark.asyncio
async def test_set_cookie_establishes_cookie_session(monkeypatch):
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/register"):
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(200, json={"status": "ok"},
                              headers={"Set-Cookie": "session=xyz987; Path=/; HttpOnly"})

    out, ctx, c = await _run(handler, monkeypatch=monkeypatch)
    assert out["established"] is True and out["how"] == "cookie"
    assert ctx.client.default_headers.get("Cookie") == "session=xyz987"
    assert "Authorization" not in ctx.client.default_headers
    await c.aclose()


@pytest.mark.asyncio
async def test_login_only_when_register_route_absent(monkeypatch):
    seen: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req.url.path)
        if req.url.path.endswith("/register"):
            return httpx.Response(404, text="not found")
        return httpx.Response(200, json={"token": "logintokenonly123"})

    out, ctx, c = await _run(handler, monkeypatch=monkeypatch)
    assert out["established"] is True and out["how"] == "bearer"
    assert any(p.endswith("/register") for p in seen)  # register attempted
    assert any(p.endswith("/login") for p in seen)     # then login succeeded
    assert ctx.client.default_headers.get("Authorization") == "Bearer logintokenonly123"
    await c.aclose()


@pytest.mark.asyncio
async def test_login_failure_is_fail_closed(monkeypatch):
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/register"):
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(401, json={"error": "invalid credentials"})

    out, ctx, c = await _run(handler, monkeypatch=monkeypatch)
    assert out["established"] is False
    assert ctx.client.default_headers == {}  # no header installed on failure
    assert ctx.blackboard["session"]["established"] is False
    await c.aclose()


@pytest.mark.asyncio
async def test_scope_proxy_error_is_reraised(monkeypatch):
    monkeypatch.delenv("SCOPE_PROXY_URL", raising=False)
    monkeypatch.delenv("RTS_ALLOW_DIRECT", raising=False)

    def handler(req: httpx.Request) -> httpx.Response:  # must never be reached
        return httpx.Response(200, json={"token": "x"})

    # No proxy and no allow_direct -> _check_proxy_policy raises before any egress.
    c = ScopedClient("http://t.local:3000", transport=httpx.MockTransport(handler))
    ctx = ToolContext(client=c, blackboard={})
    with pytest.raises(ScopeProxyRequiredError):
        await _tool().func(ctx, {})
    assert c.log == []  # nothing fabricated
    await c.aclose()


@pytest.mark.asyncio
async def test_explicit_endpoints_from_args(monkeypatch):
    seen: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req.url.path)
        return httpx.Response(200, json={"access_token": "argtoken123456"})

    out, ctx, c = await _run(
        handler,
        args={"register_endpoint": "/api/signup", "login_endpoint": "/api/signin"},
        monkeypatch=monkeypatch,
    )
    assert out["established"] is True
    assert "/api/signup" in seen and "/api/signin" in seen
    await c.aclose()


# --------------------------------------------------------------------------- #
#  ScopedClient.default_headers — the wiring the bootstrap relies on           #
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_default_headers_applied_to_every_request(monkeypatch):
    monkeypatch.delenv("SCOPE_PROXY_URL", raising=False)
    seen: list[dict] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(dict(req.headers))
        return httpx.Response(200, text="ok")

    c = _client(handler)
    c.default_headers["Authorization"] = "Bearer run-session-token"
    await c.get("/a")
    await c.get("/b")
    assert all(h.get("authorization") == "Bearer run-session-token" for h in seen)
    await c.aclose()


@pytest.mark.asyncio
async def test_per_call_header_overrides_default(monkeypatch):
    monkeypatch.delenv("SCOPE_PROXY_URL", raising=False)
    seen: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req.headers.get("authorization", ""))
        return httpx.Response(200, text="ok")

    c = _client(handler)
    c.default_headers["Authorization"] = "Bearer default"
    await c.get("/a", headers={"Authorization": "Bearer percall"})
    assert seen == ["Bearer percall"]
    await c.aclose()


@pytest.mark.asyncio
async def test_default_headers_empty_by_default_no_regression(monkeypatch):
    monkeypatch.delenv("SCOPE_PROXY_URL", raising=False)
    seen: list[dict] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(dict(req.headers))
        return httpx.Response(200, text="ok")

    c = _client(handler)
    assert c.default_headers == {}
    await c.get("/a")
    assert "authorization" not in seen[0] and "cookie" not in seen[0]
    await c.aclose()
