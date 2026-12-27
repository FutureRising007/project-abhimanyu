"""ScopedClient proxy-seam tests (construction + MockTransport, no real network)."""
from __future__ import annotations

import httpx
import pytest
from src.httpc import ScopeProxyRequiredError, ScopedClient, _redact


@pytest.mark.asyncio
async def test_direct_when_no_proxy(monkeypatch):
    monkeypatch.delenv("SCOPE_PROXY_URL", raising=False)
    c = ScopedClient("http://localhost:3000")
    assert c.via_proxy is False
    await c.aclose()


def test_evidence_redacts_nested_credentials_and_query():
    from src.httpc import Exchange

    marker = "sensitive-fixture-value"
    exchange = Exchange(
        "POST", f"https://fixture.invalid/?api_key={marker}", 200, {},
        f'{{"form": {{"password": "{marker}"}}}}', {},
        f'{{"session": {{"token": "{marker}"}}, "status": "ok"}}',
    )
    assert marker not in exchange.as_request_text()
    assert marker not in exchange.as_response_text()
    assert marker in exchange.response_body
    assert '"status": "ok"' in exchange.as_response_text()


@pytest.mark.asyncio
async def test_explicit_proxy_wins(monkeypatch):
    monkeypatch.delenv("SCOPE_PROXY_URL", raising=False)
    c = ScopedClient("http://localhost:3000", proxy="http://localhost:8081")
    assert c.via_proxy is True and c.proxy == "http://localhost:8081"
    await c.aclose()


@pytest.mark.asyncio
async def test_env_proxy_picked_up(monkeypatch):
    monkeypatch.setenv("SCOPE_PROXY_URL", "http://localhost:8081")
    c = ScopedClient("http://localhost:3000")
    assert c.via_proxy is True
    await c.aclose()


# ---- fail-closed proxy policy + MockTransport behavior ---- #

@pytest.mark.asyncio
async def test_direct_without_proxy_raises_before_transport(monkeypatch):
    monkeypatch.delenv("SCOPE_PROXY_URL", raising=False)
    monkeypatch.delenv("RTS_ALLOW_DIRECT", raising=False)
    calls: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(req)
        return httpx.Response(200, text="should never happen")

    c = ScopedClient("http://t.local:3000", transport=httpx.MockTransport(handler))
    with pytest.raises(ScopeProxyRequiredError, match="SCOPE_PROXY_URL"):
        await c.get("/rest/basket/1")
    with pytest.raises(ScopeProxyRequiredError, match="SCOPE_PROXY_URL"):
        await c.post("/api/Users", json={"email": "a@b.c"})
    assert calls == []  # transport NEVER invoked
    assert c.log == []  # no fabricated exchanges recorded
    await c.aclose()


@pytest.mark.asyncio
async def test_allow_direct_flag_permits_mock_and_records_real_wire_url(monkeypatch):
    monkeypatch.delenv("SCOPE_PROXY_URL", raising=False)
    monkeypatch.delenv("RTS_ALLOW_DIRECT", raising=False)
    seen: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(str(req.url))
        return httpx.Response(200, json={"ok": True})

    c = ScopedClient("http://t.local:3000/app", allow_direct=True,
                     transport=httpx.MockTransport(handler))
    assert c.via_proxy is False
    r, ex = await c.get("/a/../b")
    assert r.status_code == 200
    assert ex.url == str(r.request.url) == seen[0]
    assert ex.url == "http://t.local:3000/app/b"  # httpx normalized merge, NOT string concat

    r2, ex2 = await c.get("foo")
    assert ex2.url == str(r2.request.url) == seen[1]
    assert len(c.log) == 2
    await c.aclose()


@pytest.mark.asyncio
async def test_rts_allow_direct_env_opt_in(monkeypatch):
    monkeypatch.delenv("SCOPE_PROXY_URL", raising=False)
    monkeypatch.setenv("RTS_ALLOW_DIRECT", "1")

    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(201, text="created")

    c = ScopedClient("http://t.local:3000", transport=httpx.MockTransport(handler))
    r, ex = await c.post("rest/register", json={"a": 1})
    assert r.status_code == 201 and ex.status == 201
    assert ex.url == str(r.request.url) == "http://t.local:3000/rest/register"
    # Explicit proxy="" also allowed only because opt-in is active.
    c2 = ScopedClient("http://t.local:3000", proxy="", transport=httpx.MockTransport(handler))
    assert c2.via_proxy is False
    r2, _ = await c2.get("/ping")
    assert r2.status_code == 201
    await c.aclose()
    await c2.aclose()


@pytest.mark.asyncio
async def test_proxy_config_ignores_ambient_env_proxy(monkeypatch):
    monkeypatch.setenv("SCOPE_PROXY_URL", "http://proxy.test:8081")
    monkeypatch.setenv("HTTP_PROXY", "http://evil-proxy:1")
    monkeypatch.setenv("HTTPS_PROXY", "http://evil-proxy:1")
    monkeypatch.setenv("ALL_PROXY", "http://evil-proxy:1")

    c = ScopedClient("http://t.local:3000")
    assert c.via_proxy is True and c.proxy == "http://proxy.test:8081"
    assert c._client._trust_env is False
    # httpx mounts the explicit proxy transport — and it must point at proxy.test, not evil-proxy.
    assert len(c._client._mounts) == 1
    mounted = next(iter(c._client._mounts.values()))
    proxy_url = mounted._pool._proxy_url
    assert proxy_url.host == b"proxy.test" and proxy_url.port == 8081

    # Even with explicit proxy configured and ambient env proxies set, a custom
    # transport override works cleanly without opening real proxy connections.
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="via-mock")

    c2 = ScopedClient("http://t.local:3000", transport=httpx.MockTransport(handler))
    assert c2.via_proxy is True  # policy check passes because self.proxy is set
    r, ex = await c2.get("/health")
    assert r.text == "via-mock" and ex.url == "http://t.local:3000/health"
    await c.aclose()
    await c2.aclose()


def test_redact_helper_cases():
    assert _redact("Authorization", "Bearer secret-token-123") == "Bearer <redacted>"
    assert _redact("authorization", "Basic dXNlcjpwYXNz") == "Basic <redacted>"
    assert _redact("Proxy-Authorization", "Basic xyz") == "Basic <redacted>"
    assert _redact("Authorization", "CustomScheme abc") == "<redacted>"
    assert _redact("Cookie", "sid=secret") == "<redacted>"
    assert _redact("X-Api-Key", "key123") == "<redacted>"
    assert _redact("api-key", "key123") == "<redacted>"
    assert _redact("apikey", "key123") == "<redacted>"
    assert _redact("Set-Cookie", "a=b") == "<redacted>"
    assert _redact("X-Auth-Token", "tok") == "<redacted>"
    assert _redact("X-Other", "plain") == "plain"


@pytest.mark.asyncio
async def test_exchange_evidence_headers_and_redaction(monkeypatch):
    monkeypatch.delenv("SCOPE_PROXY_URL", raising=False)
    monkeypatch.delenv("RTS_ALLOW_DIRECT", raising=False)

    def handler(req: httpx.Request) -> httpx.Response:
        assert req.headers.get("authorization") == "Bearer secret-token-123"
        return httpx.Response(
            200,
            text='{"UserId": 7, "data": "abcdefghijklmnop"}',
            headers={
                "Content-Type": "application/json",
                "Location": "/rest/next",
                "Set-Cookie": "session=supersecretcookievalue",
            },
        )

    c = ScopedClient("http://target.local:3000", proxy="http://proxy.test:8081",
                     transport=httpx.MockTransport(handler))
    r, ex = await c.post(
        "/rest/basket/6",
        json={"itemId": 1},
        headers={
            "Authorization": "Bearer secret-token-123",
            "Cookie": "sid=verysecretcookie",
            "X-Api-Key": "raw-api-key-999",
            "X-Auth-Token": "auth-tok-secret",
            "X-Normal": "keepme",
        },
    )
    assert r.status_code == 200
    assert ex.url == str(r.request.url) == "http://target.local:3000/rest/basket/6"
    # Actual wire headers captured (merged + content-type + content-length), not just caller dict.
    assert "content-type" in ex.request_headers
    assert ex.request_headers.get("content-type") == "application/json"
    assert "content-length" in ex.request_headers

    req_txt = ex.as_request_text()
    assert "Bearer <redacted>" in req_txt
    assert "secret-token-123" not in req_txt
    assert "verysecretcookie" not in req_txt and "sid=" not in req_txt
    assert "raw-api-key-999" not in req_txt
    assert "auth-tok-secret" not in req_txt
    assert "x-api-key: <redacted>" in req_txt.lower()
    assert "cookie: <redacted>" in req_txt.lower()
    assert "keepme" in req_txt
    assert '"itemId": 1' in req_txt

    resp_txt = ex.as_response_text()
    assert resp_txt.startswith("HTTP 200")
    assert "content-type: application/json" in resp_txt.lower()
    assert "location: /rest/next" in resp_txt.lower()
    assert "supersecretcookievalue" not in resp_txt
    assert "set-cookie: <redacted>" in resp_txt.lower()
    assert '"UserId": 7' in resp_txt

    short = ex.as_response_text(limit=10)
    assert short.startswith("HTTP 200")
    assert f"...<truncated {len(ex.response_body) - 10} more chars>" in short
    assert '"UserId": 7' not in short  # body cut at limit, headers still intact
    await c.aclose()
