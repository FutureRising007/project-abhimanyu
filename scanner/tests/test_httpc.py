"""ScopedScanner fail-closed policy and MockTransport tests (sync wrappers via asyncio.run)."""
from __future__ import annotations

import asyncio

import httpx
import pytest

from src.httpc import Probe, ScopeProxyRequiredError, ScopedScanner


def test_probe_without_proxy_raises_not_none(monkeypatch):
    monkeypatch.delenv("SCOPE_PROXY_URL", raising=False)
    monkeypatch.delenv("RTS_ALLOW_DIRECT", raising=False)
    calls: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(req)
        return httpx.Response(200, text="should not run")

    async def run():
        s = ScopedScanner("http://target.local:3000", transport=httpx.MockTransport(handler))
        assert s.via_proxy is False
        try:
            with pytest.raises(ScopeProxyRequiredError, match="SCOPE_PROXY_URL"):
                await s.probe("/robots.txt")
            with pytest.raises(ScopeProxyRequiredError):
                await s.probe("/api/Users", method="GET")
        finally:
            await s.aclose()

    asyncio.run(run())
    assert calls == []  # policy enforced BEFORE network I/O


def test_probe_allow_direct_and_env_opt_in_record_real_wire_url(monkeypatch):
    monkeypatch.delenv("SCOPE_PROXY_URL", raising=False)
    monkeypatch.delenv("RTS_ALLOW_DIRECT", raising=False)
    seen: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(str(req.url))
        return httpx.Response(200, text="A" * 700, headers={"Server": "mock-srv"})

    async def run():
        # allow_direct ctor opt-in
        s = ScopedScanner("http://target.local:3000/app", allow_direct=True,
                          transport=httpx.MockTransport(handler))
        try:
            p = await s.probe("/a/../robots.txt")
            assert isinstance(p, Probe)
            assert p.status == 200
            assert p.url == seen[0] == "http://target.local:3000/app/robots.txt"
            assert p.body_snippet == "A" * 600  # 600-char snippet contract unchanged
            assert p.headers.get("server") == "mock-srv"

            p2 = await s.probe("api/Users")
            assert p2 is not None and p2.url == "http://target.local:3000/app/api/Users"
        finally:
            await s.aclose()

        # RTS_ALLOW_DIRECT env opt-in
        monkeypatch.setenv("RTS_ALLOW_DIRECT", "1")
        s2 = ScopedScanner("http://target.local:3000", transport=httpx.MockTransport(handler))
        try:
            assert s2.via_proxy is False
            p3 = await s2.probe("/login")
            assert p3 is not None and p3.url == "http://target.local:3000/login"
        finally:
            await s2.aclose()

    asyncio.run(run())


def test_scanner_proxy_config_and_trust_env(monkeypatch):
    monkeypatch.setenv("SCOPE_PROXY_URL", "http://scopeproxy.local:8081")
    monkeypatch.setenv("HTTP_PROXY", "http://evil-proxy:1")
    monkeypatch.setenv("HTTPS_PROXY", "http://evil-proxy:1")

    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="ok")

    async def run():
        s = ScopedScanner("http://target.local:3000", transport=httpx.MockTransport(handler))
        assert s.via_proxy is True and s.proxy == "http://scopeproxy.local:8081"
        assert s._client._trust_env is False
        try:
            p = await s.probe("/")
            assert p is not None and p.url == "http://target.local:3000/"
        finally:
            await s.aclose()

        # Without custom transport, proxy mount must be explicit proxy, never env proxy.
        s2 = ScopedScanner("http://target.local:3000")
        assert s2._client._trust_env is False
        mounted = next(iter(s2._client._mounts.values()))
        assert mounted._pool._proxy_url.host == b"scopeproxy.local"
        await s2.aclose()

    asyncio.run(run())


def test_probe_http_error_still_returns_none_with_mock(monkeypatch):
    monkeypatch.delenv("SCOPE_PROXY_URL", raising=False)

    def handler(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("boom", request=req)

    async def run():
        s = ScopedScanner("http://target.local:3000", allow_direct=True,
                          transport=httpx.MockTransport(handler))
        try:
            assert await s.probe("/unreachable") is None
        finally:
            await s.aclose()

    asyncio.run(run())
