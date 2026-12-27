"""Scanner's scoped HTTP client — proxy-aware, zero-LLM.

All recon HTTP traffic routes through the Go scope proxy (SCOPE_PROXY_URL or
explicit proxy=). FAIL-CLOSED: if no proxy is configured, `probe` raises
ScopeProxyRequiredError before any network I/O unless explicitly opted into direct
local-dev traffic via allow_direct=True or RTS_ALLOW_DIRECT=1.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urljoin, urlsplit

import httpx


class ScopeProxyRequiredError(RuntimeError):
    """Raised when scan traffic is attempted without the Go scope proxy."""


class OffScopeURLError(RuntimeError):
    """Raised when an absolute/protocol-relative probe URL points off target origin."""


@dataclass
class Probe:
    method: str
    url: str
    status: int
    headers: dict[str, str]
    body_snippet: str
    # Set from the proxy's authoritative X-Scope-* headers (HIGH-12): a scope-policy block
    # vs. a proxy->target upstream failure. Defaults keep positional Probe(...) construction
    # unchanged and let a header-less older proxy fall back to the JSON body marker.
    is_proxy_block: bool = False
    is_upstream_error: bool = False


def _origin_key(u) -> tuple[str, int]:
    scheme = (u.scheme or "http").lower()
    host = (u.hostname or "").lower().rstrip(".")
    port = u.port or (443 if scheme == "https" else 80)
    return host, port


class ScopedScanner:
    def __init__(self, base_url: str, timeout: float = 10.0,
                 proxy: Optional[str] = None, allow_direct: bool = False,
                 transport: Optional[httpx.AsyncBaseTransport] = None) -> None:
        self.base_url = base_url.rstrip("/")
        if proxy is not None:
            self.proxy = proxy.strip() or None
        else:
            self.proxy = (os.getenv("SCOPE_PROXY_URL") or "").strip() or None
        self.allow_direct = bool(allow_direct)
        kw = {
            "base_url": self.base_url,
            "timeout": timeout,
            "follow_redirects": False,
            "trust_env": False,
        }
        if transport is not None:
            kw["transport"] = transport
        elif self.proxy:
            kw["proxy"] = self.proxy
        self._client = httpx.AsyncClient(**kw)

    @property
    def via_proxy(self) -> bool:
        return bool(self.proxy)

    def _check_proxy_policy(self) -> None:
        if self.proxy:
            return
        env_ok = os.getenv("RTS_ALLOW_DIRECT", "").strip().lower() in ("1", "true", "yes")
        if not (self.allow_direct or env_ok):
            raise ScopeProxyRequiredError(
                "SCOPE_PROXY_URL is not set — refusing direct target traffic "
                "(all scan traffic must go through the Go scope proxy). "
                "Set SCOPE_PROXY_URL or explicitly opt in with allow_direct=True / RTS_ALLOW_DIRECT=1."
            )

    def _assert_in_scope(self, path: str) -> None:
        """Block off-origin absolute / protocol-relative URLs before any network I/O."""
        if not isinstance(path, str) or not path.strip():
            raise OffScopeURLError("empty probe path")
        base = urlsplit(self.base_url)
        resolved = urlsplit(urljoin(self.base_url + "/", path.strip()))
        if resolved.scheme not in ("http", "https") or not resolved.hostname:
            raise OffScopeURLError(f"probe URL is not http(s): {path!r}")
        if _origin_key(resolved) != _origin_key(base):
            raise OffScopeURLError(
                f"probe URL {path!r} resolves to {resolved.scheme}://{resolved.netloc} "
                f"outside target origin {base.scheme}://{base.netloc}"
            )

    async def probe(self, path: str, method: str = "GET") -> Optional[Probe]:
        # Policy checks MUST run before (and outside) except httpx.HTTPError so a
        # missing proxy or off-origin URL fails loudly instead of becoming None.
        self._check_proxy_policy()
        self._assert_in_scope(path)
        try:
            r = await self._client.request(method, path)
        except httpx.HTTPError:
            return None
        h = r.headers
        # Header-first detection (authoritative, never truncated); fall back to the compact
        # JSON body marker within the first 2000 chars for a header-less older proxy so a
        # long denied URL can't push the marker past the stored 600-char snippet (HIGH-12).
        compact = (r.text or "").replace(" ", "")
        is_block = (h.get("x-scope-block") == "1"
                    or (h.get("x-scope-proxy") == "1" and r.status_code == 403)
                    or (r.status_code == 403 and '"scope_proxy":true' in compact[:2000]))
        is_up_err = (h.get("x-scope-upstream-error") == "1"
                     or (r.status_code == 502 and '"scope_proxy_upstream_error":true' in compact[:2000]))
        return Probe(
            method=method,
            url=str(r.request.url),  # actual wire URL, not base_url + path concatenation
            status=r.status_code,
            headers={k: v for k, v in r.headers.items()},
            body_snippet=r.text[:600],
            is_proxy_block=is_block,
            is_upstream_error=is_up_err,
        )

    async def fetch_full(self, path: str, method: str = "GET",
                         max_bytes: int = 2_000_000) -> Optional[tuple[int, str, dict]]:
        """Like probe() but returns the FULL body (capped at max_bytes), for parsing
        OpenAPI/Swagger specs and JS bundles where the 600-char snippet is useless.
        Same fail-closed policy + in-scope checks run first. Returns (status, text, headers)
        or None on a transport error. The proxy's own block/upstream pages are returned as-is
        so the caller can detect them via status (the recon pipeline already knows those codes)."""
        self._check_proxy_policy()
        self._assert_in_scope(path)
        try:
            r = await self._client.request(method, path)
        except httpx.HTTPError:
            return None
        text = r.text
        if len(text) > max_bytes:
            text = text[:max_bytes]
        return r.status_code, text, {k: v for k, v in r.headers.items()}

    async def aclose(self) -> None:
        await self._client.aclose()
