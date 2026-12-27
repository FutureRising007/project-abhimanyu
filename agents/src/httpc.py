"""Centralized HTTP client — THE single seam for outbound target traffic.

All agent traffic routes through the Go scope proxy: when SCOPE_PROXY_URL is set
(or an explicit proxy= is passed), every request is tunnelled through it, so the
allowlist, rate limits, destructive-action blocks and evidence logging are
enforced centrally. FAIL-CLOSED: if no proxy is configured, requests raise
ScopeProxyRequiredError BEFORE any network I/O unless an operator explicitly opts
in to direct local-dev traffic via allow_direct=True or RTS_ALLOW_DIRECT=1.

SAFETY: all target traffic must flow through here. No module calls httpx directly.
"""
from __future__ import annotations

import json
import os
import re
from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx

request_budget_guard: ContextVar[Callable[[], None] | None] = ContextVar("request_budget_guard", default=None)

_SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "api-key",
    "apikey",
    "set-cookie",
    "x-auth-token",
    "private-token",
    "x-goog-api-key",
    "x-amz-security-token",
}


class ScopeProxyRequiredError(RuntimeError):
    """Raised when target traffic is attempted without the Go scope proxy."""


class OffScopeURLError(RuntimeError):
    """Raised when a request path is an absolute/protocol-relative URL whose origin is
    not the configured target — i.e. an attempt (LLM hallucination or target prompt
    injection) to steer traffic off-target (SSRF)."""


def _direct_opt_in(allow_direct: bool) -> bool:
    env_ok = os.getenv("RTS_ALLOW_DIRECT", "").strip().lower() in ("1", "true", "yes")
    return bool(allow_direct) or env_ok


def _proxy_from_env_or_arg(proxy: Optional[str]) -> Optional[str]:
    if proxy is not None:
        return proxy.strip() or None
    return (os.getenv("SCOPE_PROXY_URL") or "").strip() or None


@dataclass
class Exchange:
    """One request/response pair, kept as raw evidence."""
    method: str
    url: str
    status: int
    request_headers: dict[str, str]
    request_body: Optional[str]
    response_headers: dict[str, str]
    response_body: str

    def as_request_text(self) -> str:
        url = urlsplit(self.url)
        query = urlencode([(key, _redact(key, value)) for key, value in parse_qsl(url.query, keep_blank_values=True)])
        safe_url = urlunsplit((url.scheme, url.netloc.rsplit("@", 1)[-1], url.path, query, ""))
        lines = [f"{self.method} {safe_url}"]
        for k, v in self.request_headers.items():
            lines.append(f"{k}: {_redact(k, v)}")
        if self.request_body:
            lines.append("")
            lines.append(_redact_body(self.request_body))
        return "\n".join(lines)

    def as_response_text(self, limit: int = 2000) -> str:
        lines = [f"HTTP {self.status}"]
        for k, v in (self.response_headers or {}).items():
            lines.append(f"{k}: {_redact(k, v)}")
        body = _redact_body(self.response_body or "")
        snippet = body[:max(0, limit)]
        if len(body) > limit:
            snippet += f"\n...<truncated {len(body) - limit} more chars>"
        return "\n".join(lines) + "\n\n" + snippet


_SENSITIVE_KEY = re.compile(r"password|passwd|token|secret|authorization|cookie|api[_-]?key|credential|session[_-]?id", re.I)
_BEARER = re.compile(r"\b(Bearer|Basic)\s+[^\s\"',;}]+", re.I)
_ASSIGNMENT = re.compile(
    r"""(?i)([\w.-]*(?:password|passwd|token|secret|authorization|cookie|api[_-]?key|credential|session[_-]?id)[\w.-]*["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s&,;}<]+)"""
)


def _redact_body(body: str) -> str:
    def scrub(value):
        if isinstance(value, dict):
            return {key: "<redacted>" if _SENSITIVE_KEY.search(key) else scrub(item)
                    for key, item in value.items()}
        if isinstance(value, list):
            return [scrub(item) for item in value]
        return _BEARER.sub(r"\1 <redacted>", value) if isinstance(value, str) else value

    try:
        parsed = json.loads(body)
        if isinstance(parsed, (dict, list)):
            return json.dumps(scrub(parsed), ensure_ascii=False)
    except (ValueError, RecursionError):
        pass
    return _ASSIGNMENT.sub(r"\1<redacted>", _BEARER.sub(r"\1 <redacted>", body))


def _redact(key: str, value: str) -> str:
    lk = (key or "").strip().lower()
    if lk in ("authorization", "proxy-authorization"):
        low = (value or "").lower()
        if low.startswith("bearer "):
            return "Bearer <redacted>"
        if low.startswith("basic "):
            return "Basic <redacted>"
        return "<redacted>"
    if lk in _SENSITIVE_HEADERS or _SENSITIVE_KEY.search(lk):
        return "<redacted>"
    return value


class ScopedClient:
    """Async HTTP client. Records every exchange into `self.log`."""

    def __init__(self, base_url: str, timeout: float = 20.0,
                 proxy: Optional[str] = None, allow_direct: bool = False,
                 transport: Optional[httpx.AsyncBaseTransport] = None) -> None:
        self.base_url = base_url.rstrip("/")
        # The scope proxy is the mandatory chokepoint: SCOPE_PROXY_URL (or an
        # explicit proxy=) routes ALL target traffic through the Go proxy.
        self.proxy = _proxy_from_env_or_arg(proxy)
        self.allow_direct = bool(allow_direct)
        kw: dict[str, Any] = {
            "base_url": self.base_url,
            "timeout": timeout,
            # Never let ambient HTTP_PROXY/HTTPS_PROXY/ALL_PROXY/NO_PROXY hijack traffic.
            "trust_env": False,
        }
        # In httpx 0.29 passing `proxy` together with `transport` mounts the proxy
        # transport ahead of the custom transport — so omit `proxy` kwarg when a
        # custom transport (e.g. MockTransport in tests) is explicitly supplied.
        if transport is not None:
            kw["transport"] = transport
        elif self.proxy:
            kw["proxy"] = self.proxy
        self._client = httpx.AsyncClient(**kw)
        self.log: list[Exchange] = []
        # Default headers merged into EVERY request (a per-call `headers=` wins). Empty by
        # default so behaviour is unchanged until an auth bootstrap installs a session
        # credential here, making every later request on the run authenticated without
        # editing each attack tool (see docs/IMPLEMENTATION_METHODS_GAP_CLOSURE.md §2.1).
        self.default_headers: dict[str, str] = {}

    @property
    def via_proxy(self) -> bool:
        return bool(self.proxy)

    def _check_proxy_policy(self) -> None:
        if self.proxy:
            return
        if not _direct_opt_in(self.allow_direct):
            raise ScopeProxyRequiredError(
                "SCOPE_PROXY_URL is not set — refusing direct target traffic "
                "(all target traffic must go through the Go scope proxy). "
                "Set SCOPE_PROXY_URL or explicitly opt in with allow_direct=True / RTS_ALLOW_DIRECT=1."
            )

    def _assert_in_scope(self, path: str) -> None:
        # Relative paths (no scheme AND no netloc) merge onto base_url — safe. An absolute
        # ("http://evil/x") or protocol-relative ("//evil/x") URL would override base_url
        # in httpx, so its origin MUST equal the target's, else it's an SSRF attempt.
        sp = urlsplit(path)
        if not sp.scheme and not sp.netloc:
            return
        b = urlsplit(self.base_url)
        scheme_ok = (not sp.scheme) or sp.scheme.lower() == b.scheme.lower()
        if sp.netloc.lower() != b.netloc.lower() or not scheme_ok:
            raise OffScopeURLError(
                f"refusing off-scope URL {path!r}: target origin is "
                f"{b.scheme}://{b.netloc}. All traffic must stay on the target."
            )

    async def request(
        self,
        method: str,
        path: str,
        *,
        headers: Optional[dict[str, str]] = None,
        json: Any = None,
        files: Any = None,
        data: Any = None,
        content: Any = None,
        stream_limit: Optional[int] = None,
    ) -> tuple[httpx.Response, Exchange]:
        self._check_proxy_policy()  # BEFORE any network I/O
        self._assert_in_scope(path)  # refuse LLM/target attempts to leave the target origin
        if guard := request_budget_guard.get():
            guard()
        if self.default_headers:
            # Run-wide default headers (e.g. a bootstrapped session credential), with any
            # per-call header taking precedence. Never mutates the caller's dict.
            merged = dict(self.default_headers)
            if headers:
                merged.update(headers)
            headers = merged
        if stream_limit is None:
            # Default path unchanged: full response buffered into Exchange for existing oracles.
            # Multipart uploads (files=/data=) and JSON bodies are mutually exclusive in httpx,
            # so only forward the kwargs that are actually set.
            extra: dict[str, Any] = {}
            if content is not None:
                extra["content"] = content
                if data is not None:
                    extra["data"] = data
            elif files is not None or data is not None:
                if files is not None:
                    extra["files"] = files
                if data is not None:
                    extra["data"] = data
            else:
                extra["json"] = json
            r = await self._client.request(method, path, headers=headers, **extra)
            body_text = r.text
            resp_out = r
        else:
            # Bounded streaming read for large resources (e.g. multi-MB vendored JS bundles):
            # read at most `limit` bytes from the wire, close the stream, and keep both the
            # returned response and Exchange.response_body bounded so client.log can't OOM.
            try:
                limit = max(1024, min(int(stream_limit), 4 * 1024 * 1024))
            except (TypeError, ValueError):
                limit = 131072
            req = self._client.build_request(method, path, headers=headers, json=json)
            r = await self._client.send(req, stream=True)
            buf = bytearray()
            truncated = False
            try:
                async for chunk in r.aiter_bytes(chunk_size=16384):
                    remaining = limit - len(buf)
                    if remaining <= 0:
                        truncated = True
                        break
                    if len(chunk) > remaining:
                        buf.extend(chunk[:remaining])
                        truncated = True
                        break
                    buf.extend(chunk)
            finally:
                await r.aclose()
            raw = bytes(buf)
            enc = (r.charset_encoding or "utf-8")
            try:
                text = raw.decode(enc, errors="replace")
            except LookupError:
                text = raw.decode("utf-8", errors="replace")
            if truncated:
                body_text = text + f"\n...[stream_limit: body read capped at {limit} bytes]"
            else:
                body_text = text
            clean_h = {k: v for k, v in r.headers.items()
                       if k.lower() not in ("content-length", "content-encoding", "transfer-encoding")}
            resp_out = httpx.Response(status_code=r.status_code, headers=clean_h,
                                      content=raw, request=r.request)
        ex = Exchange(
            method=(r.request.method or method).upper(),
            url=str(r.request.url),  # actual wire URL after httpx base_url merge/normalization
            status=r.status_code,
            request_headers=dict(r.request.headers),  # actual wire headers (content-type, length, merged)
            request_body=(content if isinstance(content, str) else
                          (_multipart_summary(files, data) if (files is not None or data is not None)
                           else _as_text(json))),
            response_headers={k: v for k, v in r.headers.items()},
            response_body=body_text,
        )
        self.log.append(ex)
        return resp_out, ex

    async def get(self, path: str, **kw):
        return await self.request("GET", path, **kw)

    async def post(self, path: str, **kw):
        return await self.request("POST", path, **kw)

    async def post_multipart(self, path: str, *, files: Any, data: Any = None,
                             headers: Optional[dict[str, str]] = None):
        """Multipart/form-data POST (file upload), through the same proxy/scope guard."""
        return await self.request("POST", path, files=files, data=data, headers=headers)

    async def aclose(self) -> None:
        await self._client.aclose()


def _as_text(json_body: Any) -> Optional[str]:
    if json_body is None:
        return None
    import json as _json
    try:
        return _json.dumps(json_body)
    except Exception:
        return str(json_body)


def _multipart_summary(files: Any, data: Any) -> str:
    """A compact, non-binary record of a multipart upload for the evidence log — never the
    raw file bytes (which may be large/binary). Captures field name, filename, content-type."""
    parts: list[str] = []
    if isinstance(files, dict):
        items = files.items()
    elif isinstance(files, (list, tuple)):
        items = enumerate(files)
    else:
        items = []
    for key, spec in items:
        field = key if isinstance(key, str) else (spec[0] if isinstance(spec, (list, tuple)) and spec else str(key))
        fname = ctype = ""
        tup = spec[1] if (isinstance(spec, (list, tuple)) and len(spec) > 1) else spec
        if isinstance(tup, (list, tuple)):
            fname = str(tup[0]) if len(tup) > 0 else ""
            if len(tup) > 2:
                ctype = str(tup[2])
        parts.append(f"file[{field}]={fname}{(' (' + ctype + ')') if ctype else ''}")
    if data:
        parts.append(f"data={_as_text(data)}")
    return "multipart: " + ", ".join(parts) if parts else "multipart"
