"""Frontend JS-bundle / SPA recon (zero-LLM).

Modern SPAs (React/Next.js/Angular) ship their API map inside JS bundles rather than
in crawlable HTML links. Fetch the bundles a page references and regex-extract the
``/api/*`` routes, GraphQL URLs, and any leaked BaaS keys — turning an opaque SPA into
real Endpoint surfaces. Pure extraction (``extract_from_js``) is unit-testable offline.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

from ..secrets.scanner import SecretHit, scan_text

_SCRIPT_SRC = re.compile(r"""<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
# Quoted path literals that look like server routes (conservative to limit noise).
_ROUTE = re.compile(
    r"""["'`](/(?:api|rest|graphql|gql|v\d|rpc|auth|users|admin|oauth|internal)"""
    r"""[A-Za-z0-9_\-/.:{}$]*)["'`]""")
_GRAPHQL = re.compile(r"""["'`]((?:https?://[^"'`]+)?/(?:api/)?(?:graphql|gql))["'`]""", re.IGNORECASE)
_MAX_BUNDLES = 10


def _same_origin_js(html: str, base_url: str) -> list[str]:
    base = urlsplit(base_url)
    base_key = ((base.hostname or "").lower(), base.port or (443 if base.scheme == "https" else 80))
    out: list[str] = []
    for src in _SCRIPT_SRC.findall(html or ""):
        if not src or src.startswith(("data:", "blob:")):
            continue
        sp = urlsplit(urljoin(base_url + ("" if base_url.endswith("/") else "/"), src))
        if sp.scheme and sp.scheme not in ("http", "https"):
            continue
        if sp.hostname and ((sp.hostname.lower(),
                             sp.port or (443 if sp.scheme == "https" else 80)) != base_key):
            continue
        if not re.search(r"\.m?js($|\?)", (sp.path or "").lower()):
            continue
        p = sp.path + (("?" + sp.query) if sp.query else "")
        if p not in out:
            out.append(p)
    return out[:_MAX_BUNDLES]


def extract_from_js(js: str) -> dict:
    """Pull route literals, GraphQL URLs, and secret hits out of one JS bundle body."""
    routes: list[str] = []
    for m in _ROUTE.findall(js or ""):
        # Drop obvious non-routes (regex fragments, file extensions in the literal).
        if len(m) > 120 or m.endswith((".js", ".css", ".map", ".png", ".svg", ".woff")):
            continue
        if m not in routes:
            routes.append(m)
    gql: list[str] = []
    for m in _GRAPHQL.findall(js or ""):
        path = urlsplit(m).path or m
        if path not in gql:
            gql.append(path)
    secrets = scan_text(js or "", path="(js-bundle)")
    return {"routes": routes[:200], "graphql": gql, "secrets": secrets}


async def discover(scanner, origin_root: str, root_html: str, base_wire_url: str) -> dict:
    """Fetch same-origin JS bundles referenced by the root page and extract surfaces.
    Returns {api_paths:[...], graphql_urls:[...], secrets:[SecretHit...]}. Never raises."""
    api_paths: list[str] = []
    graphql_urls: list[str] = []
    secrets: list[SecretHit] = []
    bundles = _same_origin_js(root_html, base_wire_url)
    # Next.js apps expose a build manifest that lists every chunk; probe the common one.
    for extra in ("/_next/static/chunks/main.js", "/_next/static/chunks/pages/_app.js"):
        if extra not in bundles:
            bundles.append(extra)
    for b in bundles[:_MAX_BUNDLES]:
        try:
            res = await scanner.fetch_full(origin_root.rstrip("/") + b if b.startswith("/")
                                           else urljoin(base_wire_url, b))
        except Exception:  # noqa: BLE001 — one bundle failing must not abort recon
            continue
        if not res:
            continue
        status, text, _h = res
        if status < 200 or status >= 300 or not text:
            continue
        got = extract_from_js(text)
        for r in got["routes"]:
            if r not in api_paths:
                api_paths.append(r)
        for g in got["graphql"]:
            if g not in graphql_urls:
                graphql_urls.append(g)
        secrets.extend(got["secrets"])
    if api_paths or graphql_urls or secrets:
        print(f"[recon] JS bundles: {len(api_paths)} route(s), "
              f"{len(graphql_urls)} graphql url(s), {len(secrets)} key(s)")
    return {"api_paths": api_paths, "graphql_urls": graphql_urls, "secrets": secrets}
