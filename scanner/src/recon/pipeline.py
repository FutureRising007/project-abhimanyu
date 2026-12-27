"""Recon pipeline (zero-LLM): subdomains -> http probe + fingerprint -> crawl,
tagging each surface so the control-plane matcher can trigger the right squad.

External tools (subfinder/httpx/katana/nuclei) are used when present; otherwise a
pure-Python fallback probes a seed set + small wordlist and extracts links. Either
way it writes typed Host/Endpoint nodes + edges into the GraphSink.
"""
from __future__ import annotations

import asyncio
import re
from typing import Optional
from urllib.parse import urljoin, urlsplit

from ..graph_sink import GraphSink, Node
from ..httpc import Probe, ScopedScanner
from . import bundles, forms, openapi, static_refs, tools


class TargetUnreachableError(RuntimeError):
    """Raised when no probe got any response — the target or scope proxy is down.
    Prevents persisting an empty 'clean' scan that looks like a secure target."""


def _eff_port(sp) -> int:
    """Effective port for a urlsplit result (default by scheme)."""
    if sp.port:
        return sp.port
    return 443 if sp.scheme == "https" else 80

# Seed paths worth probing on ANY web target. Stack-neutral first (spec/SPA/auth
# discovery that generalizes), then a few well-known app-specific paths kept only as
# cheap extra coverage — recon's real surface map now comes from schema-aware parsing
# (OpenAPI/Swagger, JS bundles, HTML forms) below, not from this list.
SEED_PATHS = [
    "/", "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
    # schema / API discovery (stack-neutral)
    "/openapi.json", "/swagger.json", "/v3/api-docs", "/api-docs", "/openapi.yaml",
    "/graphql", "/api/graphql", "/api", "/api/v1", "/api/v1/users",
    # auth discovery (stack-neutral)
    "/login", "/signin", "/signup", "/register", "/auth/login", "/users/v1/login",
    # ops / exposure (stack-neutral)
    "/metrics", "/actuator/health", "/health", "/.env", "/.git/config", "/admin",
    "/download?file=readme.md",
    # a few well-known app paths (cheap extra coverage; no longer load-bearing)
    "/rest/products/search?q=", "/api/Users", "/api/Products", "/rest/user/login",
    "/rest/basket/1", "/api/Feedbacks",
]

# Small dir/file wordlist (fallback stand-in for ffuf/gobuster).
WORDLIST = [
    "admin", "api", "graphql", "login", "config", "backup", "debug",
    "swagger", "api-docs", "metrics", "status", "health", "uploads",
]

_NUMERIC_SEG = re.compile(r"/\d+(?:/|$|\?)")
# OpenAPI/REST template segment, e.g. "/users/v1/{username}" or "/books/:id" — a
# parameterised object id, the trigger for BOLA/IDOR playbooks just like a numeric id.
_TEMPLATE_SEG = re.compile(r"/(?:\{[^/}]+\}|:[A-Za-z_][A-Za-z0-9_]*)(?:/|$)")
# Capture the whole attribute value up to a quote or fragment — crucially KEEPING the
# "?query" (it was previously stopped at "?", so "/products?q=1&file=x" lost its query and
# never got tagged query_param / file_param, starving the WebExploit playbooks).
_LINK = re.compile(r"""(?:href|src)\s*=\s*["']([^"'#]+)""", re.IGNORECASE)

# Scope-proxy / infrastructure responses that are NOT real target endpoints.
_INFRA_STATUS = frozenset({429, 502, 503, 504})


def _is_proxy_block(pr: Probe) -> bool:
    """The Go scope proxy denies out-of-scope hosts with 403 + a {"scope_proxy":true} body
    and an authoritative X-Scope-Block header. That is the proxy talking, not the target —
    never a real endpoint. Header-first (via the Probe flag) so a long denied URL can't push
    the body marker past the stored snippet; body fallback for a header-less older proxy."""
    return bool(getattr(pr, "is_proxy_block", False)) or (
        pr.status == 403 and "scope_proxy" in (pr.body_snippet or "").replace(" ", ""))


def _is_upstream_error(pr: Probe) -> bool:
    """A proxy->target upstream failure (502 + X-Scope-Upstream-Error) — the target is down
    or unresolvable, NOT a live surface and NOT proof the target was reached."""
    return bool(getattr(pr, "is_upstream_error", False)) or (
        pr.status == 502 and "scope_proxy_upstream_error" in (pr.body_snippet or "").replace(" ", ""))


def _is_live_endpoint(pr: Optional[Probe]) -> bool:
    """Whether a probe result is a real, live surface worth recording as an Endpoint.

    2xx is live. 401/403 means the endpoint EXISTS but is protected — still a surface
    (it feeds jwt/login triggers). A /graphql route answering 400 to a queryless GET is a
    real GraphQL server (so graphql-introspection can run its POST). Everything else is
    noise that used to inflate the graph: no response, 404, 3xx redirects, other 5xx
    server errors, rate-limits, and the scope proxy's own block/upstream-error pages.
    """
    if pr is None or _is_proxy_block(pr) or _is_upstream_error(pr) or pr.status in _INFRA_STATUS:
        return False
    if 200 <= pr.status < 300:
        return True
    if pr.status in (401, 403):
        return True
    # GraphQL servers commonly 400 a GET with no query — still a live surface (HIGH-10).
    if pr.status == 400 and "graphql" in (urlsplit(pr.url).path or "").lower():
        return True
    return False


def _status_is_live(status: "int | None", path: str) -> bool:
    """Status-only mirror of `_is_live_endpoint`, for an endpoint katana already FETCHED (it
    reports a status code, not a ProbeResult). Keep 2xx, 401/403, and a GraphQL 400; drop None,
    infra statuses, 404, 3xx and other 5xx so a crawled-but-dead link never inflates the graph."""
    if not isinstance(status, int) or status in _INFRA_STATUS:
        return False
    if 200 <= status < 300:
        return True
    if status in (401, 403):
        return True
    if status == 400 and "graphql" in (urlsplit(path).path or "").lower():
        return True
    return False


def _is_ai_endpoint(low: str) -> bool:
    """Segment-aware AI-endpoint match: '/ai' as a whole path segment or a known AI route,
    never a substring of '/domain' or '/chain' (HIGH-10 / MED-03)."""
    segs = [s for s in low.split("?", 1)[0].split("/") if s]
    if "ai" in segs:
        return True
    return any(k in low for k in ("/chat", "/complete", "/llm", "/assistant", "/ai/"))


def classify(path: str, body: str = "", headers: dict | None = None, status: int = 0,
             *, fields: list[str] | None = None, query_params: list[str] | None = None) -> list[str]:
    """Surface-match triggers for an endpoint (these tags drive squad dispatch).

    `fields`/`query_params` (from a parsed OpenAPI spec or HTML form) sharpen tagging for
    routes that were never probed as a literal query string — e.g. a login route learned
    from a spec whose body has a `password` field, or a `{id}` templated object route."""
    tags: list[str] = []
    low = path.lower()
    is_api = any(k in low for k in ("/api/", "/rest/", "/v1/", "/v2/", "/v3/"))
    if _NUMERIC_SEG.search(path) or _TEMPLATE_SEG.search(path):
        tags.append("object_id_in_path")
    qlist = [q.lower() for q in (query_params or [])]
    if ("?" in path and "=" in path.split("?", 1)[1]) or qlist:
        tags.append("query_param")
        qs = path.split("?", 1)[1].lower() if "?" in path else ""
        if re.search(r"(file|path|doc|download|template|include)=", qs) or \
                any(k in q for q in qlist for k in ("file", "path", "doc", "download", "template", "include")):
            tags.append("file_param")
    fset = {str(f).lower() for f in (fields or [])}
    if any(k in low for k in ("login", "signin", "authenticate")) or \
            "password" in fset or any("pass" in f for f in fset):
        tags.append("login_form")
    if "graphql" in low:
        tags.append("graphql")
    if is_api:
        tags.append("api")
    if _is_ai_endpoint(low):
        tags.append("ai_endpoint")
    # JWT: a protected (401/403) response whose WWW-Authenticate names a bearer/token scheme,
    # or a protected API route (Juice Shop guards /rest/* and /api/* with JWT bearer). Gated so
    # a cookie-only app's protected routes aren't spammed with jwt jobs (HIGH-10).
    hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    www_auth = hdrs.get("www-authenticate", "").lower()
    if status in (401, 403):
        if "bearer" in www_auth or "token" in www_auth or is_api:
            tags.append("jwt")
    # A JS/MJS bundle is where SPA client secrets (BaaS keys, non-human-identity
    # tokens) leak — tag it so the SaaSLogic/Identity bundle playbooks dispatch.
    if re.search(r"\.m?js($|\?)", low):
        tags.append("client_bundle")
    return tags


def _same_origin_paths(base: str, body: str) -> list[str]:
    import html as _html

    def _hk(u):
        scheme = (u.scheme or "http").lower()
        host = (u.hostname or "").lower().rstrip(".")
        port = u.port or (443 if scheme == "https" else 80)
        return host, port

    base_key = _hk(urlsplit(base))
    out: list[str] = []
    for m in _LINK.findall(body or ""):
        m = _html.unescape(m.strip())  # decode &amp; so query param 'amp;b' isn't probed
        low = m.lower()
        if not m or low.startswith(("mailto:", "javascript:", "data:", "tel:")):
            continue
        # Resolve against the target so RELATIVE links (e.g. "main.js", "api/users")
        # are kept; compare normalized (host, effective port) so case differences or
        # explicit :80 don't drop valid same-origin links. urljoin also normalises a
        # protocol-relative "//evil.com/x" to its real host, which is then rejected.
        sp = urlsplit(urljoin(base, m))
        if sp.scheme not in ("http", "https") or _hk(sp) != base_key:
            continue
        p = sp.path or "/"
        if sp.query:  # keep the query so file_param / query_param can be tagged
            p = p + "?" + sp.query
        if p and p not in out:
            out.append(p)
    return out[:40]


def _resolve_refs(base: str, refs: list[str]) -> list[str]:
    """Resolve raw static-reference strings against a page URL, keep same-origin, dedup."""
    def _hk(u):
        scheme = (u.scheme or "http").lower()
        return ((u.hostname or "").lower().rstrip("."),
                u.port or (443 if scheme == "https" else 80))
    base_key = _hk(urlsplit(base))
    out: list[str] = []
    for r in refs:
        try:
            sp = urlsplit(urljoin(base, r))
        except Exception:  # noqa: BLE001
            continue
        if sp.scheme not in ("http", "https") or _hk(sp) != base_key:
            continue
        p = (sp.path or "/") + (("?" + sp.query) if sp.query else "")
        if p and p not in out:
            out.append(p)
    return out


async def _schema_recon(sink: GraphSink, host: Node, scanner: ScopedScanner,
                        origin_root: str, probe_one, page_seeds: list[str] | None = None) -> None:
    """Schema-aware surface discovery: OpenAPI/Swagger spec, HTML forms, JS bundles, and a
    Playwright DOM crawl. Emits rich Endpoint nodes (method/params/fields) so the attack
    squads hit the TARGET's real routes instead of hardcoded Juice-Shop paths. Best-effort:
    any one source failing is logged and skipped; recon never fails because of it."""
    base_wire = origin_root.rstrip("/") + "/"
    # Root HTML once (full body) for form + bundle parsing.
    root_html = ""
    try:
        res = await scanner.fetch_full(base_wire)
        if res and 200 <= res[0] < 300:
            root_html = res[1]
    except Exception as e:  # noqa: BLE001
        print(f"[recon] root fetch for schema pass failed: {e}")

    def _add(path: str, *, method: str, methods: list[str], tags: list[str],
             source: str, status: int = 0, **extra: object) -> None:
        tset = list(dict.fromkeys(t for t in tags if t))
        ep = sink.node("Endpoint", path, status=status, method=method, methods=methods,
                       path=path.split("?", 1)[0], source=source, tags=tset, **extra)
        sink.edge(host, ep, "routes_to")

    # 1) OpenAPI / Swagger — the authoritative route map when present.
    try:
        for ep in await openapi.discover(scanner, origin_root):
            methods = ep.get("methods") or ["GET"]
            # Prefer the method an attack cares about: POST/PUT for auth/write, else first.
            primary = next((m for m in ("POST", "PUT", "PATCH", "GET") if m in methods), methods[0])
            tags = classify(ep["path"], status=0, fields=ep.get("fields"),
                            query_params=ep.get("query_params")) + ["api"]
            _add(ep["path"], method=primary, methods=methods, tags=tags, source="openapi",
                 query_params=ep.get("query_params") or [], fields=ep.get("fields") or [],
                 auth=bool(ep.get("auth")))
    except Exception as e:  # noqa: BLE001
        print(f"[recon] OpenAPI pass skipped: {e}")

    # 2) HTML forms — the real login/signup endpoint + field names.
    try:
        for fm in forms.parse_forms(root_html, base_wire):
            if fm["kind"] not in ("login", "signup"):
                continue
            tags = classify(fm["path"], status=0, fields=fm.get("fields"))
            if "login_form" not in tags:
                tags.append("login_form")
            _add(fm["path"], method=fm.get("method") or "POST", methods=[fm.get("method") or "POST"],
                 tags=tags, source="form", fields=fm.get("fields") or [],
                 identity_field=fm.get("identity_field") or "", password_field=fm.get("password_field") or "")
    except Exception as e:  # noqa: BLE001
        print(f"[recon] form pass skipped: {e}")

    # 3) JS bundles — SPA routes, GraphQL URLs, leaked client keys.
    try:
        b = await bundles.discover(scanner, origin_root, root_html, base_wire)
        for p in b["api_paths"]:
            pr = await probe_one(p)  # confirm it's a live server route (filters client-only paths)
            if not _is_live_endpoint(pr):
                continue
            wire = urlsplit(pr.url).path or p
            if "?" in pr.url:
                wire = wire + "?" + pr.url.split("?", 1)[1]
            _add(wire, method="GET", methods=["GET"],
                 tags=classify(wire, pr.body_snippet, pr.headers, pr.status) + ["client_bundle"],
                 source="bundle", status=pr.status)
        for g in b["graphql_urls"]:
            _add(g, method="POST", methods=["POST"], tags=["graphql", "api"], source="bundle")
        for h in b["secrets"]:
            sink.node("Secret", f"{h.pattern_id}:client-bundle", severity=h.severity,
                      match_redacted=h.match_redacted, source="js-bundle",
                      tags=["secret_leak", "client_bundle"])
    except Exception as e:  # noqa: BLE001
        print(f"[recon] JS-bundle pass skipped: {e}")

    # 3b) Static refs INSIDE discovered CSS/JS resources — CSS `url()` (e.g. @font-face) and JS
    #     string/comment paths live in the resource body, not in links or execution. Fetch the
    #     discovered stylesheets/scripts and extract, then PROBE (dead strings dropped -> 0-FP).
    try:
        res_paths = [p for p in (page_seeds or [])
                     if p.split("?", 1)[0].lower().endswith((".css", ".js", ".mjs"))]
        refs: list[str] = []
        for rp in res_paths[:20]:
            url = rp if rp.startswith("http") else origin_root.rstrip("/") + "/" + rp.lstrip("/")
            try:
                res = await scanner.fetch_full(url)
            except Exception:  # noqa: BLE001 — one resource failing must not abort recon
                continue
            if res and 200 <= res[0] < 300 and res[1]:
                refs += _resolve_refs(url, static_refs.candidate_refs(res[1]))
        for p in list(dict.fromkeys(refs))[:60]:
            pr = await probe_one(p)
            if not _is_live_endpoint(pr):
                continue
            wire = urlsplit(pr.url).path or p
            if "?" in pr.url:
                wire = wire + "?" + pr.url.split("?", 1)[1]
            _add(wire, method="GET", methods=["GET"],
                 tags=classify(wire, pr.body_snippet, pr.headers, pr.status),
                 source="static-res", status=pr.status)
    except Exception as e:  # noqa: BLE001
        print(f"[recon] static-resource pass skipped: {e}")

    # 4) Playwright interaction crawl — renders same-origin pages, clicks event handlers / submits
    #    forms, and captures the requests JS fires (SPA/XHR/framework-router/event-driven routes
    #    that never appear in static HTML). Seeded with the pages recon already discovered so the
    #    browser budget renders known deep pages, not just the root.
    try:
        from ..browser import crawl_dom
        seeds = [p if p.startswith("http") else origin_root.rstrip("/") + "/" + p.lstrip("/")
                 for p in (page_seeds or []) if p]
        for rec in await crawl_dom(origin_root, proxy=scanner.proxy, seeds=seeds):
            path = rec.get("path") or ""
            if not path:
                continue
            method = (rec.get("method") or "GET").upper()
            status = int(rec.get("status") or 0)
            if status and _status_is_live(status, path):
                # The browser already fetched it live -> record directly (no second request):
                # captures non-GET verbs and survives a throttled target, mirroring katana.
                _add(path, method=method, methods=[method],
                     tags=classify(path, status=status), source="dom", status=status)
            else:
                pr = await probe_one(path)
                if not _is_live_endpoint(pr):
                    continue
                wire = urlsplit(pr.url).path or path
                if "?" in pr.url:
                    wire = wire + "?" + pr.url.split("?", 1)[1]
                _add(wire, method="GET", methods=["GET"],
                     tags=classify(wire, pr.body_snippet, pr.headers, pr.status), source="dom",
                     status=pr.status)
    except Exception as e:  # noqa: BLE001
        print(f"[recon] DOM crawl skipped: {e}")


async def run_recon(sink: GraphSink, target: str, *, proxy: str | None = None,
                    concurrency: int = 10, scanner: Optional[ScopedScanner] = None) -> Node:
    """Populate the graph for `target`. Returns the Host node.

    Raises TargetUnreachableError if NO probe gets a response (target/proxy down), so the
    caller can fail the scan instead of persisting an empty, falsely-'clean' result.
    `scanner` is an injection seam for tests; production builds its own.
    """
    scanner = scanner or ScopedScanner(target, proxy=proxy)
    host = sink.node("Host", target, tech=[], via_proxy=scanner.via_proxy, tags=["host"])
    try:
        seeds = list(SEED_PATHS)
        # katana crawl (JSONL) THROUGH the scope proxy (HIGH-11). katana already FETCHED each
        # endpoint it reports, so we build Endpoint nodes straight from its output below — with
        # NO second probe — and a crawled route therefore survives a target that throttles or
        # rate-limits the re-probe (a bandwidth-limited tunnel, a metered API). Fail-closed:
        # missing/timeout/error/no-proxy -> [] and the seed probes + pure-Python fallback crawler
        # still cover the surface. Only same-origin endpoints are kept.
        katana_eps: list[dict] = []
        try:
            tgt = urlsplit(target)
            for e in await tools.katana_crawl(target, proxy=proxy):
                sp = urlsplit(e.get("url") or "")
                if not sp.hostname:
                    continue
                if (sp.scheme and tgt.scheme and sp.scheme != tgt.scheme):
                    continue
                if sp.hostname.lower() != (tgt.hostname or "").lower():
                    continue
                if _eff_port(sp) != _eff_port(tgt):
                    continue
                katana_eps.append(e)
        except Exception as e:  # noqa: BLE001 — katana is optional enrichment; fallback covers it
            print(f"[recon] katana skipped/failed: {e}")

        def _ep_path(u: str) -> str:
            sp = urlsplit(u)
            return (sp.path or "/") + (("?" + sp.query) if sp.query else "")

        # Paths katana already covered — don't spend a probe (or a throttle hit) re-requesting
        # them; the seed/wordlist set is for routes katana may NOT have reached (spec/known
        # paths), de-duplicated against katana's crawl.
        katana_paths = {_ep_path(e["url"]) for e in katana_eps}
        paths = [p for p in dict.fromkeys(seeds + [f"/{w}" for w in WORDLIST])
                 if p not in katana_paths]
        sem = asyncio.Semaphore(concurrency)
        # Always probe ABSOLUTE URLs on the target origin. httpx's base_url merge appends
        # the base path onto leading-slash paths too — so a target with a path prefix
        # ('http://host:3000/app') probing '/app/x' via base_url would hit '/app/app/x'.
        # Absolute URLs bypass base_url path merging AND match _assert_in_scope directly.
        base_parts = urlsplit(target)
        origin_root = f"{base_parts.scheme}://{base_parts.netloc}"

        async def probe_one(p: str):
            url = urljoin(origin_root + "/", p)
            async with sem:
                return await scanner.probe(url)

        results = await asyncio.gather(*(probe_one(p) for p in paths))

        # Fail loudly unless at least one probe actually reached the TARGET application. A
        # 502 (proxy upstream error) and a proxy 403 block are the PROXY talking, not the
        # target, so "any non-None response" was a false all-clear (HIGH-12). A real target
        # 404/401/403 DOES prove reachability and counts here.
        # katana endpoints it actually FETCHED also prove reachability — otherwise a target that
        # throttles the seed re-probes (but that katana crawled fine) would be wrongly declared
        # unreachable and the whole crawl discarded.
        katana_live = [e for e in katana_eps if _status_is_live(e.get("status"), e.get("url", ""))]
        reached = [pr for pr in results
                   if pr is not None and not _is_proxy_block(pr) and not _is_upstream_error(pr)
                   and pr.status not in (502, 503, 504)]
        if not reached and not katana_live:
            blocked = any(pr is not None and _is_proxy_block(pr) for pr in results)
            up_err = any(pr is not None and _is_upstream_error(pr) for pr in results)
            if blocked:
                why = "all probes were blocked by the scope proxy (check target/allowlist)"
            elif up_err:
                why = "proxy upstream errors reaching target (target down/unresolvable)"
            else:
                why = f"{target} or the scope proxy is down"
            raise TargetUnreachableError(
                f"target unreachable: 0/{len(results)} probes and 0 katana endpoints reached "
                f"the target — {why} — refusing to record a clean scan"
            )

        tech: set[str] = set()
        discovered: list[str] = []
        static_cands: list[str] = []  # path refs pulled from fetched bodies (JS/CSS/HTML source)
        seen: set[str] = set()

        def _emit(path: str, status: int, method: str, body: str, headers: dict) -> None:
            # Carry method/path in attrs so the graph bridge + Go matcher can canonicalize the
            # route (HIGH-08) and surface a URL path (not a file:line) to attack playbooks.
            if path in seen:
                return
            seen.add(path)
            server = (headers.get("server") or headers.get("Server")) if headers else None
            powered = (headers.get("x-powered-by") or headers.get("X-Powered-By")) if headers else None
            for v in (server, powered):
                if v:
                    tech.add(str(v))
            ep = sink.node("Endpoint", path, status=status, method=method,
                           path=path.split("?", 1)[0],
                           tags=classify(path, body, headers, status))
            sink.edge(host, ep, "routes_to")

        # 1) katana endpoints — a node per FETCHED route, with NO re-probe (katana already did
        #    the request, so these survive a throttled/metered target). The absolute URL katana
        #    reports is split to a path here, so there is no httpx base_url double-prefix risk
        #    (MED-07) for crawled routes.
        for e in katana_live:
            path = _ep_path(e["url"])
            body = e.get("body") or ""
            _emit(path, int(e["status"]), e.get("method", "GET"),
                  body, e.get("headers") or {})
            discovered += _same_origin_paths(e["url"], body)
            static_cands += _resolve_refs(e["url"], static_refs.candidate_refs(body))

        # 2) seed/wordlist probes — spec & known paths katana may not have crawled.
        for pr in results:
            if not _is_live_endpoint(pr):
                continue
            path = urlsplit(pr.url).path or "/"
            if "?" in pr.url:
                path = path + "?" + pr.url.split("?", 1)[1]
            _emit(path, pr.status, "GET", pr.body_snippet, pr.headers)
            # Resolve relative links against THIS page's actual wire URL (pr.url), not the
            # bare --target string (a target with path prefix '/app' lacks a trailing slash,
            # so urljoin(target, 'sub') would drop the 'app' segment as if it were a filename).
            discovered += _same_origin_paths(pr.url, pr.body_snippet)
            static_cands += _resolve_refs(pr.url, static_refs.candidate_refs(pr.body_snippet))

        # one shallow crawl hop on discovered links (covers targets where katana is absent, and
        # links reachable only from a fetched page). probe_one builds absolute URLs on
        # origin_root so a target path prefix ('http://h:3000/app') never double-prefixes into
        # '/app/app/...' via httpx base_url path joining (MED-07). Skip paths already emitted so
        # a throttled target isn't re-probed for a route we already recorded.
        for p in list(dict.fromkeys(discovered))[:30]:
            if p in seen:
                continue
            pr = await probe_one(p)
            if not _is_live_endpoint(pr):
                continue
            path = urlsplit(pr.url).path or "/"
            if "?" in pr.url:
                path = path + "?" + pr.url.split("?", 1)[1]
            _emit(path, pr.status, "GET", pr.body_snippet, pr.headers)

        # Static resource references (CSS url(), JS string/comment paths) pulled from bodies we
        # already fetched above — reaches resources that neither execute (so the browser never
        # fetches them) nor appear as href/src links. Probed before recording, so dead strings are
        # dropped and 0-FP holds. Covers Crawl-Maze's static-JS and CSS cases.
        for p in list(dict.fromkeys(static_cands))[:60]:
            if p in seen:
                continue
            pr = await probe_one(p)
            if not _is_live_endpoint(pr):
                continue
            path = urlsplit(pr.url).path or "/"
            if "?" in pr.url:
                path = path + "?" + pr.url.split("?", 1)[1]
            _emit(path, pr.status, "GET", pr.body_snippet, pr.headers)

        # Schema-aware surface discovery (OpenAPI/Swagger, HTML forms, JS bundles, DOM crawl):
        # the generalization layer that maps an unseen target's REAL routes/fields instead of
        # relying on the Juice-Shop-flavoured seed list above.
        await _schema_recon(sink, host, scanner, origin_root, probe_one, page_seeds=sorted(seen))

        host.attrs["tech"] = sorted(tech)
    finally:
        await scanner.aclose()
    return host
