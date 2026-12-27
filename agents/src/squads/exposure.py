"""Exposure squad: commodity, zero-LLM breadth checks (BREADTH_LAYER_IMPLEMENTATION Track A).

Tools ONLY fetch standard paths / headers via `ctx.client` (`ScopedClient` -> always through
the Go scope proxy) and record raw structural observations on the blackboard, plus the
`ex_index` pointing into `ctx.client.log` (raw HTTP exchange evidence). Tools NEVER set
confidence or emit findings — only the non-LLM structural oracles decide verdicts.

`check_vendored_libs` also exposes pure version-extraction / CVE-range helpers shared with
the `known-cve-js` oracle so both sides run identical, deterministic range logic.
"""
from __future__ import annotations

import html as _html
import re
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit

from ..httpc import OffScopeURLError, ScopeProxyRequiredError
from ..harness.toolbox import ToolContext, Toolbox

DEFAULT_CORS_ORIGIN = "https://evil.example"  # RFC 2606 reserved — never resolvable/dialed
DEFAULT_REDIRECT_SENTINEL = "https://redirect-canary.invalid/cb"  # reserved .invalid TLD

# Bounded common vendored bundle candidates, tried AFTER surface/HTML-discovered bundles.
_FALLBACK_BUNDLES = [
    "/vendor/jquery/jquery.min.js",
    "/assets/vendor/jquery/jquery.min.js",
    "/js/jquery.min.js",
    "/assets/jquery.min.js",
    "/static/js/jquery.min.js",
]

# Verified against NVD / GitHub Advisory Database (npm package ranges):
#   jQuery CVE-2020-11022: >=1.12.0,<3.5.0 ; CVE-2020-11023: >=1.0.3,<3.5.0
#   Bootstrap CVE-2019-8331 (GHSA-9v3m-8fp8-mj99): >=3.0.0,<3.4.1 and >=4.0.0,<4.3.1
#   Lodash CVE-2021-23337: <4.17.21 (matches KNOWN_VULN["lodash"] = 4.17.21)
# Entries are (min_inclusive_or_None, max_exclusive, cve_id).
VENDORED_CVES: dict[str, list[tuple[str | None, str, str]]] = {
    "jquery": [
        ("1.12.0", "3.5.0", "CVE-2020-11022"),
        ("1.0.3", "3.5.0", "CVE-2020-11023"),
    ],
    "bootstrap": [
        ("3.0.0", "3.4.1", "CVE-2019-8331"),
        ("4.0.0", "4.3.1", "CVE-2019-8331"),
    ],
    "lodash": [
        (None, "4.17.21", "CVE-2021-23337"),
    ],
}

_VER = r"(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?)"

# Body banner patterns (matched in order before filename fallbacks).
_LIB_BANNER_RES: dict[str, list[re.Pattern[str]]] = {
    "jquery": [
        re.compile(r"jQuery(?:\s+JavaScript\s+Library)?\s+v?" + _VER, re.I),
        re.compile(r"\.jquery\s*=\s*['\"]" + _VER, re.I),
    ],
    "bootstrap": [
        re.compile(r"Bootstrap\s+v?" + _VER, re.I),
    ],
    "lodash": [
        re.compile(r"(?:lodash\.js|Lo-Dash)\s+v?" + _VER, re.I),
    ],
}
_LIB_PATH_RES: dict[str, list[re.Pattern[str]]] = {
    "jquery": [
        re.compile(r"jquery[.-]v?" + _VER, re.I),
        re.compile(r"/jquery/" + _VER, re.I),
    ],
    "bootstrap": [re.compile(r"bootstrap[.-]v?" + _VER, re.I)],
    "lodash": [re.compile(r"lodash[.-]v?" + _VER, re.I)],
}


def _semver_key(v: str) -> tuple[int, int, int, int]:
    """Comparable semver-ish tuple; prerelease (with '-') sorts before final release."""
    s = (v or "").strip()
    m = re.match(r"(\d+)\.(\d+)\.(\d+)", s)
    if not m:
        return (0, 0, 0, 0)
    tail_after_core = s[m.end():]
    is_pre = 0 if tail_after_core.startswith("-") else 1
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), is_pre)


def version_in_range(version: str, lo: str | None, hi: str) -> bool:
    if not re.match(r"\d+\.\d+\.\d+", version or ""):
        return False
    vk = _semver_key(version)
    if lo is not None and vk < _semver_key(lo):
        return False
    return vk < _semver_key(hi)


def match_vendored_cves(lib: str, version: str) -> list[str]:
    """Return sorted unique CVE IDs whose affected range contains `version` for `lib`."""
    out: list[str] = []
    for lo, hi, cve in VENDORED_CVES.get((lib or "").lower(), []):
        if version_in_range(version, lo, hi) and cve not in out:
            out.append(cve)
    return out


def extract_lib_version(path: str, body: str) -> tuple[str, str]:
    """Extract (lib, version) from an actual JS body banner or filename/path.

    Body banners win over path strings. Returns (lib, '') when a known library file is
    seen but NO exact version can be proven — an unversioned bundle never matches a CVE.
    """
    b = (body or "")[:32768]
    p = (path or "").split("?", 1)[0]
    for lib in ("jquery", "bootstrap", "lodash"):
        for rx in _LIB_BANNER_RES[lib]:
            m = rx.search(b)
            if m:
                return lib, m.group(1)
    # Lodash custom builds label version on a dedicated `Version: X.Y.Z` line.
    if "lodash" in b[:8192].lower():
        m = re.search(r"(?m)^\s*\*?\s*Version:\s*" + _VER, b)
        if m:
            return "lodash", m.group(1)
    for lib in ("jquery", "bootstrap", "lodash"):
        for rx in _LIB_PATH_RES[lib]:
            m = rx.search(p)
            if m:
                return lib, m.group(1)
    pl = p.lower()
    for lib in ("jquery", "bootstrap", "lodash"):
        if lib in pl:
            return lib, ""
    return "", ""


def _clean_path(raw: Any) -> str | None:
    """Normalize a caller-supplied path to a safe relative target path starting with '/'."""
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s.startswith("/") or s.startswith("//"):
        return None
    return s


def _same_origin_rel(raw: Any, base_url: str) -> str | None:
    """Resolve an HTML script src against the page/target origin, same-origin only."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    s = _html.unescape(raw.strip())
    if s.lower().startswith(("mailto:", "javascript:", "data:", "tel:")) or s.startswith("//"):
        return None
    b = urlsplit(base_url)
    abs_u = urlsplit(urljoin(base_url.rstrip("/") + "/", s))
    if abs_u.scheme not in ("http", "https"):
        return None
    b_port = b.port or (443 if b.scheme == "https" else 80)
    a_port = abs_u.port or (443 if abs_u.scheme == "https" else 80)
    if (abs_u.hostname or "").lower() != (b.hostname or "").lower() or a_port != b_port:
        return None
    p = abs_u.path or "/"
    return p + (("?" + abs_u.query) if abs_u.query else "")


def _set_cookie_list(headers: Any) -> list[str]:
    """Extract individual Set-Cookie headers without comma-joining (httpx get_list)."""
    if headers is None:
        return []
    gl = getattr(headers, "get_list", None)
    if callable(gl):
        try:
            vals = gl("set-cookie")
            if vals:
                return [str(v) for v in vals]
        except Exception:  # noqa: BLE001
            pass
    out: list[str] = []
    try:
        items = headers.multi_items() if hasattr(headers, "multi_items") else headers.items()
        for k, v in items:
            if str(k).lower() == "set-cookie":
                out.append(str(v))
    except Exception:  # noqa: BLE001
        pass
    return out


def _candidate_js_paths_from_surface(ctx: ToolContext) -> list[str]:
    """Collect discovered client_bundle / JS route paths from surface context if provided."""
    out: list[str] = []

    def add_raw(v: Any) -> None:
        if not isinstance(v, str) or not v.strip():
            return
        low = v.lower().split("?", 1)[0]
        if low.endswith((".js", ".mjs")) or "client_bundle" in str(v).lower():
            rp = _clean_path(v) if v.startswith("/") else _same_origin_rel(v, ctx.client.base_url)
            if rp and rp not in out:
                out.append(rp)

    def walk_item(it: Any, depth: int = 0) -> None:
        if depth > 4:
            return
        if isinstance(it, str):
            add_raw(it)
        elif isinstance(it, dict):
            for k in ("value", "path", "url", "route"):
                if isinstance(it.get(k), str):
                    add_raw(it[k])
            if "surface_map" in it:
                walk_item(it["surface_map"], depth + 1)
        elif isinstance(it, (list, tuple)):
            for x in it:
                walk_item(x, depth + 1)
        elif it is not None and depth < 4:
            walk_item(getattr(it, "__dict__", None), depth + 1)

    bb_surface = ctx.blackboard.get("surface")
    if isinstance(bb_surface, dict) and "surface_map" in bb_surface:
        walk_item(bb_surface["surface_map"])
    else:
        walk_item(bb_surface)
    walk_item(ctx.surface)
    return out


_FETCH_MANY = {
    "type": "object",
    "properties": {
        "paths": {
            "type": "array", "items": {"type": "string"},
            "description": "absolute paths to GET on the target origin",
        },
    },
    "required": ["paths"],
}

_CORS_SCHEMA = {
    "type": "object",
    "properties": {
        "paths": {"type": "array", "items": {"type": "string"},
                  "description": "paths to GET with an attacker Origin header"},
        "origin": {"type": "string", "description": "attacker Origin value to send"},
    },
    "additionalProperties": False,
}

_REDIRECT_SCHEMA = {
    "type": "object",
    "properties": {
        "paths": {"type": "array", "items": {"type": "string"}},
        "params": {"type": "array", "items": {"type": "string"}},
        "sentinel": {"type": "string", "description": "external sentinel redirect target URL"},
    },
    "additionalProperties": False,
}

_VENDORED_SCHEMA = {
    "type": "object",
    "properties": {
        "paths": {"type": "array", "items": {"type": "string"},
                  "description": "optional explicit JS bundle paths to check"},
        "max_bundles": {"type": "integer", "minimum": 1, "maximum": 24},
    },
    "additionalProperties": False,
}


def register_exposure_tools(toolbox: Toolbox) -> None:
    @toolbox.tool(
        "fetch_exposure_paths",
        "GET each given relative path on the target through the scope proxy and record "
        "status, bounded body, headers and individual Set-Cookie headers for structural oracles.",
        _FETCH_MANY,
    )
    async def fetch_exposure_paths(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
        raw_paths = args.get("paths") if isinstance(args, dict) else None
        if not isinstance(raw_paths, list) or not raw_paths:
            raise ValueError("fetch_exposure_paths requires a non-empty 'paths' list")
        probes: list[dict[str, Any]] = ctx.blackboard.setdefault("exposure_probes", [])
        fetched = 0
        for raw in raw_paths[:20]:  # hard cap: small fixed lists only, no fuzzing
            p = _clean_path(raw)
            if p is None:
                continue
            before = len(ctx.client.log)
            try:
                resp, _ = await ctx.client.get(p, stream_limit=131072)
            except (ScopeProxyRequiredError, OffScopeURLError):
                raise  # fail closed on scope/proxy policy errors — never swallow into noise
            except Exception as e:  # noqa: BLE001 — single path error never fakes a finding
                probes.append({
                    "path": p, "status": -1, "body": "", "headers": {}, "set_cookies": [],
                    "ex_index": None, "error": f"{type(e).__name__}: {str(e)[:200]}",
                })
                continue
            body = getattr(resp, "text", "") or ""
            headers = {str(k).lower(): v for k, v in resp.headers.items()}
            ex_index = (len(ctx.client.log) - 1) if len(ctx.client.log) > before else None
            probes.append({
                "path": p,
                "status": resp.status_code,
                "body": body[:65536],  # bounded; oracles match structurally, never by length
                "headers": headers,
                "set_cookies": _set_cookie_list(getattr(resp, "headers", None)),
                "ex_index": ex_index,
            })
            fetched += 1
        return {"fetched": fetched, "recorded": len(probes)}

    @toolbox.tool(
        "probe_cors",
        "Send GET requests with a controlled external Origin header to check Access-Control-Allow-Origin "
        "and Access-Control-Allow-Credentials response policy.",
        _CORS_SCHEMA,
    )
    async def probe_cors(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
        raw_paths = args.get("paths") or ["/", "/api"]
        paths = [p for p in (_clean_path(x) for x in raw_paths[:6]) if p is not None]
        origin = (args.get("origin") or DEFAULT_CORS_ORIGIN).strip()
        sp = urlsplit(origin)
        if sp.scheme not in ("http", "https") or not sp.netloc or " " in origin:
            raise ValueError(f"invalid CORS test Origin {origin!r}")
        out: list[dict[str, Any]] = ctx.blackboard.setdefault("cors_probes", [])
        for p in paths:
            before = len(ctx.client.log)
            try:
                resp, _ = await ctx.client.get(p, headers={"Origin": origin}, stream_limit=32768)
            except (ScopeProxyRequiredError, OffScopeURLError):
                raise
            except Exception as e:  # noqa: BLE001
                out.append({"path": p, "origin_sent": origin, "status": -1, "acao": "",
                            "acac": "", "ex_index": None, "error": str(e)[:200]})
                continue
            h = {str(k).lower(): v for k, v in resp.headers.items()}
            ex_index = (len(ctx.client.log) - 1) if len(ctx.client.log) > before else None
            out.append({
                "path": p, "origin_sent": origin, "status": resp.status_code,
                "acao": h.get("access-control-allow-origin", ""),
                "acac": h.get("access-control-allow-credentials", ""),
                "ex_index": ex_index,
            })
        return {"probed": len(paths)}

    @toolbox.tool(
        "probe_open_redirect",
        "Request redirect-like query parameters with a reserved external sentinel URL and "
        "record 3xx Location headers (redirects are never followed).",
        _REDIRECT_SCHEMA,
    )
    async def probe_open_redirect(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
        raw_paths = args.get("paths") or ["/"]
        raw_params = args.get("params") or ["url", "redirect", "next"]
        paths = [p for p in (_clean_path(x) for x in raw_paths[:6]) if p is not None]
        params = [str(x).strip() for x in raw_params[:8]
                  if isinstance(x, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", x.strip())]
        sentinel = (args.get("sentinel") or DEFAULT_REDIRECT_SENTINEL).strip()
        sp = urlsplit(sentinel)
        if sp.scheme not in ("http", "https") or not sp.hostname:
            raise ValueError(f"invalid redirect sentinel {sentinel!r}")
        sentinel_host = sp.hostname.lower()
        out: list[dict[str, Any]] = ctx.blackboard.setdefault("redirect_probes", [])

        # Discover actual ?url=/?redirect=/?next= routes from surface context and root HTML
        # links/forms first, then fall back to (path, param) combinations on standard paths.
        redir_param_names = set(params) | {
            "url", "redirect", "redirect_url", "redirect_uri", "next", "next_url",
            "return", "return_to", "returnurl", "returnto", "continue", "dest",
            "destination", "callback", "target", "link", "to",
        }
        discovered: list[tuple[str, str]] = []  # (path_with_query, param)

        def add_disc(pth: str, prm: str) -> None:
            if prm.lower() in redir_param_names and (pth, prm) not in discovered:
                discovered.append((pth, prm))

        def harvest_qs(raw: Any) -> None:
            from urllib.parse import parse_qsl
            rp = _same_origin_rel(raw, ctx.client.base_url) if raw is not None else None
            if not rp or "?" not in rp:
                return
            for k, _v in parse_qsl(rp.split("?", 1)[1], keep_blank_values=True):
                # Store real query string so non-target params keep their original values.
                add_disc(rp, k)

        walk_surface_urls = []
        surf = ctx.blackboard.get("surface")
        if isinstance(surf, dict):
            walk_surface_urls.extend([surf.get("value"), surf.get("path"), surf.get("url")])
            sm = surf.get("surface_map")
            if isinstance(sm, dict):
                for v in sm.values():
                    if isinstance(v, dict):
                        walk_surface_urls.extend([v.get("value"), v.get("path"), v.get("url")])
                    else:
                        walk_surface_urls.append(v)
            elif isinstance(sm, list):
                for v in sm:
                    if isinstance(v, dict):
                        walk_surface_urls.extend([v.get("value"), v.get("path"), v.get("url")])
                    else:
                        walk_surface_urls.append(v)
        for raw in walk_surface_urls:
            harvest_qs(raw)

        try:
            r0, _ = await ctx.client.get("/", stream_limit=262144)
            html_txt = r0.text or ""
            for m in re.finditer(r"""(?i)(?:href|action)\s*=\s*['"]([^'"]+)['"]""", html_txt):
                harvest_qs(m.group(1))
        except (ScopeProxyRequiredError, OffScopeURLError):
            raise
        except Exception:  # noqa: BLE001
            pass

        # Reserve at least 4 slots for generic (path, param) fallbacks so 12 benign
        # discovered links on '/' (e.g. ?to=, ?link=) never starve /login?redirect=.
        fallback_combos = [
            (p, q, p + ("&" if "?" in p else "?") + urlencode({q: sentinel}))
            for p in paths for q in params
        ]
        disc_combos: list[tuple[str, str, str]] = []
        from urllib.parse import parse_qsl

        for pq, prm in discovered:
            path_only, qs = pq.split("?", 1)
            pairs = [(k, sentinel if k == prm else v) for k, v in parse_qsl(qs, keep_blank_values=True)]
            disc_combos.append((path_only, prm, path_only + "?" + urlencode(pairs)))

        # Hard bound: <= 12 requests per tool invocation (no fuzzing).
        seen_u: set[str] = set()
        bounded: list[tuple[str, str, str]] = []
        for item in disc_combos[:8] + fallback_combos:
            if item[2] in seen_u:
                continue
            seen_u.add(item[2])
            bounded.append(item)
            if len(bounded) >= 12:
                break
        for p, q, u in bounded:
            before = len(ctx.client.log)
            try:
                # ScopedClient's httpx.AsyncClient has follow_redirects=False by default:
                # we read the target's 3xx Location header directly, never the target of it.
                resp, _ = await ctx.client.get(u, stream_limit=16384)
            except (ScopeProxyRequiredError, OffScopeURLError):
                raise
            except Exception as e:  # noqa: BLE001
                out.append({"path": p, "request_path": u, "param": q, "sentinel": sentinel,
                            "sentinel_host": sentinel_host, "status": -1, "location": "",
                            "ex_index": None, "error": str(e)[:200]})
                continue
            h = {str(k).lower(): v for k, v in resp.headers.items()}
            ex_index = (len(ctx.client.log) - 1) if len(ctx.client.log) > before else None
            out.append({
                "path": p, "request_path": u, "param": q, "sentinel": sentinel,
                "sentinel_host": sentinel_host, "status": resp.status_code,
                "location": h.get("location", ""), "ex_index": ex_index,
            })
        return {"probed": len(bounded)}

    @toolbox.tool(
        "check_vendored_libs",
        "Discover and fetch client-side JS bundles (from surface context, root HTML script tags, "
        "or bounded common vendored paths) and record exact library versions found in banners/paths.",
        _VENDORED_SCHEMA,
    )
    async def check_vendored_libs(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
        args = args if isinstance(args, dict) else {}
        try:
            max_b = int(args.get("max_bundles", 16))
        except (TypeError, ValueError):
            max_b = 16
        max_b = max(1, min(max_b, 24))

        candidates: list[str] = []

        def add_cand(raw: Any) -> None:
            p = _clean_path(raw) if isinstance(raw, str) and raw.startswith("/") and not raw.startswith("//") \
                else _same_origin_rel(raw, ctx.client.base_url)
            if p and p not in candidates:
                candidates.append(p)

        for p in (args.get("paths") or []):
            add_cand(p)
        for p in _candidate_js_paths_from_surface(ctx):
            add_cand(p)

        # If surface didn't supply enough bundles, discover <script src=...> on the root page.
        if len(candidates) < 4:
            try:
                resp, _ = await ctx.client.get("/", stream_limit=262144)
                for m in re.finditer(r"""(?i)<script[^>]+src\s*=\s*['"]([^'"]+)['"]""", resp.text or ""):
                    rel = _same_origin_rel(m.group(1), ctx.client.base_url)
                    if rel and rel not in candidates:
                        candidates.append(rel)
            except (ScopeProxyRequiredError, OffScopeURLError):
                raise
            except Exception:  # noqa: BLE001 — root discovery optional; bounded fallbacks cover
                pass
        # Merge small bounded fallback bundle paths so unlinked vendored bundles are also checked.
        for p in _FALLBACK_BUNDLES:
            if p not in candidates:
                candidates.append(p)

        targets = candidates[:max_b]
        out: list[dict[str, Any]] = ctx.blackboard.setdefault("vendored_libs", [])
        seen_key = {(d.get("path"), d.get("lib"), d.get("version")) for d in out}
        fetched = 0
        for p in targets:
            before = len(ctx.client.log)
            try:
                # Cap per-bundle download/buffering at 256 KiB (banners are at byte 0) so
                # fetching many large bundles can never balloon client.log memory (OOM).
                resp, _ = await ctx.client.get(p, stream_limit=262144)
            except (ScopeProxyRequiredError, OffScopeURLError):
                raise
            except Exception:  # noqa: BLE001
                continue
            fetched += 1
            body = (getattr(resp, "text", "") or "")[:32768]
            ex_index = (len(ctx.client.log) - 1) if len(ctx.client.log) > before else None
            if resp.status_code == 200:
                lib, ver = extract_lib_version(p, body)
            else:
                lib, ver = "", ""
            key = (p, lib, ver)
            if key not in seen_key:
                seen_key.add(key)
                out.append({"lib": lib, "version": ver, "path": p,
                            "status": resp.status_code, "body": body, "ex_index": ex_index})
        return {"checked": fetched, "identified": sum(1 for d in out if d.get("version"))}


# Doc §1a alias (`def register(toolbox)`).
register = register_exposure_tools
