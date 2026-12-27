"""Static resource-reference extraction (zero-LLM, zero extra I/O).

Some resources are referenced only in source text that never executes: a URL inside a JS comment
or an unused string literal, or a `url()` inside a stylesheet. A headless-browser interaction crawl
cannot reach these (nothing fetches them), and a link scrape misses them (they are not href/src
attributes). This module pulls path-like references out of ANY body text — HTML (inline
<script>/<style>), JS bundles, CSS — that recon has ALREADY fetched, so it adds no network load.

Candidates are intentionally broad; the caller RE-PROBES each and keeps only live endpoints, so a
false path string is dropped (the `confirmed`/graph never sees it). ``candidate_refs`` is a pure
function, unit-testable offline.
"""
from __future__ import annotations

import re

# CSS url(...) targets — @font-face src, background, @import. Quotes optional.
_CSS_URL = re.compile(r"""url\(\s*['"]?([^'")\s]+?)['"]?\s*\)""", re.IGNORECASE)
# A path that begins with / ./ or ../ (absolute or relative resource path).
_PATH_TOKEN = re.compile(r"""(?<![\w@])((?:\.{1,2}/|/)[A-Za-z0-9_\-./]{1,100})""")
# A bare filename ending in a data/resource extension (not JS/CSS/image asset noise). `.found` is
# the Security-Crawl-Maze sentinel extension; the rest are real data resources worth discovering.
_EXT_TOKEN = re.compile(
    r"""([A-Za-z0-9_\-./]{1,100}\.(?:found|pdf|json|xml|txt|csv|ya?ml|wasm))\b""", re.IGNORECASE)

_SKIP_SUBSTR = ("*", "{", "}", "${", "//;", "node_modules")


def _clean(tok: str) -> str:
    return tok.strip().strip(",;'\"`()").rstrip(".")


def candidate_refs(body: str) -> list[str]:
    """Return raw path-like reference strings found in `body` (HTML/JS/CSS). The caller resolves
    them against the page URL, keeps same-origin, and probes before recording — so breadth here is
    safe. Deduped, order-preserving, capped."""
    if not body:
        return []
    out: list[str] = []
    seen: set[str] = set()

    def _add(tok: str) -> None:
        t = _clean(tok)
        if not t or len(t) < 2 or len(t) > 100:
            return
        low = t.lower()
        if low.startswith(("http:", "https:", "data:", "blob:", "mailto:", "javascript:", "tel:")):
            return
        if any(s in t for s in _SKIP_SUBSTR):
            return
        if t in seen:
            return
        seen.add(t)
        out.append(t)

    for m in _CSS_URL.findall(body):
        _add(m)
    for m in _PATH_TOKEN.findall(body):
        _add(m)
    for m in _EXT_TOKEN.findall(body):
        _add(m)
    return out[:120]
