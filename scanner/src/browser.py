"""Browser worker (Playwright) — optional, kept scoped and fail-closed.

The headless-browser recon pass renders same-origin pages in Chromium THROUGH the Go scope
proxy, DRIVES interaction (clicks buttons / event handlers / submits forms), and captures every
request the page fires via a global response listener. This reaches resources that only exist
after JS executes — SPA/XHR routes, framework-router targets, and event-triggered fetches — which
a static link scrape (or a single root render) never sees. On a box without Playwright, or with no
scope proxy, it returns nothing and the rest of recon still populates the graph.
"""
from __future__ import annotations

import time
from collections import deque
from urllib.parse import urljoin, urlsplit

# Asset extensions that are resources, not navigable pages — never enqueued as crawl frontier
# (we still CAPTURE them when JS fetches them; we just don't try to render them as pages).
_ASSET_EXT = (
    ".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
    ".woff", ".woff2", ".ttf", ".eot", ".pdf", ".zip", ".gz", ".map", ".json", ".xml",
    ".txt", ".mp4", ".webm", ".mp3", ".wasm",
)
# Elements worth clicking to trigger event-driven requests (buttons, event-handler attrs,
# ARIA buttons, form submits, and javascript: anchors). Plain navigation anchors are followed
# via the frontier instead, not clicked.
_CLICK_SEL = (
    "button, [onclick], [role=button], input[type=submit], input[type=button], "
    "a[href^='javascript:'], [data-action], "
    # framework-router triggers: Angular routerLink (rendered as [routerlink] / ng-reflect-*),
    # hash routes (#/route), AngularJS ui-sref, and generic data-route hooks. Activating these
    # boots the client router, which fetches the route's resource (captured by the listener).
    "[routerlink], [ng-reflect-router-link], a[href*='#/'], a[href^='#'], [ui-sref], [data-route]"
)


def playwright_available() -> bool:
    try:
        import playwright  # noqa: F401
        return True
    except ImportError:
        return False


async def dom_surface(target: str) -> dict:
    """Return a small DOM-surface summary when Playwright is present, else a note.
    (Real SPA-auth/DOM-XSS probing slots in here behind this same interface.)"""
    if not playwright_available():
        return {"available": False, "note": "playwright not installed; skipped DOM pass"}
    return {"available": True, "note": "playwright present; DOM crawl runs in recon pipeline"}


def _origin_key(sp) -> tuple[str, int]:
    return ((sp.hostname or "").lower(),
            sp.port or (443 if sp.scheme == "https" else 80))


async def crawl_dom(origin_root: str, *, proxy: str | None = None, seeds: list[str] | None = None,
                    timeout_ms: int = 8000, max_pages: int = 200, budget_ms: int = 240000,
                    max_records: int = 800) -> list[dict]:
    """Interaction crawl of `origin_root` (and any `seeds`) THROUGH the Go scope proxy.

    BFS over same-origin pages: render each in headless Chromium, click interactive elements to
    fire event-driven requests, and record every same-origin request the page makes (captured by a
    context-wide response listener, so XHR/fetch/navigations across all pages are seen). Returns a
    list of ``{"path", "method", "status"}`` records — ``status`` is the real HTTP status when the
    browser got a response (so the caller can record it WITHOUT a second request, surviving a
    throttled target and capturing non-GET verbs), or 0 for a link only seen in the DOM.

    Fail-closed like katana: no Playwright or no proxy -> [] (never launch an unproxied browser).
    Never raises; any error returns whatever was captured so far."""
    if not playwright_available():
        return []
    if not proxy:
        print("[recon] DOM crawl skipped: SCOPE_PROXY_URL unset (fail-closed)")
        return []

    base_key = _origin_key(urlsplit(origin_root))
    # (path, method) -> best status seen (prefer a live status over a 0/placeholder).
    records: dict[tuple[str, str], int] = {}

    def _same_origin(sp) -> bool:
        return bool(sp.hostname) and _origin_key(sp) == base_key

    def _path_of(sp) -> str:
        return (sp.path or "/") + (("?" + sp.query) if sp.query else "")

    def _is_page(sp) -> bool:
        last = (sp.path or "/").rsplit("/", 1)[-1].lower()
        return not any(last.endswith(ext) for ext in _ASSET_EXT)

    def _on_response(resp) -> None:
        # Sync handler: Playwright Response.url/.status/.request.method are sync properties.
        try:
            sp = urlsplit(resp.url)
            if not _same_origin(sp):
                return
            key = (_path_of(sp), (resp.request.method or "GET").upper())
            st = int(resp.status)
            prev = records.get(key)
            if prev is None or (200 <= st < 400 and not (prev and 200 <= prev < 400)):
                records[key] = st
        except Exception:  # noqa: BLE001 — a malformed response must not break the crawl
            pass

    frontier: deque[str] = deque()
    queued: set[str] = set()
    visited: set[str] = set()

    def _enqueue(raw: str) -> None:
        try:
            sp = urlsplit(urljoin(origin_root + "/", raw))
        except Exception:  # noqa: BLE001
            return
        if sp.scheme not in ("http", "https") or not _same_origin(sp) or not _is_page(sp):
            return
        # Keep a ROUTE-like fragment (#/path or #!/path): for a hash-routed SPA the fragment IS
        # the route, so each is its own page to render (the router fetches on activation). A plain
        # in-page #anchor is dropped so it does not duplicate the base page.
        frag = sp.fragment
        route_frag = ("#" + frag) if frag.startswith(("/", "!")) else ""
        norm = f"{sp.scheme}://{sp.netloc}{sp.path or '/'}{route_frag}"
        if norm in queued or len(queued) > max_pages * 3:
            return
        queued.add(norm)
        frontier.append(norm)

    _enqueue(origin_root)
    for s in (seeds or []):
        _enqueue(s)

    start = time.monotonic()
    try:
        from playwright.async_api import async_playwright
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(
                headless=True, proxy={"server": proxy},
                args=["--no-sandbox", "--disable-dev-shm-usage", "--ignore-certificate-errors"],
            )
            try:
                context = await browser.new_context(ignore_https_errors=True)
                context.on("response", _on_response)
                page = await context.new_page()
                while frontier and len(visited) < max_pages:
                    if (time.monotonic() - start) * 1000 > budget_ms:
                        print(f"[recon] DOM crawl time budget reached after {len(visited)} page(s)")
                        break
                    url = frontier.popleft()
                    if url in visited:
                        continue
                    visited.add(url)
                    try:
                        await page.goto(url, wait_until="load", timeout=timeout_ms)
                    except Exception:  # noqa: BLE001 — partial load still fires requests
                        pass
                    try:
                        await page.wait_for_timeout(500)  # let on-load XHR/fetch (auto-post) settle
                    except Exception:  # noqa: BLE001
                        pass
                    # Drive interaction: two rounds so a click that reveals a new control (the
                    # multi-step cases) still gets exercised. Clicks never block on navigation.
                    for _ in range(2):
                        try:
                            handles = await page.query_selector_all(_CLICK_SEL)
                        except Exception:  # noqa: BLE001
                            handles = []
                        for h in handles[:25]:
                            try:
                                await h.click(timeout=800, no_wait_after=True)
                                await page.wait_for_timeout(120)
                            except Exception:  # noqa: BLE001 — stale/obscured element; skip
                                continue
                        # A click may have navigated the SPA away; return to the page we're on so
                        # the second round and anchor-harvest run against the intended page.
                        try:
                            if urlsplit(page.url).path != urlsplit(url).path:
                                await page.goto(url, wait_until="load", timeout=timeout_ms)
                        except Exception:  # noqa: BLE001
                            pass
                    # Harvest same-origin page anchors + form actions into the frontier.
                    try:
                        hrefs = await page.eval_on_selector_all(
                            "a[href]", "els => els.map(e => e.href)")
                    except Exception:  # noqa: BLE001
                        hrefs = []
                    try:
                        actions = await page.eval_on_selector_all(
                            "form[action]", "els => els.map(e => e.action)")
                    except Exception:  # noqa: BLE001
                        actions = []
                    for u in (hrefs or []) + (actions or []):
                        if u:
                            _enqueue(u)
            finally:
                await browser.close()
    except Exception as e:  # noqa: BLE001 — launch/crawl failure must not break recon
        print(f"[recon] DOM crawl error: {e}")

    out = [{"path": p, "method": m, "status": s} for (p, m), s in records.items()]
    if out:
        live = sum(1 for r in out if 200 <= r["status"] < 400)
        print(f"[recon] DOM interaction crawl: {len(visited)} page(s) rendered, "
              f"{len(out)} same-origin request(s) captured ({live} live)")
    return out[:max_records]
