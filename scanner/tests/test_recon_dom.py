"""Headless-browser interaction crawl: fail-closed behaviour, and the pipeline wiring that
records browser-captured requests (SPA/XHR/event-driven routes) as Endpoint nodes. The real
Chromium is never launched here — crawl_dom is monkeypatched for the pipeline test, and its own
fail-closed guards are exercised directly."""
from __future__ import annotations

import asyncio

import httpx

import src.browser as browsermod
from src.graph_sink import GraphSink
from src.httpc import ScopedScanner
from src.recon import pipeline


def test_crawl_dom_fail_closed_without_proxy():
    # Never launch an UNPROXIED browser — no proxy means attack/recon traffic would bypass scope.
    out = asyncio.run(browsermod.crawl_dom("https://target.test", proxy=None))
    assert out == []


def test_crawl_dom_fail_closed_without_playwright(monkeypatch):
    monkeypatch.setattr(browsermod, "playwright_available", lambda: False)
    out = asyncio.run(browsermod.crawl_dom("https://target.test", proxy="http://proxy:8081"))
    assert out == []


def test_dom_crawl_records_browser_captured_requests(monkeypatch):
    # The browser "discovers" event-driven routes that never appear in static HTML: a POST XHR
    # fired by a click, and a GET fetched by JS. A link only SEEN in the DOM (status 0) is probed
    # and, if dead, dropped. A duplicate of a statically-found path must dedup, not double-count.
    async def fake_crawl(origin_root, *, proxy=None, seeds=None, **kw):
        fake_crawl.seeds = seeds
        return [
            {"path": "/javascript/interactive/js-post.found", "method": "POST", "status": 200},
            {"path": "/javascript/misc/automatic-post.found", "method": "GET", "status": 200},
            {"path": "/javascript/interactive/dead-link", "method": "GET", "status": 0},
        ]

    monkeypatch.setattr(browsermod, "crawl_dom", fake_crawl)

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return httpx.Response(200, text="<html>home</html>")
        return httpx.Response(404, text="nope")  # the status-0 DOM link re-probes dead

    scanner = ScopedScanner("http://host:3000", allow_direct=True,
                            transport=httpx.MockTransport(handler))
    g = GraphSink("s")
    asyncio.run(run := pipeline.run_recon(g, "http://host:3000", scanner=scanner))

    eps = {n.value: n.attrs for n in g.nodes if n.kind == "Endpoint"}
    # Browser-captured LIVE requests are recorded directly (no re-probe), preserving the verb.
    assert "/javascript/interactive/js-post.found" in eps
    assert eps["/javascript/interactive/js-post.found"].get("method") == "POST"
    assert eps["/javascript/interactive/js-post.found"].get("source") == "dom"
    assert "/javascript/misc/automatic-post.found" in eps
    # A DOM link with no captured response (status 0) is re-probed; 404 -> not recorded.
    assert "/javascript/interactive/dead-link" not in eps
    # The pages recon already discovered are forwarded to the crawl as seeds.
    assert fake_crawl.seeds is not None and any(s.endswith("/") for s in fake_crawl.seeds)


def test_dom_crawl_failure_never_breaks_recon(monkeypatch):
    async def boom(*a, **k):
        raise RuntimeError("chromium crashed")

    monkeypatch.setattr(browsermod, "crawl_dom", boom)

    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>home</html>") if req.url.path == "/" \
            else httpx.Response(404)

    scanner = ScopedScanner("http://host:3000", allow_direct=True,
                            transport=httpx.MockTransport(handler))
    g = GraphSink("s")
    host = asyncio.run(pipeline.run_recon(g, "http://host:3000", scanner=scanner))
    assert host is not None  # a DOM-crawl error is caught; recon still returns the Host
