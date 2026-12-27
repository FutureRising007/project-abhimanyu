from __future__ import annotations

import asyncio

import httpx
import pytest

from src.graph_sink import GraphSink
from src.httpc import Probe, ScopedScanner
from src.recon import classify
from src.recon.pipeline import (
    TargetUnreachableError,
    _is_live_endpoint,
    _is_proxy_block,
    run_recon,
)


def _probe(status: int, body: str = "") -> Probe:
    return Probe(method="GET", url="http://host/x", status=status, headers={}, body_snippet=body)


def test_classify_object_id_in_path():
    assert "object_id_in_path" in classify("/rest/basket/1")
    assert "object_id_in_path" in classify("/api/Users/42")
    assert "object_id_in_path" not in classify("/rest/products/search")


def test_classify_query_and_file_param():
    tags = classify("/download?file=readme.md")
    assert "query_param" in tags and "file_param" in tags


def test_classify_login_graphql_ai_api():
    assert "login_form" in classify("/rest/user/login")
    assert "graphql" in classify("/graphql")
    assert "ai_endpoint" in classify("/api/chat/complete")
    assert "api" in classify("/api/Users")


def test_classify_client_bundle():
    # JS/MJS bundles must tag client_bundle so baas-key-leak / nhi-pivot dispatch.
    assert "client_bundle" in classify("/main.js")
    assert "client_bundle" in classify("/runtime.8f3a2b.js")
    assert "client_bundle" in classify("/assets/app.mjs")
    assert "client_bundle" not in classify("/api/Users")


def test_same_origin_resolves_relative_and_rejects_offorigin():
    from src.recon.pipeline import _same_origin_paths
    body = (
        '<script src="main.js"></script>'          # relative -> was dropped before
        '<a href="/rest/admin">x</a>'              # absolute path
        '<script src="//evil.com/x.js"></script>'  # protocol-relative off-origin
        '<a href="https://other.com/y">y</a>'      # off-origin
        '<a href="https://host:3000/ok">ok</a>'    # same host
    )
    paths = _same_origin_paths("http://host:3000/", body)
    assert "/main.js" in paths and "/rest/admin" in paths and "/ok" in paths
    assert not any(("evil" in p or "other" in p) for p in paths)


def test_same_origin_keeps_query_string():
    from src.recon.pipeline import _same_origin_paths
    body = '<a href="/products?file=readme.md&q=1">p</a><a href="/rest/admin#frag">a</a>'
    paths = _same_origin_paths("http://host:3000/", body)
    # The query must survive so classify() can tag file_param / query_param downstream.
    assert "/products?file=readme.md&q=1" in paths
    # ...but the #fragment is dropped (not part of the server-visible path).
    assert "/rest/admin" in paths


def test_is_live_endpoint_filters_noise():
    assert _is_live_endpoint(_probe(200))
    assert _is_live_endpoint(_probe(204))
    assert _is_live_endpoint(_probe(401))  # exists but protected -> real surface
    assert _is_live_endpoint(_probe(403, "Forbidden"))  # genuine target 403
    for bad in (None, _probe(301), _probe(302), _probe(404), _probe(500),
                _probe(429), _probe(502), _probe(503)):
        assert not _is_live_endpoint(bad)


def test_proxy_block_is_not_recorded():
    blocked = _probe(403, '{"scope_proxy":true,"reason":"out of scope"}')
    assert _is_proxy_block(blocked)
    assert not _is_live_endpoint(blocked)  # the proxy talking, not a target endpoint


def test_run_recon_fails_loud_when_target_unreachable():
    # Every probe errors at the transport (target / proxy down) -> probe() returns None.
    def handler(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    scanner = ScopedScanner("http://host:3000", allow_direct=True,
                            transport=httpx.MockTransport(handler))
    g = GraphSink("s")
    with pytest.raises(TargetUnreachableError):
        asyncio.run(run_recon(g, "http://host:3000", scanner=scanner))


def test_all_proxy_blocks_are_unreachable_not_clean():
    # Every probe is a proxy 403 scope block — the PROXY talking, not the target. The old
    # "any non-None" gate treated this as a clean scan; it must now fail loudly (HIGH-12).
    def handler(_req):
        return httpx.Response(403, headers={"x-scope-block": "1"}, text='{"scope_proxy":true}')
    scanner = ScopedScanner("http://host:3000", allow_direct=True,
                            transport=httpx.MockTransport(handler))
    with pytest.raises(TargetUnreachableError):
        asyncio.run(run_recon(GraphSink("s"), "http://host:3000", scanner=scanner))


def test_all_upstream_errors_are_unreachable():
    # 502 proxy upstream error on every probe -> target down/unresolvable, not a clean scan.
    def handler(_req):
        return httpx.Response(502, headers={"x-scope-upstream-error": "1"},
                              text='{"scope_proxy_upstream_error":true}')
    scanner = ScopedScanner("http://host:3000", allow_direct=True,
                            transport=httpx.MockTransport(handler))
    with pytest.raises(TargetUnreachableError):
        asyncio.run(run_recon(GraphSink("s"), "http://host:3000", scanner=scanner))


def test_target_404_counts_as_reached():
    # A real target 404 PROVES the target is alive -> reachability passes (no raise), even
    # though 404 is not itself a recorded live endpoint.
    def handler(_req):
        return httpx.Response(404, text="not found")
    scanner = ScopedScanner("http://host:3000", allow_direct=True,
                            transport=httpx.MockTransport(handler))
    host = asyncio.run(run_recon(GraphSink("s"), "http://host:3000", scanner=scanner))
    assert host is not None


def test_proxy_block_detected_by_header_when_body_marker_truncated():
    # A long denied URL pushes the body "scope_proxy" marker past the 600-char snippet, but
    # the authoritative X-Scope-Block header still identifies it (HIGH-12 truncation fix).
    long_body = '{"error":"' + ("x" * 2000) + '","scope_proxy":true}'
    def handler(_req):
        return httpx.Response(403, headers={"x-scope-block": "1"}, text=long_body)
    scanner = ScopedScanner("http://host:3000", allow_direct=True,
                            transport=httpx.MockTransport(handler))
    pr = asyncio.run(scanner.probe("/x"))
    assert pr is not None and pr.is_proxy_block is True
    assert _is_proxy_block(pr) and not _is_live_endpoint(pr)


def test_producer_tags_host_jwt_ai_graphql():
    # HIGH-10: the recon producer must tag nodes so the control-plane matcher dispatches the
    # right squads: Host->["host"], protected API route->jwt, /ai->ai_endpoint, /graphql 400
    # persisted with the graphql tag.
    def handler(req):
        p = req.url.path
        if p == "/":
            return httpx.Response(200, text='<html><a href="/ai">assistant</a></html>')
        if p == "/graphql":
            return httpx.Response(400, text="must provide query string")
        if p == "/rest/basket/1":
            return httpx.Response(401, headers={"WWW-Authenticate": "Bearer realm=api"}, text="unauthorized")
        if p == "/ai":
            return httpx.Response(200, text="ai assistant")
        return httpx.Response(404, text="nope")

    scanner = ScopedScanner("http://host:3000", allow_direct=True,
                            transport=httpx.MockTransport(handler))
    g = GraphSink("s")
    host = asyncio.run(run_recon(g, "http://host:3000", scanner=scanner))
    assert "host" in (host.attrs.get("tags") or [])

    tags_by_path = {}
    for n in g.nodes:
        if n.kind == "Endpoint":
            tags_by_path[n.value.split("?", 1)[0]] = set(n.attrs.get("tags") or [])
    assert "graphql" in tags_by_path.get("/graphql", set()), tags_by_path
    assert {"jwt", "api", "object_id_in_path"} <= tags_by_path.get("/rest/basket/1", set()), tags_by_path
    assert "ai_endpoint" in tags_by_path.get("/ai", set()), tags_by_path


def test_run_recon_records_live_skips_noise():
    # "/" is a real 2xx; a proxy-block 403 and a 500 must NOT become endpoints.
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return httpx.Response(200, text="<html>home</html>")
        if req.url.path == "/metrics":
            return httpx.Response(500, text="boom")
        return httpx.Response(403, text='{"scope_proxy":true}')

    scanner = ScopedScanner("http://host:3000", allow_direct=True,
                            transport=httpx.MockTransport(handler))
    g = GraphSink("s")
    host = asyncio.run(run_recon(g, "http://host:3000", scanner=scanner))
    assert host is not None
    ep_values = {n.value for n in g.nodes if n.kind == "Endpoint"}
    assert "/" in ep_values  # the live 2xx was recorded
    assert "/metrics" not in ep_values  # 500 skipped
    # nothing proxy-blocked (403 scope_proxy) leaked into the graph
    assert all("scope_proxy" not in (v or "") for v in ep_values)


def test_graph_sink_dedup_and_counts():
    g = GraphSink("s")
    h = g.node("Host", "http://x", tech=[])
    e1 = g.node("Endpoint", "/a", tags=["api"])
    e1b = g.node("Endpoint", "/a", status=200)  # same (kind,value) -> dedup
    assert e1 is e1b
    g.edge(h, e1, "routes_to")
    n, e = g.counts()
    assert n == 2 and e == 1


def test_graph_sink_tag_counts():
    g = GraphSink("s")
    g.node("Endpoint", "/a", tags=["api", "object_id_in_path"])
    g.node("Endpoint", "/b", tags=["api"])
    tc = g.tag_counts()
    assert tc["api"] == 2 and tc["object_id_in_path"] == 1


def test_graph_sink_rejects_bad_kind():
    g = GraphSink("s")
    with pytest.raises(ValueError):
        g.node("Nope", "x")
