"""Surface-aware targeting: recon's DISCOVERED param reaches the SQLi/XSS/LFI tools.

Regression guard for the generalization fix — recon records a discovered parameter in the
graph node value (e.g. '/download?file=readme.md'); these tests prove that param is recovered
into the Surface, rendered in the agent's route map, and actually used by the attack tools
instead of a hardcoded Juice-Shop default. No network / Postgres / Redis.
"""
from __future__ import annotations

from typing import Any

import pytest
from rts_contracts import Surface

from src.harness.oracles import OracleContext, run_oracle
from src.harness.toolbox import ToolContext
from src.httpc import Exchange
from src.run_scan import _compact_routes, _query_param_names, _surface_from_node
from src.squads._surface import file_target, query_target
from src.squads.webexploit import register_webexploit_tools
from src.harness.toolbox import Toolbox


# --------------------------------------------------------------------------- #
#  param recovery from the graph node value                                    #
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("raw,expected", [
    ("/download?file=readme.md", ["file"]),
    ("/?maptitle=map", ["maptitle"]),
    ("/marketplace?portfolio_query_filter=&videosrc=x", ["portfolio_query_filter", "videosrc"]),
    ("/api/goto?url=http://google.com", ["url"]),
    ("/api/products", []),
    ("", []),
])
def test_query_param_names(raw, expected):
    assert _query_param_names(raw) == expected


def test_surface_from_node_recovers_param_and_cleans_path():
    # attrs.path is query-stripped and carries no query_params, but the value has '?file='.
    entry = {"kind": "Endpoint", "value": "/download?file=readme.md",
             "attrs": {"path": "/download", "tags": ["query_param", "file_param"], "method": "GET"}}
    s = _surface_from_node(entry)
    assert s.path == "/download"            # clean path (tool appends '?param=payload')
    assert s.query_params == ["file"]       # recovered from the node value
    assert "file_param" in [t.lower() for t in s.tags]


def test_surface_from_node_recovers_param_when_attrs_have_no_path():
    entry = {"kind": "Endpoint", "value": "/?maptitle=map", "attrs": {"tags": ["query_param"]}}
    s = _surface_from_node(entry)
    assert s.path == "/"
    assert s.query_params == ["maptitle"]


def test_surface_from_node_prefers_explicit_attr_query_params():
    entry = {"kind": "Endpoint", "value": "/x?a=1",
             "attrs": {"path": "/x", "query_params": ["b"], "tags": ["query_param"]}}
    s = _surface_from_node(entry)
    assert s.query_params == ["b"]  # attrs win; value is only the fallback source


def test_compact_routes_renders_discovered_param():
    surfaces = [Surface(kind="Endpoint", value="/download?file=x", path="/download",
                        query_params=["file"], tags=["query_param", "file_param"], method="GET")]
    routes = _compact_routes(surfaces)
    assert any("/download?file=" in r and "file_param" in r for r in routes)


# --------------------------------------------------------------------------- #
#  tool helpers read the discovered param                                      #
# --------------------------------------------------------------------------- #
def _ctx_with_surface(d: dict) -> ToolContext:
    return ToolContext(client=_C(), blackboard={"surface": d})


class _Resp:
    def __init__(self, status: int, text: str = "") -> None:
        self.status_code, self.text = status, text
        self.headers = {"content-type": "text/plain"}

    def json(self) -> Any:  # pragma: no cover - not used here
        raise ValueError("not json")


class _C:
    """Minimal ScopedClient stand-in that records exchanges and replays a GET queue."""
    base_url = "http://target.local:3000"

    def __init__(self) -> None:
        self.log: list[Exchange] = []
        self.get_queue: list[_Resp] = []

    async def get(self, path: str, **kw):
        resp = self.get_queue.pop(0) if self.get_queue else _Resp(404)
        full = path if path.startswith("http") else self.base_url + path
        ex = Exchange(method="GET", url=full, status=resp.status_code, request_headers={},
                      request_body=None, response_headers={}, response_body=resp.text)
        self.log.append(ex)
        return resp, ex

    async def post(self, path: str, **kw):  # pragma: no cover - not used here
        return _Resp(404), None


def test_query_target_uses_discovered_param():
    ctx = _ctx_with_surface({"tags": ["query_param"], "path": "/api/products/search",
                             "query_params": ["name"]})
    path, param = query_target(ctx)
    assert (path, param) == ("/api/products/search", "name")


def test_query_target_falls_back_to_juice_shop_default_without_surface():
    ctx = ToolContext(client=_C(), blackboard={})
    path, param = query_target(ctx)
    assert (path, param) == ("/rest/products/search", "q")


def test_query_target_explicit_args_win():
    ctx = _ctx_with_surface({"tags": ["query_param"], "path": "/discovered", "query_params": ["name"]})
    path, param = query_target(ctx, {"endpoint": "/explicit", "param": "q2"})
    assert (path, param) == ("/explicit", "q2")


def test_file_target_resolves_discovered_file_param():
    ctx = _ctx_with_surface({"tags": ["file_param", "query_param"], "path": "/download",
                             "query_params": ["file"]})
    assert file_target(ctx) == ("/download", "file")


def test_file_target_default_without_surface():
    ctx = ToolContext(client=_C(), blackboard={})
    assert file_target(ctx) == ("/ftp", None)


# --------------------------------------------------------------------------- #
#  fetch_path aims LFI at the discovered file route (and the oracle confirms)  #
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_fetch_path_surface_driven_hits_discovered_file_param_and_confirms():
    tb = Toolbox()
    register_webexploit_tools(tb)
    fetch = tb.get("fetch_path")
    client = _C()
    client.get_queue = [_Resp(200, text="root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n")]
    ctx = ToolContext(client=client, blackboard={
        "surface": {"tags": ["file_param", "query_param"], "path": "/download", "query_params": ["file"]}})
    # No explicit path — the tool must build it from the discovered file route.
    await fetch.func(ctx, {})
    probe = ctx.blackboard["web_probes"][-1]
    assert probe["kind"] == "traversal"
    assert probe["path"].startswith("/download?file=")  # discovered param, not a Juice-Shop literal
    out = run_oracle("file-marker", OracleContext(blackboard=ctx.blackboard,
                                                  exchanges=client.log, playbook_id="path-traversal"))
    assert out.result.verdict == "pass"


@pytest.mark.asyncio
async def test_fetch_path_explicit_path_still_works():
    tb = Toolbox()
    register_webexploit_tools(tb)
    fetch = tb.get("fetch_path")
    client = _C()
    client.get_queue = [_Resp(200, text="not a sensitive file")]
    ctx = ToolContext(client=client, blackboard={})
    await fetch.func(ctx, {"path": "/ftp/package.json.bak%2500.md"})
    probe = ctx.blackboard["web_probes"][-1]
    assert probe["path"] == "/ftp/package.json.bak%2500.md"
    out = run_oracle("file-marker", OracleContext(blackboard=ctx.blackboard,
                                                  exchanges=client.log, playbook_id="path-traversal"))
    assert out.result.verdict == "fail"  # benign body → control held, no false confirm


@pytest.mark.asyncio
async def test_search_probe_injects_into_discovered_param():
    tb = Toolbox()
    register_webexploit_tools(tb)
    search = tb.get("search_probe")
    client = _C()
    client.get_queue = [_Resp(200, text="baseline"), _Resp(200, text="payload"),
                        _Resp(200, text="v1"), _Resp(200, text="v2")]
    ctx = ToolContext(client=client, blackboard={
        "surface": {"tags": ["query_param"], "path": "/api/products/search", "query_params": ["name"]}})
    await search.func(ctx, {"q": "test"})
    # Every recorded GET must target the DISCOVERED route+param, not /rest/products/search?q=.
    assert client.log, "search_probe fired no requests"
    assert all("/api/products/search?name=" in ex.url for ex in client.log), \
        [ex.url for ex in client.log]
