"""Regression tests for AI agent runtime, scope-proxy propagation, and tool fixes."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from src.harness.models import Playbook
from src.harness.toolbox import ToolContext
from src.httpc import OffScopeURLError, ScopeProxyRequiredError
from src.run_scan import build_default_harness
from src.squads import exploit as exploit_mod
from src.squads.identity import _body_looks_authenticated
from src.squads.webexploit import _baseline_path


class _RaiseClient:
    def __init__(self, exc: Exception, fail_on_call: int = 1):
        self.exc = exc
        self.fail_on_call = fail_on_call
        self.calls = 0
        self.log: list = []

    async def get(self, _path: str, **_kw):
        self.calls += 1
        if self.calls == self.fail_on_call:
            raise self.exc
        return SimpleNamespace(status_code=200, text="ok", headers={}), {}


class _RedirectRecorderClient:
    def __init__(self, html: str):
        self.html = html
        self.requested: list[str] = []
        self.log: list = []

    async def get(self, path: str, **_kw):
        self.requested.append(path)
        self.log.append(SimpleNamespace(url=path))
        if path == "/":
            return SimpleNamespace(status_code=200, text=self.html, headers={}), {}
        return SimpleNamespace(status_code=404, text="", headers={}), {}


class _InjectClient:
    def __init__(self):
        self.calls: list[tuple] = []
        self.log: list = []

    async def request(self, method: str, path: str, **_kw):
        self.calls.append((method, path))
        self.log.append(SimpleNamespace(url=path))
        body = f"echo:{path}"
        return SimpleNamespace(status_code=200, text=body, headers={}), {}


def _ctx(client, surface=None) -> ToolContext:
    return ToolContext(client=client, blackboard={}, surface=surface or {})


def test_body_looks_authenticated_rejects_string_data_when_no_legit():
    assert not _body_looks_authenticated(
        json.dumps({"data": "please sign in"}), "", 0, '{"error":"unauth"}'
    )
    assert not _body_looks_authenticated(
        json.dumps({"data": "unauthorized"}), "", 0, ""
    )
    assert not _body_looks_authenticated(
        json.dumps({"data": {"error": "denied"}}), "", 0, ""
    )
    assert _body_looks_authenticated(
        json.dumps({"data": [{"id": 1, "email": "a@example.test"}]}), "", 0, ""
    )
    assert _body_looks_authenticated(
        json.dumps({"data": {"id": 1, "email": "a@example.test"}}), "", 0, ""
    )


def test_baseline_path_handles_null_byte_and_traversal():
    assert _baseline_path("/ftp/package.json.bak%2500.md") == "/ftp/package.json.bak"
    q_base = _baseline_path("/download?file=../../etc/passwd")
    assert "rts-baseline-nonexistent.txt" in q_base
    assert ".." not in q_base
    p_base = _baseline_path("/files/../../etc/passwd")
    assert ".." not in p_base
    assert _baseline_path("/normal/path") == "/normal/path"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tool_name", "args", "exc_cls", "fail_on"),
    [
        ("scan_nhi_token", {"path": "/main.js"}, ScopeProxyRequiredError, 1),
        ("scan_nhi_token", {"path": "/main.js"}, OffScopeURLError, 1),
        ("scan_client_bundle", {"path": "/main.js"}, ScopeProxyRequiredError, 1),
        ("scan_client_bundle", {"path": "/main.js"}, OffScopeURLError, 1),
        ("scan_tool_descriptions", {"path": "/.well-known/mcp/tools.json"}, ScopeProxyRequiredError, 1),
        ("scan_tool_descriptions", {"path": "/.well-known/mcp/tools.json"}, OffScopeURLError, 1),
        ("fetch_path", {"path": "/ftp/package.json.bak%2500.md"}, ScopeProxyRequiredError, 2),
        ("fetch_path", {"path": "/ftp/package.json.bak%2500.md"}, OffScopeURLError, 2),
    ],
)
async def test_scope_errors_propagate_from_tools(tool_name, args, exc_cls, fail_on):
    tb = build_default_harness().toolbox
    client = _RaiseClient(exc_cls("blocked"), fail_on_call=fail_on)
    with pytest.raises(exc_cls):
        await tb.get(tool_name).func(_ctx(client), args)


@pytest.mark.asyncio
async def test_probe_open_redirect_reserves_fallback_slots():
    # 12 benign discovered links on "/" must NOT starve generic /login?redirect= fallbacks.
    links = "".join(f'<a href="/page{i}?next=/home">p{i}</a>' for i in range(12))
    client = _RedirectRecorderClient(f"<html><body>{links}</body></html>")
    tb = build_default_harness().toolbox
    await tb.get("probe_open_redirect").func(
        _ctx(client),
        {"paths": ["/", "/login"], "params": ["url", "redirect", "next"]},
    )
    assert any(p.startswith("/login?") for p in client.requested), client.requested


@pytest.mark.asyncio
async def test_exploit_inject_xss_appends_nonce_to_custom_payload():
    client = _InjectClient()
    ctx = _ctx(client)
    res = await exploit_mod.inject(
        ctx, {"route": "/search", "where": "query", "name": "q", "kind": "xss", "payload": "<svg>"}
    )
    assert res["nonce"]
    probe = ctx.blackboard["web_probes"][-1]
    assert res["nonce"] in probe["payload"]
    assert probe["marker"] == res["nonce"]
    assert "<svg>" in probe["payload"]


@pytest.mark.asyncio
async def test_open_ended_direct_mode_returns_explicit_error_step():
    pb = Playbook.model_validate({
        "id": "open-test",
        "squad": "WebExploit",
        "surface_match": {"trigger": "host"},
        "objective": "bounded test",
        "tools": ["inject"],
        "open_ended": True,
        "verification_oracles": ["*"],
    })
    h = build_default_harness()
    res = await h.run(pb, _InjectClient(), mode="direct")
    assert res.mode == "direct"
    assert res.steps and "open_ended_no_direct_sequence" in res.steps[0]
