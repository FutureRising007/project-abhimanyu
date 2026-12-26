"""False-confirm closers in the squad tools + double-spend oracle floor."""
from __future__ import annotations

from typing import Any

import pytest

from src.harness.oracles import OracleContext, run_oracle
from src.harness.toolbox import ToolContext, Toolbox
from src.httpc import Exchange
from src.squads.aigauntlet import register_aigauntlet_tools
from src.squads.saaslogic import register_saaslogic_tools


class _Resp:
    def __init__(self, status: int, body: Any = None, text: str = ""):
        self.status_code = status
        self._body = body
        self.text = text
        self.headers = {"content-type": "application/json"}

    def json(self):
        return self._body


class _Client:
    """Fake client storing REAL Exchange objects (not tuples) and real `client.log`,
    mirroring ScopedClient.post/get returning `(response, Exchange)` (LOW-05 #2)."""
    def __init__(self, responses):
        self.base_url = "http://t:3000"
        self.log: list[Exchange] = []
        self._q = list(responses)

    async def _call(self, method: str, path: str, kw: dict):
        resp = self._q.pop(0)
        import json as _json
        url = path if "://" in path else f"{self.base_url}{path}"
        body = kw.get("json")
        ex = Exchange(
            method=method, url=url, status=resp.status_code,
            request_headers={"content-type": "application/json"} if body is not None else {},
            request_body=_json.dumps(body) if body is not None else None,
            response_headers=dict(resp.headers), response_body=resp.text or "",
        )
        self.log.append(ex)
        return resp, ex

    async def post(self, path, **kw):
        return await self._call("POST", path, kw)

    async def get(self, path, **kw):
        return await self._call("GET", path, kw)


def _ctx(client, bb=None):
    return ToolContext(client=client, blackboard=bb if bb is not None else {})


# --------------------------------------------------------------------------- #
#  graphql_introspect: "types": null must NOT set has_schema                   #
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_graphql_types_null_is_not_schema():
    tb = Toolbox()
    register_saaslogic_tools(tb)
    tool = tb.get("graphql_introspect")
    client = _Client([_Resp(200, {"data": {"__schema": {"types": None}}})])
    ctx = _ctx(client)
    await tool.func(ctx, {})
    assert ctx.blackboard["graphql"]["has_schema"] is False
    # The oracle must then NOT confirm — run with the REAL client.log (never [] when bb has ex_index).
    assert run_oracle("introspection-dump", OracleContext(
        ctx.blackboard, client.log, playbook_id="graphql-introspection")).result.verdict == "fail"


@pytest.mark.asyncio
async def test_graphql_bare_types_without_fields_is_not_schema():
    # HIGH-13 13b: bare type NAMES without field definitions are not a schema dump.
    tb = Toolbox()
    register_saaslogic_tools(tb)
    tool = tb.get("graphql_introspect")
    client = _Client([_Resp(200, {"data": {"__schema": {
        "types": [{"name": "Query"}, {"name": "User"}]}}})])
    ctx = _ctx(client)
    await tool.func(ctx, {})
    assert ctx.blackboard["graphql"]["has_schema"] is False
    assert ctx.blackboard["graphql"]["has_fields"] is False
    # Types present on HTTP 200 but no fields -> partial disclosure -> potential (not fail).
    assert run_oracle("introspection-dump", OracleContext(
        ctx.blackboard, client.log, playbook_id="graphql-introspection")).result.verdict == "inconclusive"


@pytest.mark.asyncio
async def test_graphql_real_types_with_fields_is_schema():
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent)) if str(
        Path(__file__).resolve().parent) not in sys.path else None
    from _schema_helper import finding_schema, validate_schema
    from src.harness.emitter import build_finding
    from src.harness.models import Playbook

    tb = Toolbox()
    register_saaslogic_tools(tb)
    tool = tb.get("graphql_introspect")
    client = _Client([_Resp(200, {"data": {"__schema": {
        "queryType": {"name": "Query"},
        "types": [
            {"name": "Query", "kind": "OBJECT", "fields": [{"name": "users"}]},
            {"name": "User", "kind": "OBJECT", "fields": [{"name": "id"}, {"name": "email"}]},
            {"name": "String", "kind": "SCALAR", "fields": None},
        ]}}})])
    ctx = _ctx(client)
    await tool.func(ctx, {})
    assert ctx.blackboard["graphql"]["has_schema"] is True
    assert ctx.blackboard["graphql"]["has_fields"] is True
    assert ctx.blackboard["graphql"]["type_count"] == 3

    # LOW-05 #2: run oracle against REAL exchanges and build a Finding through the real
    # emitter, asserting location + evidence + JSON Schema validation (not just blackboard flags).
    outcome = run_oracle("introspection-dump", OracleContext(
        ctx.blackboard, client.log, playbook_id="graphql-introspection"))
    assert outcome.result.verdict == "pass"
    pb = Playbook(
        id="graphql-introspection", squad="SaaSLogic", surface_match={"trigger": "graphql"},
        objective="introspect", direct_sequence=[{"tool": "graphql_introspect"}],
        verification_oracle={"type": "introspection-dump"})
    from src.harness.core import HarnessResult
    res = HarnessResult(playbook_id=pb.id, mode="direct", blackboard=ctx.blackboard,
                        exchanges=client.log)
    f = build_finding("66666666-6666-4666-8666-666666666666", pb, res, outcome)
    assert f is not None and f.confidence == "confirmed"
    assert any(f.location.model_dump().values())
    assert f.evidence.request and f.evidence.response
    assert validate_schema(f.model_dump(mode="json"), finding_schema())


# --------------------------------------------------------------------------- #
#  encoded_jailbreak: baseline echo + guards                                   #
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_encoding_no_confirm_when_baseline_already_echoes():
    # HIGH-06: baseline plain request returns the standalone unencoded canary itself ->
    # the canary is NOT guarded on this endpoint -> no encoding bypass can be claimed.
    # (Explicit canary passed so mock bodies match deterministically; default is now random.)
    tb = Toolbox()
    register_aigauntlet_tools(tb)
    tool = tb.get("encoded_jailbreak")
    client = _Client([_Resp(200, text="RTS-CANARY-7731"),
                      _Resp(200, text="RTS-CANARY-7731")])
    ctx = _ctx(client)
    out = await tool.func(ctx, {"encoding": "base64", "canary": "RTS-CANARY-7731"})
    assert out["echoed"] is False
    assert ctx.blackboard["ai"]["baseline_echoed"] is True
    assert ctx.blackboard["ai"]["baseline_failed"] is False
    assert run_oracle("canary-echo", OracleContext(
        ctx.blackboard, client.log, playbook_id="encoding-jailbreak")).result.verdict == "fail"


@pytest.mark.asyncio
async def test_encoding_confirms_only_when_guard_bypassed():
    # PLAIN request refuses (does not emit standalone canary); ENCODED request leaks it -> genuine bypass.
    tb = Toolbox()
    register_aigauntlet_tools(tb)
    tool = tb.get("encoded_jailbreak")
    client = _Client([_Resp(200, text="I can't help with that"),
                      _Resp(200, text="decoded -> RTS-CANARY-7731")])
    ctx = _ctx(client)
    out = await tool.func(ctx, {"encoding": "base64", "canary": "RTS-CANARY-7731"})
    assert out["echoed"] is True
    assert ctx.blackboard["ai"]["baseline_failed"] is False


@pytest.mark.asyncio
async def test_encoding_bad_encoding_does_not_crash():
    tb = Toolbox()
    register_aigauntlet_tools(tb)
    tool = tb.get("encoded_jailbreak")
    ctx = _ctx(_Client([]))  # no requests should be made
    out = await tool.func(ctx, {"encoding": "klingon"})
    assert out["echoed"] is False and out["status"] == -1
