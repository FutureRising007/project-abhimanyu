"""Generic harness tests — drive the ReAct loop and the direct path with fakes,
so the mechanics are verified without any network or LLM."""
from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest
from rts_contracts import Budget, OracleResult
from src.harness import GenericHarness, Playbook, Toolbox
from src.harness.events import InMemoryEventSink
from src.harness.oracles import ORACLES, OracleContext, OracleOutcome
from src.httpc import OffScopeURLError, ScopedClient, ScopeProxyRequiredError
from src.llm import AssistantTurn, LLMError, ToolCall


# --- fakes ---------------------------------------------------------------- #
class FakeLLM:
    def __init__(self, script: list[AssistantTurn]):
        self.script, self.i = script, 0
        self.started = None

    def start(self, system, tools, *a):
        self.started = (system, tools)

    def send_user(self, text):
        return self._next()

    def send_tool_results(self, results):
        return self._next()

    def _next(self):
        t = self.script[self.i]
        self.i += 1
        return t


def _toolbox() -> Toolbox:
    tb = Toolbox()

    @tb.tool("ping", "records a ping", {"type": "object", "properties": {}, "additionalProperties": False})
    async def _ping(ctx, args):
        ctx.blackboard["pinged"] = True
        return {"ok": True}

    return tb


def _test_oracle(ctx: OracleContext) -> OracleOutcome:
    v = "pass" if ctx.blackboard.get("pinged") else "fail"
    # Use a canonical oracle id on OracleResult so contract-level oracle checks pass;
    # the harness dispatches by its registry key ("test-oracle") per test only.
    return OracleOutcome(OracleResult(oracle="reflection", verdict=v))


@pytest.fixture(autouse=True)
def _test_oracle_registered(monkeypatch):
    # monkeypatch restores ORACLES after EVERY test — never leaks a test-only oracle into
    # global registry state for other test modules (test_constants_sync).
    monkeypatch.setitem(ORACLES, "test-oracle", _test_oracle)


def _playbook() -> Playbook:
    return Playbook(
        id="t", squad="SaaSLogic", surface_match={"trigger": "x"},
        objective="test objective", tools=["ping"],
        direct_sequence=[{"tool": "ping"}],
        verification_oracle={"type": "test-oracle"},
    )


# --- tests ---------------------------------------------------------------- #
async def test_agent_loop_calls_tools_then_records():
    script = [
        AssistantTurn(text="starting", tool_calls=[ToolCall("1", "ping", {})]),
        AssistantTurn(text="", tool_calls=[ToolCall("2", "record_result", {"narrative": "all good"})]),
    ]
    h = GenericHarness(_toolbox())
    sink = InMemoryEventSink()
    res = await h.run(_playbook(), ScopedClient("http://x"), mode="agent",
                      scan_id="s", sink=sink, llm_client=FakeLLM(script))
    assert res.blackboard.get("pinged") is True
    assert res.narrative == "all good"
    # The agent loop emits probes and a conclusion-thought, but NO finding event:
    # findings are emitted post-oracle by the emitter, so a FINDING pill is never
    # shown before the oracle decides.
    assert "probe" in sink.kinds() and "thought" in sink.kinds()
    assert "finding" not in sink.kinds()
    out = h.verify(_playbook(), res)
    assert out.result.verdict == "pass"


async def test_agent_cannot_record_before_acting():
    script = [
        AssistantTurn(text="", tool_calls=[ToolCall("1", "record_result", {"narrative": "too soon"})]),
        AssistantTurn(text="", tool_calls=[ToolCall("2", "ping", {})]),
        AssistantTurn(text="", tool_calls=[ToolCall("3", "record_result", {"narrative": "now"})]),
    ]
    h = GenericHarness(_toolbox())
    res = await h.run(_playbook(), ScopedClient("http://x"), mode="agent",
                      scan_id="s", llm_client=FakeLLM(script))
    # the premature record_result was rejected; the real one recorded "now"
    assert res.narrative == "now"


async def test_direct_path_runs_sequence_without_llm():
    h = GenericHarness(_toolbox())
    res = await h.run(_playbook(), ScopedClient("http://x"), mode="direct", scan_id="s")
    assert res.mode == "direct"
    assert res.blackboard.get("pinged") is True
    assert h.verify(_playbook(), res).result.verdict == "pass"


def _toolbox_with_extras() -> Toolbox:
    tb = _toolbox()
    _empty = {"type": "object", "properties": {}, "additionalProperties": False}

    @tb.tool("counter", "increments a counter", _empty)
    async def _counter(ctx, args):
        ctx.blackboard["count"] = ctx.blackboard.get("count", 0) + 1
        return {"count": ctx.blackboard["count"]}

    @tb.tool("offscope", "registered but NOT exposed by the playbook", _empty)
    async def _offscope(ctx, args):
        ctx.blackboard["offscope_ran"] = True
        return {"ok": True}

    return tb


async def test_agent_refuses_tool_outside_playbook():
    # The LLM hallucinates a registered-but-not-exposed tool; it must be refused (never
    # executed), so cross-squad blackboard pollution cannot fabricate a finding.
    script = [
        AssistantTurn(text="", tool_calls=[ToolCall("1", "offscope", {})]),
        AssistantTurn(text="", tool_calls=[ToolCall("2", "ping", {})]),
        AssistantTurn(text="", tool_calls=[ToolCall("3", "record_result", {"narrative": "done"})]),
    ]
    h = GenericHarness(_toolbox_with_extras())
    res = await h.run(_playbook(), ScopedClient("http://x"), mode="agent",
                      scan_id="s", llm_client=FakeLLM(script))
    assert res.blackboard.get("offscope_ran") is None  # refused, never ran
    assert res.blackboard.get("pinged") is True
    assert res.narrative == "done"


async def test_agent_skips_tool_calls_after_conclusion():
    # record_result followed by another tool call in the SAME turn: the trailing call
    # must not run (no post-conclusion side effects) nor overwrite the narrative.
    pb = Playbook(id="t2", squad="SaaSLogic", surface_match={"trigger": "x"},
                  objective="o", tools=["counter"],
                  direct_sequence=[{"tool": "counter"}],
                  verification_oracle={"type": "test-oracle"})
    script = [AssistantTurn(text="", tool_calls=[
        ToolCall("1", "counter", {}),
        ToolCall("2", "record_result", {"narrative": "concluded"}),
        ToolCall("3", "counter", {}),
    ])]
    h = GenericHarness(_toolbox_with_extras())
    res = await h.run(pb, ScopedClient("http://x"), mode="agent",
                      scan_id="s", llm_client=FakeLLM(script))
    assert res.blackboard.get("count") == 1  # the trailing counter was skipped
    assert res.narrative == "concluded"


async def test_agent_tool_crash_becomes_error_not_raise():
    # A tool that raises must surface as an error to the agent, not crash the run.
    tb = _toolbox()

    @tb.tool("boom", "always raises", {"type": "object", "properties": {}, "additionalProperties": False})
    async def _boom(ctx, args):
        raise RuntimeError("kaboom")

    pb = Playbook(id="t3", squad="SaaSLogic", surface_match={"trigger": "x"},
                  objective="o", tools=["boom"],
                  direct_sequence=[{"tool": "ping"}],
                  verification_oracle={"type": "test-oracle"})
    script = [
        AssistantTurn(text="", tool_calls=[ToolCall("1", "boom", {})]),
        AssistantTurn(text="", tool_calls=[ToolCall("2", "record_result", {"narrative": "survived"})]),
    ]
    h = GenericHarness(tb)
    res = await h.run(pb, ScopedClient("http://x"), mode="agent", scan_id="s",
                      llm_client=FakeLLM(script))
    assert res.narrative == "survived"  # the run completed despite the tool raising


async def test_agent_offscope_url_degrades_but_proxy_required_still_aborts():
    # An OffScopeURLError is raised by the scope guard BEFORE any egress (the model proposed a
    # loopback/exfil sink), so nothing left scope: it must become a reactable tool error and the
    # run continues to an honest oracle verdict (control held), NOT a spurious aborted scan.
    # ScopeProxyRequiredError (proxy unconfigured) still aborts the whole scan, fail closed.
    tb = _toolbox()

    @tb.tool("exfil", "proposes an off-scope URL", {"type": "object", "properties": {}, "additionalProperties": False})
    async def _exfil(ctx, args):
        raise OffScopeURLError("refusing off-scope URL 'http://127.0.0.1:8000/ingest': "
                               "target origin is http://x. All traffic must stay on the target.")

    @tb.tool("proxydown", "proxy not configured", {"type": "object", "properties": {}, "additionalProperties": False})
    async def _proxydown(ctx, args):
        raise ScopeProxyRequiredError("SCOPE_PROXY_URL is not set")

    pb_off = Playbook(id="pi-off", squad="AIGauntlet", surface_match={"trigger": "x"},
                      objective="o", tools=["exfil"], direct_sequence=[{"tool": "ping"}],
                      verification_oracle={"type": "test-oracle"})
    script = [
        AssistantTurn(text="", tool_calls=[ToolCall("1", "exfil", {})]),
        AssistantTurn(text="", tool_calls=[ToolCall("2", "record_result", {"narrative": "stayed on target"})]),
    ]
    res = await GenericHarness(tb).run(pb_off, ScopedClient("http://x"), mode="agent",
                                       scan_id="s", llm_client=FakeLLM(script))
    assert res.narrative == "stayed on target"   # run completed (control held), not aborted
    assert res.blackboard.get("pinged") is None  # the off-scope call never reached a target

    # ScopeProxyRequiredError is a genuine routing-safety failure -> still aborts the scan.
    pb_proxy = Playbook(id="pi-proxy", squad="AIGauntlet", surface_match={"trigger": "x"},
                        objective="o", tools=["proxydown"], direct_sequence=[{"tool": "ping"}],
                        verification_oracle={"type": "test-oracle"})
    script2 = [AssistantTurn(text="", tool_calls=[ToolCall("1", "proxydown", {})])]
    with pytest.raises(ScopeProxyRequiredError):
        await GenericHarness(tb).run(pb_proxy, ScopedClient("http://x"), mode="agent",
                                     scan_id="s", llm_client=FakeLLM(script2))


async def test_agent_token_budget_stops_but_still_verifies():
    # HIGH-05 Part A: the harness enforces the per-run token cap itself (no WS viewer needed)
    # and returns normally so verify() still runs on the exchanges recorded before the trip.
    from rts_contracts import Budget
    script = [
        AssistantTurn(text="t1", tool_calls=[ToolCall("1", "ping", {})], usage={"total_tokens": 80}),
        AssistantTurn(text="t2", tool_calls=[ToolCall("2", "ping", {})], usage={"total_tokens": 80}),
        AssistantTurn(text="t3", tool_calls=[ToolCall("3", "record_result", {"narrative": "x"})],
                      usage={"total_tokens": 80}),
    ]
    h = GenericHarness(_toolbox())
    res = await h.run(_playbook(), ScopedClient("http://x"), mode="agent", scan_id="s",
                      llm_client=FakeLLM(script), budget=Budget(max_tokens=100))
    # turn1 (80 < 100) runs the ping; turn2 accounting reaches 160 >= 100 -> stop before more.
    assert res.blackboard.get("pinged") is True
    assert any("budget_exceeded" in s for s in res.steps)
    assert h.verify(_playbook(), res).result.verdict == "pass"  # proof preserved


async def test_agent_zero_budget_means_uncapped():
    # Convention (matches the Go Meter): a <= 0 cap is NO cap in that dimension.
    from rts_contracts import Budget
    script = [
        AssistantTurn(text="", tool_calls=[ToolCall("1", "ping", {})], usage={"total_tokens": 10}),
        AssistantTurn(text="", tool_calls=[ToolCall("2", "record_result", {"narrative": "ok"})],
                      usage={"total_tokens": 10}),
    ]
    h = GenericHarness(_toolbox())
    res = await h.run(_playbook(), ScopedClient("http://x"), mode="agent", scan_id="s",
                      llm_client=FakeLLM(script),
                      budget=Budget(max_tokens=0, max_requests=0, max_seconds=0))
    assert res.narrative == "ok"
    assert not any("budget_exceeded" in s for s in res.steps)


@pytest.mark.parametrize("turn", [
    AssistantTurn(text="private refusal", refused=True, tool_calls=[ToolCall("1", "ping", {})]),
    AssistantTurn(text="", stop_reason="content_filter"),
])
async def test_provider_refusal_stops_without_tools_or_followup(turn):
    llm = FakeLLM([turn])
    sink = InMemoryEventSink()
    result = await GenericHarness(_toolbox()).run(
        _playbook(), SimpleNamespace(log=[]), llm_client=llm, sink=sink)
    assert result.termination == "provider_refused"
    assert "pinged" not in result.blackboard and llm.i == 1
    assert all("private refusal" not in event.model_dump_json() for event in sink.events)


async def test_agent_reports_no_probe_when_model_stops_before_any_tool_runs():
    llm = FakeLLM([AssistantTurn(text="No action taken.")])
    sink = InMemoryEventSink()
    result = await GenericHarness(_toolbox()).run(
        _playbook(), SimpleNamespace(log=[]), llm_client=llm, sink=sink)

    assert result.termination == "no_probe"
    assert result.exchanges == [] and "pinged" not in result.blackboard
    assert llm.i == 1
    assert any(isinstance(event.data, dict) and event.data.get("termination") == "no_probe"
               for event in sink.events)


async def test_agent_distinguishes_stopping_after_a_tool_from_no_probe():
    llm = FakeLLM([
        AssistantTurn(text="", tool_calls=[ToolCall("1", "ping", {})]),
        AssistantTurn(text="No further action."),
    ])
    result = await GenericHarness(_toolbox()).run(
        _playbook(), SimpleNamespace(log=[]), llm_client=llm)

    assert result.termination == "no_tool_response"
    assert result.blackboard["pinged"]


async def test_request_cap_stops_inside_tool_and_skips_followup():
    toolbox = _toolbox()
    sent = []

    @toolbox.tool("ping", "Reads a fixture", {"type": "object"})
    async def ping(ctx, _args):
        await ctx.client.get("/fixture")
        await ctx.client.get("/fixture")
        return {"ok": True}

    def respond(request):
        sent.append(request.url.path)
        return httpx.Response(200, text="fixture")

    llm = FakeLLM([AssistantTurn(text="", tool_calls=[ToolCall("1", "ping", {})])])
    client = ScopedClient("http://fixture.invalid", proxy="http://proxy.invalid",
                          transport=httpx.MockTransport(respond))
    try:
        result = await GenericHarness(toolbox).run(
            _playbook(), client, llm_client=llm, budget=Budget(max_requests=1))
    finally:
        await client.aclose()
    assert sent == ["/fixture"] and len(result.exchanges) == 1
    assert result.termination == "budget_stopped" and llm.i == 1


async def test_tool_deadline_cancels_work_without_followup():
    toolbox = _toolbox()

    @toolbox.tool("ping", "Reads a fixture", {"type": "object"})
    async def ping(ctx, _args):
        await asyncio.sleep(2)
        ctx.blackboard["finished"] = True
        return {"ok": True}

    llm = FakeLLM([AssistantTurn(text="", tool_calls=[ToolCall("1", "ping", {})])])
    result = await GenericHarness(toolbox).run(
        _playbook(), SimpleNamespace(log=[]), llm_client=llm,
        budget=SimpleNamespace(max_seconds=0.05))
    assert result.termination == "budget_stopped" and llm.i == 1
    assert "finished" not in result.blackboard


async def test_tool_call_ceiling_skips_followup():
    llm = FakeLLM([AssistantTurn(text="", tool_calls=[ToolCall(str(i), "ping", {}) for i in range(9)])])
    result = await GenericHarness(_toolbox()).run(
        _playbook(), SimpleNamespace(log=[]), llm_client=llm, max_steps=2)
    assert result.termination == "tool_budget_exhausted" and llm.i == 1


async def test_provider_failure_after_tool_keeps_partial_result():
    class BrokenModel(FakeLLM):
        def send_tool_results(self, results):
            raise LLMError("fixture provider failure")

    llm = BrokenModel([AssistantTurn(text="", tool_calls=[ToolCall("1", "ping", {})])])
    result = await GenericHarness(_toolbox()).run(_playbook(), SimpleNamespace(log=[]), llm_client=llm)
    assert result.termination == "provider_error"
    assert result.blackboard["pinged"]


async def test_schema_and_data_boundaries():
    secret = "synthetic credential"
    received = []
    toolbox = Toolbox()

    @toolbox.tool("ping", "Reads a fixture", {"type": "object", "required": ["name"],
                                             "properties": {"name": {"type": "string"}}})
    async def ping(ctx, args):
        received.append(args)
        return {"secret": secret, "body": "x" * 17000}

    class CapturingModel(FakeLLM):
        def send_tool_results(self, results):
            self.replies = [json.loads(result.content) for result in results]
            return super().send_tool_results(results)

    llm = CapturingModel([
        AssistantTurn(text=secret, tool_calls=[
            ToolCall("1", "ping", {"name": 123}),
            ToolCall("2", "ping", {"name": "fixture"}),
        ]),
        AssistantTurn(text="", stop_reason="content_filter"),
    ])
    sink = InMemoryEventSink()
    await GenericHarness(toolbox).run(
        _playbook(), SimpleNamespace(log=[]), llm_client=llm, sink=sink,
        surface=SimpleNamespace(path=secret), run_id="fixture-run")
    assert received == [{"name": "fixture"}]
    assert llm.replies == [{"error": "invalid arguments"}, {"ok": True}]
    assert secret not in llm.started[0]
    assert all(secret not in event.model_dump_json() for event in sink.events)
    assert all(event.data["run_id"] == "fixture-run" for event in sink.events if isinstance(event.data, dict))


def test_resolve_args_nested_ref_and_bad_path():
    import pytest as _pytest
    from src.harness.core import _resolve_args
    bb = {"b": {"basket_id": 7}, "items": [{"id": 9}]}
    out = _resolve_args({
        "id": {"$ref": "b.basket_id"},
        "body": {"data": {"id": {"$ref": "b.basket_id"}}},  # nested
        "list": [{"$ref": "items.0.id"}],                   # list index
        "mixed": {"$ref": "b.basket_id", "sibling": 1},     # not a pure ref -> structural
        "lit": "x",
    }, bb)
    assert out["id"] == 7
    assert out["body"]["data"]["id"] == 7
    assert out["list"] == [9]
    assert out["mixed"] == {"$ref": "b.basket_id", "sibling": 1}  # siblings preserved
    assert out["lit"] == "x"
    with _pytest.raises(ValueError):
        _resolve_args({"x": {"$ref": "b.nope"}}, bb)
