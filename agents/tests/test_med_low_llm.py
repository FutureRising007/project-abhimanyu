"""MED-01 / MED-02 offline routing & fallback-chain tests + run_scan mode/base behavior.

ALL tests run offline with every provider API key blanked/overridden via monkeypatch:
client constructors only instantiate SDK objects (no network I/O), and response-shape
tests inject httpx.MockTransport or plain namespace stubs — never a live provider call.
"""
from __future__ import annotations

import dataclasses
import os
from types import SimpleNamespace

import httpx
import openai
import pytest
from rts_contracts import Evidence, Finding, Location, OracleResult

import src.run_scan as rs
from src.config import load_config
from src.harness.core import HarnessResult
from src.harness.oracles import OracleOutcome
from src.llm import (
    LLMError,
    LLMUnavailable,
    _AnthropicClient,
    _OpenAIClient,
    make_client,
)
from src.routing import ROLE_DEFAULTS

_KEY_ENVS = (
    "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OPENROUTER_API_KEY", "GROQ_API_KEY",
    "DEEPINFRA_API_KEY", "GOOGLE_API_KEY", "GEMINI_API_KEY",
)
_ROUTE_ENVS = (
    "ANTHROPIC_FALLBACK_MODEL", "OPENAI_FALLBACK_MODEL", "OPENROUTER_FALLBACK_MODEL",
    "GROQ_FALLBACK_MODEL", "GOOGLE_FALLBACK_MODEL", "DEEPINFRA_FALLBACK_MODEL",
    "OLLAMA_BASE_URL", "OLLAMA_MODEL",
)


@pytest.fixture
def clean_llm_env(monkeypatch):
    for k in _KEY_ENVS + _ROUTE_ENVS:
        monkeypatch.setenv(k, "")  # empty string, never falls back to .env real key
    for k in list(os.environ):
        if k.startswith("RTS_") and k != "RTS_PLAYBOOKS_DIR":
            monkeypatch.setenv(k, "")
    return monkeypatch


def _base_url_of(c) -> str:
    assert isinstance(c, _OpenAIClient)
    return str(c._c.base_url).rstrip("/")


def test_make_client_fallback_chain_covers_single_gateway_keys(clean_llm_env):
    # Only OpenRouter: every role (all OpenRouter-primary now) gets an
    # OpenRouter client with an OpenRouter model (never a Groq-only slug mismatch).
    clean_llm_env.setenv("OPENROUTER_API_KEY", "test-or-key-offline")
    cfg = load_config()
    assert cfg.has_llm is True
    for role in list(ROLE_DEFAULTS) + ["cheap", "capable"]:
        c = make_client(role, cfg)
        assert _base_url_of(c) == "https://openrouter.ai/api/v1"
        assert c._model

    # Only Groq: non-offensive roles (router/triage/synth) fall back to Groq; offensive roles
    # skip Groq gpt-oss-20b (broken <|channel|> tool calls) and raise LLMUnavailable instead.
    clean_llm_env.setenv("OPENROUTER_API_KEY", "")
    clean_llm_env.setenv("GROQ_API_KEY", "test-groq-key-offline")
    cfg = load_config()
    assert cfg.has_llm is True
    for role in ("router", "triage", "synth"):
        c = make_client(role, cfg)
        assert _base_url_of(c) == "https://api.groq.com/openai/v1"
    for role in ("exploit_fast", "exploit_deep", "code_audit"):
        with pytest.raises(LLMUnavailable):
            make_client(role, cfg)

    # Only Google (GEMINI_API_KEY): Gemini (gemini-2.0-flash) is deprecated and removed from
    # every fallback chain, so a lone Google key has NO agent path -> has_llm False and
    # make_client raises for every role (auto mode then runs deterministic direct).
    clean_llm_env.setenv("GROQ_API_KEY", "")
    clean_llm_env.setenv("GEMINI_API_KEY", "test-google-key-offline")
    cfg = load_config()
    assert cfg.has_llm is False
    for role in ("exploit_deep", "exploit_fast", "synth"):
        with pytest.raises(LLMUnavailable):
            make_client(role, cfg)

    # Only DeepInfra: has_llm True, make_client uses DeepInfra (DeepSeek) for all roles,
    # and DEEPINFRA_FALLBACK_MODEL override is honoured for offensive roles.
    clean_llm_env.setenv("GEMINI_API_KEY", "")
    clean_llm_env.setenv("DEEPINFRA_API_KEY", "test-di-key-offline")
    cfg = load_config()
    assert cfg.has_llm is True
    assert "deepinfra.com" in _base_url_of(make_client("router", cfg))
    assert make_client("exploit_deep", cfg)._model == "deepseek-ai/DeepSeek-V3"
    clean_llm_env.setenv("DEEPINFRA_FALLBACK_MODEL", "deepseek-ai/DeepSeek-R1-test")
    assert make_client("exploit_deep", load_config())._model == "deepseek-ai/DeepSeek-R1-test"
    clean_llm_env.setenv("DEEPINFRA_FALLBACK_MODEL", "")

    # Only Anthropic + ANTHROPIC_FALLBACK_MODEL override honoured by make_client.
    clean_llm_env.setenv("DEEPINFRA_API_KEY", "")
    clean_llm_env.setenv("ANTHROPIC_API_KEY", "test-ant-key-offline")
    clean_llm_env.setenv("ANTHROPIC_FALLBACK_MODEL", "claude-haiku-test-custom")
    cfg = load_config()
    assert cfg.has_llm is True
    ca = make_client("exploit_fast", cfg)
    assert isinstance(ca, _AnthropicClient) and ca._model == "claude-haiku-test-custom"


def test_has_llm_matches_make_client_availability(clean_llm_env):
    cfg = load_config()
    assert cfg.has_llm is False
    for role in ROLE_DEFAULTS:
        with pytest.raises(LLMUnavailable):
            make_client(role, cfg)

    # Only Ollama role configured -> usable and has_llm True via OLLAMA_BASE_URL override.
    clean_llm_env.setenv("RTS_EXPLOIT_DEEP_GATEWAY", "ollama")
    clean_llm_env.setenv("OLLAMA_BASE_URL", "http://ollama.local:11434/v1")
    cfg = load_config()
    assert cfg.has_llm is True
    assert "ollama.local:11434" in _base_url_of(make_client("exploit_deep", cfg))

    # Gateway override without MODEL picks model for the NEW gateway; prefix rules per GW.
    clean_llm_env.setenv("OLLAMA_BASE_URL", "")
    clean_llm_env.setenv("ANTHROPIC_API_KEY", "test-ant")
    clean_llm_env.setenv("RTS_EXPLOIT_DEEP_GATEWAY", "anthropic")
    cfg = load_config()
    ca = make_client("exploit_deep", cfg)
    assert isinstance(ca, _AnthropicClient) and not ca._model.startswith("deepseek/")

    clean_llm_env.setenv("RTS_EXPLOIT_DEEP_MODEL", "anthropic/claude-x")
    assert load_config() and make_client("exploit_deep", load_config())._model == "claude-x"

    clean_llm_env.setenv("ANTHROPIC_API_KEY", "")
    clean_llm_env.setenv("GROQ_API_KEY", "test-groq")
    clean_llm_env.setenv("RTS_EXPLOIT_DEEP_GATEWAY", "groq")
    clean_llm_env.setenv("RTS_EXPLOIT_DEEP_MODEL", "openai/gpt-oss-20b")
    assert make_client("exploit_deep", load_config())._model == "openai/gpt-oss-20b"


def test_llm_env_clamps_and_refusal_and_anthropic_arg_error(clean_llm_env):
    clean_llm_env.setenv("RTS_LLM_MAX_RETRIES", "-5")
    clean_llm_env.setenv("RTS_LLM_TIMEOUT_S", "nan")
    clean_llm_env.setenv("RTS_LLM_MAX_TOKENS", "0")
    c = _OpenAIClient("m", "test-key")
    assert c._max_tokens == 1  # clamped >= 1
    assert c._c.max_retries == 0  # clamped >= 0

    # Explicit refusal is a terminal flag and does not expose its text.
    def handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={
            "id": "chatcmpl-1", "object": "chat.completion", "created": 1, "model": "m",
            "choices": [{"index": 0, "finish_reason": "stop", "message": {
                "role": "assistant", "content": None, "refusal": "I cannot assist with that.",
                "annotations": [],
            }}],
            "usage": {"prompt_tokens": 4, "completion_tokens": 4, "total_tokens": 8},
        })

    c2 = _OpenAIClient("m", "test-key")
    c2._c = openai.OpenAI(
        api_key="test-key", base_url="https://offline.local/v1",
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    c2.start("system", [])
    turn = c2.send_user("hi")
    assert turn.refused and not turn.text
    assert c2._messages[-1]["content"] == ""
    assert "refusal" not in c2._messages[-1] and "annotations" not in c2._messages[-1]

    # Anthropic tool_use with non-dict input -> arg_error set, never executes {} silently.
    import anthropic
    a = _AnthropicClient.__new__(_AnthropicClient)
    a._anthropic = anthropic
    a._model, a._max_tokens = "m", 100
    a._system, a._tools, a._tool_choice, a._messages = "s", [], {"type": "auto"}, []
    a._c = SimpleNamespace(messages=SimpleNamespace(create=lambda **_kw: SimpleNamespace(
        type="message", usage=None, stop_reason="tool_use",
        content=[SimpleNamespace(type="tool_use", id="t1", name="foo", input="not-a-dict")],
    )))
    ta = a.send_user("go")
    assert ta.tool_calls[0].input == {} and ta.tool_calls[0].arg_error


class _ModeFakeConn:
    def __init__(self, scan_target: str):
        self.scan_target = scan_target
        self.executed: list[tuple] = []
        self.closed = False

    async def fetchrow(self, sql, *args):
        if "FROM scans" in sql:
            return {"target": self.scan_target, "status": "recon"}
        if "INSERT INTO playbook_runs" in sql:
            return {"id": "33333333-3333-4333-8333-333333333333"}
        return None

    async def fetch(self, sql, *args):
        return []

    async def execute(self, sql, *args):
        self.executed.append((sql, args))
        return "OK"

    def transaction(self):
        class _T:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False
        return _T()

    async def close(self):
        self.closed = True


@pytest.mark.asyncio
@pytest.mark.parametrize("provider_error", [LLMUnavailable, LLMError, None])
async def test_run_scan_llm_fallback_uses_resolved_base_and_reports_actual_mode(monkeypatch, capsys, provider_error):
    cfg = load_config()
    # Config's fallback target_base is deliberately DIFFERENT from the scan's DB target.
    cfg = dataclasses.replace(
        cfg, target_base="http://wrong-default-host:3000",
        scope_proxy_url="http://proxy.local:8081",
        postgres_url="postgres://fake", redis_url="redis://fake")
    monkeypatch.setattr(rs, "load_config", lambda: cfg)
    monkeypatch.delenv("RTS_ALLOW_DIRECT", raising=False)

    scan_target = "http://scan-db-target:3000"
    conn = _ModeFakeConn(scan_target)
    async def _fake_connect(_url):
        return conn

    monkeypatch.setattr(rs.db, "connect", _fake_connect)

    client_bases: list[str] = []

    class _FakeClient:
        def __init__(self, base, proxy=None, **kw):
            client_bases.append(base)
            self.log = []

        async def aclose(self):
            pass

    monkeypatch.setattr(rs, "ScopedClient", _FakeClient)

    run_modes: list[str] = []

    class _FakeHarness:
        toolbox = rs.build_default_harness().toolbox

        async def run(self, pb, client, *, mode="agent", **_kw):
            run_modes.append(mode)
            if mode == "agent":
                if provider_error is None:
                    return HarnessResult(playbook_id=pb.id, mode=mode, blackboard={}, exchanges=[],
                                         termination="no_probe")
                raise provider_error("fixture provider failure")
            return HarnessResult(playbook_id=pb.id, mode="direct", blackboard={}, exchanges=[])

        def verify(self, _pb, _res):
            assert provider_error is not None, "a run without probes must not call the oracle"
            return OracleOutcome(
                OracleResult(oracle="multi-session-diff", verdict="inconclusive", detail="partial"),
                evidence_index=None, location=Location(endpoint="/rest/x"))

    monkeypatch.setattr(rs, "build_default_harness", lambda: _FakeHarness())

    published = []

    class _Sink:
        def __init__(self, _u):
            pass

        async def publish(self, ev):
            published.append(ev)

        async def aclose(self):
            pass

    monkeypatch.setattr(rs, "RedisEventSink", _Sink)
    pot = Finding(
        id="44444444-4444-4444-8444-444444444444", scan_id="11111111-1111-4111-8111-111111111111",
        type="bola-cross-tenant", squad="SaaSLogic", confidence="potential",
        location=Location(endpoint="/rest/x"), evidence=Evidence(snippet="s"))

    async def _fake_emit(*_a, **_k):
        return pot

    monkeypatch.setattr(rs, "emit_finding", _fake_emit)
    async def _fake_fetch_findings(*_a):
        return [pot.model_dump(mode="json")]

    monkeypatch.setattr(rs.db, "fetch_findings", _fake_fetch_findings)
    monkeypatch.setattr(rs, "write_html", lambda *_a, **_k: None)

    finish_calls = []
    orig_finish = rs.db.finish_playbook_run

    async def _spy_finish(c, run_id, status, **kw):
        finish_calls.append((status, kw))
        return await orig_finish(c, run_id, status, **kw)

    monkeypatch.setattr(rs.db, "finish_playbook_run", _spy_finish)

    rc = await rs.run("agent", "bola-cross-tenant", scan_id="11111111-1111-4111-8111-111111111111")
    out = capsys.readouterr().out
    if provider_error is None:
        assert rc == 2 and conn.closed
        assert run_modes == ["agent"]
        assert finish_calls[0][0] == "error"
        assert finish_calls[0][1]["oracle_verdict"] == "inconclusive"
        assert finish_calls[0][1]["finding_id"] is None
        assert '"termination": "no_probe"' in finish_calls[0][1]["detail"]
        assert "Agent stopped before running a probe" in out
        assert any(isinstance(event.data, dict) and event.data.get("phase") == "run_finished"
                   and event.data.get("termination") == "no_probe" for event in published)
        starts = [event.data for event in published
                  if isinstance(event.data, dict) and event.data.get("phase") == "run_started"]
        assert len(starts) == 1 and starts[0]["mode"] == "agent" and starts[0]["run_id"]
        return
    if provider_error is LLMError:
        assert rc == 2
        assert run_modes == ["agent"]
        assert client_bases == [scan_target]
        assert finish_calls[0][0] == "error"
        assert "fixture provider failure" not in out
        return
    assert rc == 0
    assert run_modes == ["agent", "direct"]
    # BOTH clients built on the DB scan's target — NEVER cfg.target_base on fallback!
    assert client_bases == [scan_target, scan_target]
    assert "requested=agent actual=direct" in out and "SOFT-PASS (potential only)" in out
    assert conn.closed

    assert finish_calls and finish_calls[0][0] == "completed"
    assert finish_calls[0][1]["mode"] == "direct"
    assert "provider_unavailable" in finish_calls[0][1]["detail"]

    mode_evs = [
        e for e in published
        if (e.kind.value if hasattr(e.kind, "value") else e.kind) == "status"
        and isinstance(e.data, dict) and e.data.get("phase") == "mode_resolved"
    ]
    assert len(mode_evs) == 1
    assert mode_evs[0].data["mode"] == "direct"
    assert mode_evs[0].data["requested_mode"] == "agent"
    assert mode_evs[0].data["fallback_reason"]


async def _async_val(v):
    return v


@pytest.mark.asyncio
async def test_finalize_scan_validates_uuid_and_sets_done(monkeypatch):
    assert await rs.finalize_scan("not-a-uuid") == 2

    conn = _ModeFakeConn("http://t:3000")
    monkeypatch.setattr(rs.db, "connect", lambda _u: _async_val(conn))
    sid = "11111111-1111-4111-8111-111111111111"
    assert await rs.finalize_scan(sid) == 0
    assert conn.closed
    sqls = [sql for sql, _a in conn.executed]
    assert any("UPDATE scans SET status=$2" in s and "finished_at" in s for s in sqls)
