"""LLM provider-error degradation + tool-call dedup, and httpc off-scope SSRF guard."""
from __future__ import annotations

import anthropic
import httpx
import openai
import pytest

from src.httpc import OffScopeURLError, ScopedClient
from src.llm import LLMError, ToolCall, _AnthropicClient, _OpenAIClient, _dedup_calls


def test_dedup_tool_calls_keeps_first_of_each_id():
    calls = [ToolCall("a", "t1", {}), ToolCall("a", "t1", {}), ToolCall("b", "t2", {})]
    out = _dedup_calls(calls)
    assert [c.id for c in out] == ["a", "b"]


def test_openai_client_wraps_provider_error_as_llmerror():
    c = _OpenAIClient.__new__(_OpenAIClient)
    c._openai = openai
    c._model, c._max_tokens, c._tools, c._tool_choice = "m", 100, [], "auto"
    c._messages = [{"role": "system", "content": "s"}]

    class _Boom:
        class chat:
            class completions:
                @staticmethod
                def create(**_kw):
                    raise openai.OpenAIError("rate limited")
    c._c = _Boom()
    with pytest.raises(LLMError):
        c._create()


def test_anthropic_client_wraps_provider_error_as_llmerror():
    c = _AnthropicClient.__new__(_AnthropicClient)
    c._anthropic = anthropic
    c._model, c._max_tokens = "m", 100
    c._system, c._tools, c._tool_choice, c._messages = "s", [], {"type": "auto"}, []

    class _Boom:
        class messages:
            @staticmethod
            def create(**_kw):
                raise anthropic.AnthropicError("404 model-not-found")
    c._c = _Boom()
    with pytest.raises(LLMError):
        c._create()


@pytest.mark.asyncio
async def test_httpc_refuses_off_scope_absolute_url():
    client = ScopedClient("http://target:3000", allow_direct=True)
    for bad in ("http://evil.com/x", "https://target:3000/x",  # wrong scheme
                "//evil.com/x"):                                 # protocol-relative
        with pytest.raises(OffScopeURLError):
            await client.get(bad)
    await client.aclose()


@pytest.mark.asyncio
async def test_httpc_allows_relative_and_same_origin():
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=f"ok {req.url.path}")

    client = ScopedClient("http://target:3000", allow_direct=True,
                          transport=httpx.MockTransport(handler))
    r1, _ = await client.get("/rest/x")                       # relative
    r2, _ = await client.get("http://target:3000/rest/y")     # same-origin absolute
    assert r1.status_code == 200 and r2.status_code == 200
    await client.aclose()
