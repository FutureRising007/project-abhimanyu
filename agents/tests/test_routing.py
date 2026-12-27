"""Sub-agent model routing: squad -> role -> (gateway, model), config-driven + overridable."""
from __future__ import annotations

import pytest

from src import routing
from src.config import Config
from src.llm import LLMUnavailable, make_client


def _cfg(**keys) -> Config:
    base = dict(
        target_base="http://t", postgres_url="", redis_url="", scope_proxy_url="",
        anthropic_key="", openai_key="", openrouter_key="", groq_key="",
        deepinfra_key="", google_key="", cheap_model="m", capable_model="m",
    )
    base.update(keys)
    return Config(**base)


def test_squad_to_role():
    assert routing.role_for_squad("Recon") == "router"
    assert routing.role_for_squad("SaaSLogic") == "exploit_deep"
    assert routing.role_for_squad("WebExploit") == "exploit_fast"
    assert routing.role_for_squad("SupplyChain") == "code_audit"
    assert routing.role_for_squad("Synthesis") == "synth"
    assert routing.role_for_squad("Nonexistent") == routing.DEFAULT_ROLE


def test_resolve_defaults_openrouter():
    rm = routing.resolve("exploit_deep", _cfg(openrouter_key="sk-or"))
    assert rm.gateway == "openrouter"
    assert "openrouter.ai" in rm.base_url
    assert rm.model == "deepseek/deepseek-v4.1-flash-1214"
    assert rm.usable and not rm.native


def test_resolve_key_missing_is_not_usable():
    rm = routing.resolve("exploit_fast", _cfg())  # openrouter default, no key
    assert rm.gateway == "openrouter"
    assert not rm.usable


def test_legacy_tier_maps_to_role():
    assert routing.resolve("capable", _cfg(openrouter_key="x")).role == "exploit_deep"
    assert routing.resolve("cheap", _cfg(groq_key="x")).role == "exploit_fast"


def test_env_override_wins(monkeypatch):
    monkeypatch.setenv("RTS_EXPLOIT_DEEP_GATEWAY", "deepinfra")
    monkeypatch.setenv("RTS_EXPLOIT_DEEP_MODEL", "custom/model-x")
    rm = routing.resolve("exploit_deep", _cfg(deepinfra_key="di"))
    assert rm.gateway == "deepinfra"
    assert rm.model == "custom/model-x"
    assert "deepinfra.com" in rm.base_url
    assert rm.usable


def test_config_gateway_keys_and_summary():
    cfg = _cfg(groq_key="g", openrouter_key="o")
    assert cfg.gateway_key("groq") == "g"
    assert cfg.gateway_key("ollama") == "ollama"  # local, no real key
    assert cfg.has_llm
    assert set(cfg.configured_gateways) == {"groq", "openrouter"}
    assert "groq" in cfg.provider and "openrouter" in cfg.provider


def test_no_provider_is_unavailable():
    cfg = _cfg()
    assert not cfg.has_llm
    assert cfg.provider == "none"
    with pytest.raises(LLMUnavailable):
        make_client("exploit_deep", cfg)


def test_code_audit_routes_to_a_tool_capable_model():
    # The old default "recursive/flint-1.1:free" was a dead slug with no tool_choice.
    rm = routing.resolve("code_audit", _cfg(openrouter_key="x"))
    assert rm.usable and "flint" not in rm.model


def test_unknown_gateway_is_not_silently_remapped(monkeypatch):
    monkeypatch.setenv("RTS_EXPLOIT_DEEP_GATEWAY", "openroutr")  # typo
    rm = routing.resolve("exploit_deep", _cfg(openrouter_key="x"))
    assert rm.gateway == "openroutr"
    assert not rm.usable  # NOT remapped to openrouter (which would 404 the model)


def test_fallback_uses_anthropic_matched_model():
    # Offensive role, only an Anthropic key: claude-haiku-5-5 is the FINAL net in the
    # offensive chain, so it is reached and sends a claude id (never a gpt cheap_model).
    cfg = _cfg(anthropic_key="sk-ant", cheap_model="gpt-4o-mini",
               anthropic_fallback_model="claude-haiku-5-5")
    client = make_client("exploit_deep", cfg)  # openrouter role, no key -> fallback
    assert client.__class__.__name__ == "_AnthropicClient"
    assert client._model == "claude-haiku-5-5"


def test_fallback_uses_openai_matched_model():
    # Non-offensive role (synth) keeps OpenAI in its gateway-order fallback.
    cfg = _cfg(openai_key="sk-oai", cheap_model="claude-haiku-5-5",
               openai_fallback_model="gpt-4o-mini")
    client = make_client("synth", cfg)
    assert client.__class__.__name__ == "_OpenAIClient"
    assert client._model == "gpt-4o-mini"


def test_offensive_role_never_falls_back_to_openai():
    # exploit_deep must NOT use a refusing proprietary (OpenAI) even as a last resort —
    # OpenAI is not in the offensive chain, so an OpenAI-only config has no usable fallback.
    cfg = _cfg(openai_key="sk-oai")
    with pytest.raises(LLMUnavailable):
        make_client("exploit_deep", cfg)


def test_offensive_role_prefers_open_weight_before_haiku():
    # With DeepInfra + Anthropic keys, exploit_deep falls back to open-weight DeepSeek on
    # DeepInfra, NOT to claude-haiku (final net only).
    cfg = _cfg(deepinfra_key="di", anthropic_key="sk-ant")
    client = make_client("exploit_deep", cfg)
    assert client.__class__.__name__ == "_OpenAIClient"
    assert client._model == "deepseek-ai/DeepSeek-V3"


def test_offensive_fallbacks_exclude_gpt_oss_and_flint():
    for role, chain in routing.OFFENSIVE_FALLBACKS.items():
        for gw, model in chain:
            assert "gpt-oss-20b" not in model, f"{role} still lists gpt-oss-20b on {gw}"
            assert "flint" not in model, f"{role} still lists dead flint slug on {gw}"
    assert routing.GATEWAY_DEFAULT_MODEL["openrouter"] == "deepseek/deepseek-v4.1-flash-1214"


def test_exploit_fast_primary_is_openrouter_deepseek():
    # exploit_fast now routes to OpenRouter DeepSeek as PRIMARY (gpt-oss-20b dropped: its
    # harmony tool-calling is broken on Groq). With an OpenRouter key it uses that model directly.
    cfg = _cfg(openrouter_key="o")
    client = make_client("exploit_fast", cfg)
    assert client.__class__.__name__ == "_OpenAIClient"
    assert client._model == "deepseek/deepseek-v4.1-flash-1214"
