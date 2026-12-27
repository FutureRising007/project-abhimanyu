"""Model routing — maps each sub-agent category (squad) to a role, and each role to a
(gateway, model) pair, per the low-cost-model routing strategy.

Everything here is config-driven: the model ids below are DEFAULTS. Any role can be
re-pointed with env vars without touching code — ids drift and some are placeholders, so
treat the defaults as a starting point:

    RTS_EXPLOIT_DEEP_GATEWAY=openrouter
    RTS_EXPLOIT_DEEP_MODEL=deepseek/deepseek-v4.1-flash-1214

Gateways are OpenAI-compatible (one SDK, swap base_url) except `anthropic`, which uses the
native SDK. Keys live in .env (see .env.example) and are never hard-coded.

Product rule honoured: there is NO patch/remediation role. The doc's "triage_patch" tier
is wired here as triage/synthesis ONLY (dedup, chaining, severity, reporting).
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .config import Config


@dataclass(frozen=True)
class Gateway:
    name: str
    base_url: str | None   # None => native SDK (anthropic) / OpenAI default
    native: bool = False   # True => not OpenAI-compatible (use the provider SDK)


# OpenAI-compatible inference gateways + the two native providers.
GATEWAYS: dict[str, Gateway] = {
    "openrouter": Gateway("openrouter", "https://openrouter.ai/api/v1"),
    "groq": Gateway("groq", "https://api.groq.com/openai/v1"),
    "deepinfra": Gateway("deepinfra", "https://api.deepinfra.com/v1/openai"),
    "google": Gateway("google", "https://generativelanguage.googleapis.com/v1beta/openai/"),
    "ollama": Gateway("ollama", "http://localhost:11434/v1"),
    "openai": Gateway("openai", None),            # OpenAI SDK, default base_url
    "anthropic": Gateway("anthropic", None, native=True),
}

# role -> (gateway, model id). Defaults from the routing doc; override per role via env.
ROLE_DEFAULTS: dict[str, tuple[str, str]] = {
    # Micro-triage & graph/dispatch routing (cheap/free, high throughput).
    "router": ("openrouter", "nvidia/nemotron-3.5-lightning:free"),
    # High-speed fuzzing / payload mutation (WAF evasion, prompt-injection fuzzing). Routed at
    # OpenRouter DeepSeek, NOT Groq gpt-oss-20b: gpt-oss emits "harmony" <|channel|> markers that
    # Groq's OpenAI-compat API leaks into the tool-call NAME, so every agent tool call 400s
    # ("tool 'record_result<|channel|>commentary' not in request.tools") and the role silently
    # degrades to deterministic mode. DeepSeek has clean OpenAI-style tool-calling (verified
    # driving the live ReAct loop against Juice Shop).
    "exploit_fast": ("openrouter", "deepseek/deepseek-v4.1-flash-1214"),
    # Multi-step exploit ReAct loops — the swarm workhorse.
    "exploit_deep": ("openrouter", "deepseek/deepseek-v4.1-flash-1214"),
    # White-box repo / dependency analysis. Routed at the tool-capable workhorse: the
    # old "recursive/flint-1.1:free" was a dead OpenRouter slug (real id is flint-v1.1),
    # and even that lists tool_choice:false — so SupplyChain agents 404'd / couldn't call
    # tools. Override with RTS_CODE_AUDIT_MODEL for a dedicated code model.
    "code_audit": ("openrouter", "deepseek/deepseek-v4.1-flash-1214"),
    # Finding triage: dedup, chaining, severity (NO patching). Shares the non-refusing
    # open-weight workhorse — a frontier proprietary model can refuse to reason over
    # offensive findings and break the report mid-scan (see config._default_capable note).
    "triage": ("openrouter", "deepseek/deepseek-v4.1-flash-1214"),
    # Final kill-chain synthesis (one call at scan end). Same open-weight model: 1M context
    # fits the whole scan, non-refusing, ~$0.02/$0.10 per 1M. Native Anthropic fallback
    # stays claude-haiku-5-5 (config.anthropic_fallback_model) when no gateway key is set.
    "synth": ("openrouter", "deepseek/deepseek-v4.1-flash-1214"),
    # Multi-step campaign orchestrator (docs §4.2): plans a chain of findings across squads in
    # one open-ended run. A capable, non-refusing, large-context model; same offensive-fallback
    # chain as exploit_deep. Env-overridable (RTS_COMMANDER_GATEWAY / RTS_COMMANDER_MODEL). The
    # oracle battery still mints every `confirmed` — the commander widens what is attempted, not
    # what counts as proven.
    "commander": ("openrouter", "deepseek/deepseek-v4.1-flash-1214"),
}

# Offensive roles use an explicit model-level fallback chain (gateway, model) instead of the
# gateway-order one: open-weight DeepSeek first, claude-haiku-5-5 only as the final net.
# Groq gpt-oss-20b is intentionally excluded because its harmony <|channel|> markers corrupt
# tool-call names on Groq's OpenAI-compat API (every agent tool call 400s). Dead OpenRouter
# slug recursive/flint-v1.1:free is also removed. OpenAI/Gemini are excluded (deprecated /
# unsuited defaults). First keyed gateway wins; entries matching an unkeyed primary are skipped.
_OFFENSIVE_FALLBACK_OPENROUTER_PRIMARY: list[tuple[str, str]] = [
    ("openrouter", "deepseek/deepseek-v4.1-flash-1214"),  # used when primary was env-repointed away from openrouter
    ("deepinfra", "deepseek-ai/DeepSeek-V3"),             # open-weight DeepSeek fallback (clean tool calling)
    ("anthropic", "claude-haiku-5-5"),                    # final net only
]
OFFENSIVE_FALLBACKS: dict[str, list[tuple[str, str]]] = {
    "exploit_deep": _OFFENSIVE_FALLBACK_OPENROUTER_PRIMARY,
    "code_audit": _OFFENSIVE_FALLBACK_OPENROUTER_PRIMARY,
    # exploit_fast shares DeepSeek-primary routing, so it uses the same fallback chain.
    "exploit_fast": _OFFENSIVE_FALLBACK_OPENROUTER_PRIMARY,
    # the campaign orchestrator shares the offensive (non-refusing) fallback chain.
    "commander": _OFFENSIVE_FALLBACK_OPENROUTER_PRIMARY,
}


# sub-agent category (squad) -> role.
SQUAD_ROLES: dict[str, str] = {
    "Recon": "router",
    "WebExploit": "exploit_fast",   # payload-iteration heavy (sqli/xss/path)
    "Identity": "exploit_deep",     # multi-step (JWT forge, NHI pivot)
    "SaaSLogic": "exploit_deep",    # multi-step (BOLA sessions, tenant, graphql)
    "AIGauntlet": "exploit_fast",   # prompt-injection / encoding fuzzing
    "SupplyChain": "code_audit",    # dependency / white-box analysis
    "Synthesis": "synth",
    "Exposure": "exploit_fast",     # commodity deterministic breadth checks
}

# Legacy tier names map onto roles so existing make_client("cheap"/"capable") keeps working.
TIER_ROLES: dict[str, str] = {"cheap": "exploit_fast", "capable": "exploit_deep"}

DEFAULT_ROLE = "exploit_deep"


def role_for_squad(squad: str) -> str:
    return SQUAD_ROLES.get(squad, DEFAULT_ROLE)


def _env_role(role: str) -> str:
    return role.upper()


@dataclass(frozen=True)
class ResolvedModel:
    role: str
    gateway: str
    base_url: str | None
    model: str
    api_key: str
    native: bool

    @property
    def usable(self) -> bool:
        return bool(self.api_key)


# One tool-capable default model per gateway, used both for gateway overrides without
# RTS_<ROLE>_MODEL and for make_client's cross-gateway fallback chain. Every entry can
# be overridden via its provider's <GW>_FALLBACK_MODEL env var so an account-specific
# model id never hard-bricks routing.
GATEWAY_DEFAULT_MODEL: dict[str, str] = {
    "anthropic": "claude-haiku-5-5",
    "openai": "gpt-4o-mini",
    "openrouter": "deepseek/deepseek-v4.1-flash-1214",
    "groq": "openai/gpt-oss-20b",
    "deepinfra": "deepseek-ai/DeepSeek-V3",
    "google": "gemini-2.0-flash",
    "ollama": "qwen2.5-coder:7b",
}


def default_model_for_gateway(gateway: str) -> str:
    """A model default KNOWN to belong to `gateway` (never another gateway's slug).

    Used when an operator overrides RTS_<ROLE>_GATEWAY without RTS_<ROLE>_MODEL and by
    make_client's fallback chain — keeping the old gateway's model id would send e.g.
    'deepseek/...' to native Anthropic (404). Every default is overridable via env."""
    env_var = {
        "anthropic": "ANTHROPIC_FALLBACK_MODEL",
        "openai": "OPENAI_FALLBACK_MODEL",
        "openrouter": "OPENROUTER_FALLBACK_MODEL",
        "groq": "GROQ_FALLBACK_MODEL",
        "deepinfra": "DEEPINFRA_FALLBACK_MODEL",
        "google": "GOOGLE_FALLBACK_MODEL",
        "ollama": "OLLAMA_MODEL",
    }.get(gateway, "")
    fallback = GATEWAY_DEFAULT_MODEL.get(gateway, ROLE_DEFAULTS[DEFAULT_ROLE][1])
    return (os.getenv(env_var, "").strip() or fallback) if env_var else fallback


def resolve(role: str, cfg: "Config") -> ResolvedModel:
    """Resolve a role (or legacy tier) to a concrete (gateway, model, key). Env overrides
    RTS_<ROLE>_GATEWAY / RTS_<ROLE>_MODEL win over the ROLE_DEFAULTS table."""
    role = TIER_ROLES.get(role, role)
    gw_default, model_default = ROLE_DEFAULTS.get(role, ROLE_DEFAULTS[DEFAULT_ROLE])
    ev = _env_role(role)
    gateway = os.getenv(f"RTS_{ev}_GATEWAY", "").strip() or gw_default
    model_env = os.getenv(f"RTS_{ev}_MODEL", "").strip()
    if model_env:
        model = model_env
    elif gateway != gw_default:
        # Gateway was overridden without an explicit model: use a model for the NEW gateway.
        model = default_model_for_gateway(gateway)
    else:
        model = model_default
    gw = GATEWAYS.get(gateway)
    if gw is None:
        # Unknown gateway (typo / unsupported): do NOT silently remap to OpenRouter and
        # send this model there with the wrong key (a guaranteed 404). Return it as
        # unusable so make_client degrades to a direct provider instead.
        return ResolvedModel(role=role, gateway=gateway, base_url=None, model=model,
                             api_key="", native=False)
    # Provider-specific prefix handling: native Anthropic/OpenAI expect bare model ids,
    # while OpenRouter/Groq/DeepInfra use author/model slugs (e.g. Groq 'openai/gpt-oss-20b').
    if gateway == "anthropic" and model.startswith("anthropic/"):
        model = model[len("anthropic/"):]
    elif gateway == "openai" and model.startswith("openai/"):
        model = model[len("openai/"):]
    base_url = gw.base_url
    if gateway == "ollama":
        base_url = os.getenv("OLLAMA_BASE_URL", "").strip() or gw.base_url
    return ResolvedModel(
        role=role, gateway=gw.name, base_url=base_url, model=model,
        api_key=cfg.gateway_key(gw.name), native=gw.native,
    )
