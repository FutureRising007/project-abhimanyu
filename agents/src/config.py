"""Runtime configuration, loaded from the repo-root .env (and the service-local one)."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

_REPO_ROOT = Path(__file__).resolve().parents[2]

# Load .env files WITHOUT overriding real process/container environment variables:
# real env > agents/.env > repo-root .env (override=False on both so the first file to
# supply a given key wins, and real environment always beats .env files).
load_dotenv(Path(__file__).resolve().parents[1] / ".env", override=False)
load_dotenv(_REPO_ROOT / ".env", override=False)


@dataclass(frozen=True)
class Config:
    target_base: str
    postgres_url: str
    redis_url: str
    scope_proxy_url: str
    # Direct provider keys (native SDKs).
    anthropic_key: str
    openai_key: str
    # OpenAI-compatible inference gateways (base_url swap on the OpenAI SDK).
    openrouter_key: str
    groq_key: str
    deepinfra_key: str
    google_key: str
    cheap_model: str
    capable_model: str
    # Provider-matched fallback models: used when a role's gateway key is missing and
    # make_client degrades to a direct provider. Kept separate per provider so an
    # Anthropic fallback never gets sent a gpt-* id (or vice versa) -> 404.
    anthropic_fallback_model: str = "claude-haiku-5-5"
    openai_fallback_model: str = "gpt-4o-mini"

    # Map of gateway name -> the key this config holds for it ("" if unset).
    def gateway_key(self, gateway: str) -> str:
        return {
            "anthropic": self.anthropic_key,
            "openai": self.openai_key,
            "openrouter": self.openrouter_key,
            "groq": self.groq_key,
            "deepinfra": self.deepinfra_key,
            "google": self.google_key,
            "ollama": "ollama",  # local; no real key needed
        }.get(gateway, "")

    @property
    def configured_gateways(self) -> list[str]:
        return [g for g in ("anthropic", "openai", "openrouter", "groq", "deepinfra", "google")
                if self.gateway_key(g)]

    @property
    def has_llm(self) -> bool:
        # True iff at least one role is directly usable (incl. local Ollama when a role points
        # at it) OR a keyed gateway that make_client's fallback can actually serve. Google is
        # EXCLUDED from the lone-key clause: gemini-2.0-flash is deprecated and Google is no
        # longer in any fallback chain, so a lone GOOGLE/GEMINI key has no agent path (make_client
        # would raise). Reporting has_llm False keeps `auto` in exact agreement with make_client
        # (it runs deterministic direct instead of claiming an agent it cannot build). A role
        # EXPLICITLY pointed at google (RTS_<ROLE>_GATEWAY=google) is still caught by the first
        # clause via resolve().usable.
        from .routing import ROLE_DEFAULTS, resolve
        return (any(resolve(r, self).usable for r in ROLE_DEFAULTS)
                or any(g != "google" for g in self.configured_gateways))

    @property
    def provider(self) -> str:
        gws = self.configured_gateways
        return ",".join(gws) if gws else "none"


def load_config() -> Config:
    host = os.getenv("DEMO_TARGET_HOST", "localhost:3000").strip()
    target = host if "://" in host else f"http://{host}"
    return Config(
        target_base=target.rstrip("/"),
        postgres_url=os.getenv("POSTGRES_URL",
                               "postgres://rts:rts_postgres_dev_change_me@localhost:5433/redteam"),
        redis_url=os.getenv("REDIS_URL", "redis://:rts_redis_dev_change_me@localhost:6380"),
        scope_proxy_url=os.getenv("SCOPE_PROXY_URL", "").strip(),
        anthropic_key=os.getenv("ANTHROPIC_API_KEY", "").strip(),
        openai_key=os.getenv("OPENAI_API_KEY", "").strip(),
        openrouter_key=os.getenv("OPENROUTER_API_KEY", "").strip(),
        groq_key=os.getenv("GROQ_API_KEY", "").strip(),
        deepinfra_key=os.getenv("DEEPINFRA_API_KEY", "").strip(),
        google_key=os.getenv("GOOGLE_API_KEY", "").strip() or os.getenv("GEMINI_API_KEY", "").strip(),
        cheap_model=os.getenv("LLM_CHEAP_MODEL", "").strip() or _default_cheap(),
        capable_model=os.getenv("LLM_CAPABLE_MODEL", "").strip() or _default_capable(),
        anthropic_fallback_model=os.getenv("ANTHROPIC_FALLBACK_MODEL", "").strip() or "claude-haiku-5-5",
        openai_fallback_model=os.getenv("OPENAI_FALLBACK_MODEL", "").strip() or "gpt-4o-mini",
    )


def _default_cheap() -> str:
    # Override in .env via LLM_CHEAP_MODEL if your account uses different ids.
    if os.getenv("ANTHROPIC_API_KEY"):
        return "claude-haiku-5-5"
    return "gpt-4o-mini"


def _default_capable() -> str:
    # Override in .env via LLM_CAPABLE_MODEL if your account uses different ids.
    # NB: claude-sonnet-5-6 REFUSES authorized security tasks (see project notes), so the
    # Anthropic-direct fallback stays on haiku; real capability comes from the role routing
    # table (routing.py), which points the exploit roles at non-refusing open-weight models.
    if os.getenv("ANTHROPIC_API_KEY"):
        return "claude-haiku-5-5"
    return "gpt-4.1"
