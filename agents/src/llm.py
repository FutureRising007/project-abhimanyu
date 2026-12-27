"""Thin LLM abstraction — one tool-calling ReAct interface over Anthropic/OpenAI.

The actual provider/model is config, not code (BUILD.md "LLM routing"): swapping
provider costs one env var. Two tiers: `cheap` (single-step playbooks) and
`capable` (multi-step ReAct / kill-chain reasoning).

Usage:
    client = make_client("exploit_deep")     # a role (routing.py), or legacy "cheap"/"capable"
    client.start(system, tools)              # stores system/tools/messages; returns None, no network
    turn = client.send_user("go")            # the FIRST provider call happens here -> AssistantTurn
    turn = client.send_tool_results([...])   # feed tool outputs back

The role -> (gateway, model) mapping lives in routing.py and is config-driven; make_client
resolves it, builds an OpenAI-compatible client (base_url swap) or the native Anthropic
client, and falls back to a configured direct provider if the role's gateway key is unset.
"""
from __future__ import annotations

import json
import math
import os
from dataclasses import dataclass, field
from typing import Any, Optional

from .config import Config, load_config
from .routing import GATEWAYS, OFFENSIVE_FALLBACKS, default_model_for_gateway, resolve


def _env_float(name: str, default: float,
               lo: Optional[float] = None, hi: Optional[float] = None) -> float:
    raw = os.getenv(name, "").strip()
    try:
        v = float(raw) if raw else float(default)
    except (ValueError, TypeError):
        v = float(default)
    if not math.isfinite(v):  # reject nan / inf env values
        v = float(default)
    if lo is not None:
        v = max(lo, v)
    if hi is not None:
        v = min(hi, v)
    return v


def _env_int(name: str, default: int,
             lo: Optional[int] = None, hi: Optional[int] = None) -> int:
    raw = os.getenv(name, "").strip()
    try:
        v = int(raw) if raw else int(default)
    except (ValueError, TypeError):
        v = int(default)
    if lo is not None:
        v = max(lo, v)
    if hi is not None:
        v = min(hi, v)
    return v


# SDK defaults are a 600s read timeout x 2 retries (~30 min) — one hung turn would stall
# a whole scan. Cap hard and retry little; all tunable (and clamped) via env.
_TIMEOUT_S = _env_float("RTS_LLM_TIMEOUT_S", 60.0, 1.0, 600.0)
_MAX_RETRIES = _env_int("RTS_LLM_MAX_RETRIES", 1, 0, 10)
# 1536 truncated long/parallel tool-call args; give room, keep it tunable.
_MAX_TOKENS = _env_int("RTS_LLM_MAX_TOKENS", 4096, 1, 64000)


@dataclass
class ToolCall:
    id: str
    name: str
    input: dict[str, Any]
    arg_error: Optional[str] = None  # set when the provider sent unparseable tool args


@dataclass
class ToolResult:
    id: str
    content: str


@dataclass
class AssistantTurn:
    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    usage: Optional[dict] = None       # {input_tokens, output_tokens, total_tokens} when known
    stop_reason: Optional[str] = None  # stop/length/tool_use/... for truncation detection
    refused: bool = False

    @property
    def wants_tools(self) -> bool:
        return bool(self.tool_calls)


class LLMUnavailable(RuntimeError):
    """No usable LLM configured at all (no key / no fallback)."""


class LLMError(RuntimeError):
    """A configured provider call failed at runtime (429/404/401/5xx/connection/timeout).
    Distinct from LLMUnavailable so the caller can degrade to deterministic direct mode."""


def _dedup_calls(calls: list[ToolCall]) -> list[ToolCall]:
    # Duplicate tool_call ids in one turn execute side effects twice and get rejected by
    # the API on the next turn — keep the first of each id.
    seen: set[str] = set()
    out: list[ToolCall] = []
    for c in calls:
        if c.id in seen:
            continue
        seen.add(c.id)
        out.append(c)
    return out


class _TurnLimits:
    _turn_timeout: Optional[float] = None
    _turn_tokens: Optional[int] = None

    def limit_turn(self, seconds: Optional[float], tokens: Optional[int]) -> None:
        self._turn_timeout = seconds
        self._turn_tokens = tokens

    def _request_client(self):
        if self._turn_timeout is None:
            return self._c
        return self._c.with_options(timeout=min(self._request_timeout, self._turn_timeout),
                                    max_retries=0)

    def _output_limit(self) -> int:
        return min(self._max_tokens, self._turn_tokens or self._max_tokens)


# --------------------------------------------------------------------------- #
#  Anthropic                                                                   #
# --------------------------------------------------------------------------- #
class _AnthropicClient(_TurnLimits):
    def __init__(self, model: str, api_key: str, max_tokens: Optional[int] = None,
                 timeout: Optional[float] = None, max_retries: Optional[int] = None):
        # Bind runtime knobs at construction (not import) so env/monkeypatch is honoured.
        self._max_tokens = (max_tokens if max_tokens is not None
                            else _env_int("RTS_LLM_MAX_TOKENS", 4096, 1, 64000))
        to = timeout if timeout is not None else _env_float("RTS_LLM_TIMEOUT_S", 60.0, 1.0, 600.0)
        self._request_timeout = to
        mr = max_retries if max_retries is not None else _env_int("RTS_LLM_MAX_RETRIES", 1, 0, 10)
        try:
            import anthropic
            self._anthropic = anthropic
            self._c = anthropic.Anthropic(api_key=api_key, timeout=to, max_retries=mr)
        except Exception as e:  # noqa: BLE001 — missing SDK / bad client config -> degrade
            raise LLMError(f"anthropic client init failed: {type(e).__name__}: {e}") from e
        self._model = model
        self._system = ""
        self._tools: list[dict] = []
        self._messages: list[dict] = []

    def start(self, system: str, tools: list[dict], force_tools: bool = False) -> "AssistantTurn | None":
        self._system = system
        self._tools = [
            {"name": t["name"], "description": t["description"], "input_schema": t["parameters"]}
            for t in tools
        ]
        self._tool_choice = {"type": "any"} if force_tools else {"type": "auto"}
        self._messages = []
        return None

    def _create(self) -> AssistantTurn:
        try:
            resp = self._request_client().messages.create(
                model=self._model, max_tokens=self._output_limit(),
                system=self._system, tools=self._tools, tool_choice=self._tool_choice,
                messages=self._messages,
            )
        except self._anthropic.AnthropicError as e:  # 4xx/5xx/connection/timeout (SDK root)
            raise LLMError(f"anthropic call failed: {type(e).__name__}: {e}") from e
        # A streamed/overloaded error can arrive as an object whose type == "error".
        if getattr(resp, "type", None) == "error":
            raise LLMError(f"anthropic returned an error response: {getattr(resp, 'error', resp)!r}")
        try:
            raw_blocks = list(getattr(resp, "content", None) or [])
            # Never append an empty assistant turn: Anthropic rejects a follow-up whose
            # content is [] or an all-empty text block with HTTP 400.
            self._messages.append({"role": "assistant",
                                   "content": raw_blocks or [{"type": "text", "text": "(no content)"}]})
            text, calls = "", []
            for block in raw_blocks:
                btype = getattr(block, "type", None)
                if btype == "text":
                    text += getattr(block, "text", "") or ""
                elif btype == "tool_use":
                    bid, bname = getattr(block, "id", None), getattr(block, "name", None)
                    binput = getattr(block, "input", None)
                    if bid and bname:
                        is_obj = isinstance(binput, dict)
                        calls.append(ToolCall(
                            id=bid, name=bname,
                            input=dict(binput) if is_obj else {},
                            arg_error=None if is_obj else "tool input is not a JSON object",
                        ))
            u = getattr(resp, "usage", None)
            usage = None
            if u is not None:
                inp = getattr(u, "input_tokens", 0) or 0
                out = getattr(u, "output_tokens", 0) or 0
                usage = {"input_tokens": inp, "output_tokens": out, "total_tokens": inp + out}
            stop_reason = getattr(resp, "stop_reason", None)
            return AssistantTurn(text=text, tool_calls=_dedup_calls(calls), usage=usage,
                                 stop_reason=stop_reason, refused=stop_reason == "refusal")
        except LLMError:
            raise
        except Exception as e:  # noqa: BLE001 — a malformed response must not crash the scan
            raise LLMError(f"anthropic response parsing failed: {type(e).__name__}: {e}") from e

    def send_user(self, text: str) -> AssistantTurn:
        self._messages.append({"role": "user", "content": text})
        return self._create()

    def send_tool_results(self, results: list[ToolResult]) -> AssistantTurn:
        self._messages.append({
            "role": "user",
            "content": [
                {"type": "tool_result", "tool_use_id": r.id, "content": r.content}
                for r in results
            ],
        })
        return self._create()


# --------------------------------------------------------------------------- #
#  OpenAI                                                                      #
# --------------------------------------------------------------------------- #
class _OpenAIClient(_TurnLimits):
    def __init__(self, model: str, api_key: str, max_tokens: Optional[int] = None,
                 base_url: Optional[str] = None, timeout: Optional[float] = None,
                 max_retries: Optional[int] = None):
        self._max_tokens = (max_tokens if max_tokens is not None
                            else _env_int("RTS_LLM_MAX_TOKENS", 4096, 1, 64000))
        to = timeout if timeout is not None else _env_float("RTS_LLM_TIMEOUT_S", 60.0, 1.0, 600.0)
        self._request_timeout = to
        mr = max_retries if max_retries is not None else _env_int("RTS_LLM_MAX_RETRIES", 1, 0, 10)
        try:
            import openai
            self._openai = openai
            kw = {"api_key": api_key, "timeout": to, "max_retries": mr}
            if base_url:
                kw["base_url"] = base_url
            self._c = openai.OpenAI(**kw)
        except Exception as e:  # noqa: BLE001 — missing SDK / bad client config -> degrade
            raise LLMError(f"openai client init failed: {type(e).__name__}: {e}") from e
        self._model = model
        self._tools: list[dict] = []
        self._messages: list[dict] = []

    def start(self, system: str, tools: list[dict], force_tools: bool = False) -> "AssistantTurn | None":
        self._tools = [
            {"type": "function", "function": {
                "name": t["name"], "description": t["description"], "parameters": t["parameters"]}}
            for t in tools
        ]
        self._tool_choice = "required" if force_tools else "auto"
        self._messages = [{"role": "system", "content": system}]
        return None

    def _create(self) -> AssistantTurn:
        try:
            resp = self._request_client().chat.completions.create(
                model=self._model, messages=self._messages,
                tools=self._tools or None,
                tool_choice=self._tool_choice if self._tools else None,
                max_tokens=self._output_limit(),
            )
        except self._openai.OpenAIError as e:  # 4xx/5xx/connection/timeout
            raise LLMError(f"openai call failed: {type(e).__name__}: {e}") from e
        try:
            choices = getattr(resp, "choices", None) or []
            if not choices:
                raise LLMError("openai returned no choices")
            choice = choices[0]
            msg = getattr(choice, "message", None)
            if msg is None:
                raise LLMError("openai choice carried no message")
            # Echo the assistant message back verbatim, minus fields some gateways reject
            # (annotations/refusal), and guarantee a string `content` (never None/null).
            d = msg.model_dump(exclude_none=True, exclude={"annotations", "refusal"})
            content_txt = (msg.content if isinstance(msg.content, str)
                           else ("" if msg.content is None else str(msg.content)))
            d["content"] = content_txt
            self._messages.append(d)
            calls = []
            for tc in (getattr(msg, "tool_calls", None) or []):
                raw = tc.function.arguments or "{}"
                arg_error = None
                try:
                    parsed = json.loads(raw)
                except json.JSONDecodeError as e:
                    parsed, arg_error = None, f"invalid tool-call arguments JSON: {e}"
                if arg_error is None and not isinstance(parsed, dict):
                    # 'null'/'[1,2]'/'42' are valid JSON but not a tool-args object.
                    arg_error = f"tool-call arguments were not a JSON object (got {type(parsed).__name__})"
                args = parsed if isinstance(parsed, dict) else {}
                calls.append(ToolCall(id=tc.id, name=tc.function.name, input=args, arg_error=arg_error))
            u = getattr(resp, "usage", None)
            usage = None
            if u is not None:
                usage = {"input_tokens": getattr(u, "prompt_tokens", 0) or 0,
                         "output_tokens": getattr(u, "completion_tokens", 0) or 0,
                         "total_tokens": getattr(u, "total_tokens", 0) or 0}
            refusal_txt = getattr(msg, "refusal", None) or ""
            stop_reason = getattr(choice, "finish_reason", None)
            return AssistantTurn(text=content_txt, tool_calls=_dedup_calls(calls),
                                 usage=usage, stop_reason=stop_reason,
                                 refused=bool(refusal_txt) or stop_reason in ("content_filter", "refusal"))
        except LLMError:
            raise
        except Exception as e:  # noqa: BLE001 — a malformed response must not crash the scan
            raise LLMError(f"openai response parsing failed: {type(e).__name__}: {e}") from e

    def send_user(self, text: str) -> AssistantTurn:
        self._messages.append({"role": "user", "content": text})
        return self._create()

    def send_tool_results(self, results: list[ToolResult]) -> AssistantTurn:
        for r in results:
            self._messages.append({"role": "tool", "tool_call_id": r.id, "content": r.content})
        return self._create()


# --------------------------------------------------------------------------- #
#  Factory                                                                     #
# --------------------------------------------------------------------------- #
def make_client(role: str, cfg: Optional[Config] = None):
    """Build a client for a sub-agent role (routing.py) or a legacy tier ("cheap"/"capable").

    Prefers the role's configured gateway+model. If that gateway's key is unset, walks a
    deterministic role-aware fallback chain across ALL configured providers (OpenRouter,
    Groq, Anthropic, OpenAI, Google OpenAI-compatible, DeepInfra) using a model id valid
    FOR EACH fallback gateway, so a lone gateway key still enables agent mode on every
    role instead of silently degrading to 100% direct. Raises LLMUnavailable only when
    no provider has a usable key/client.
    """
    cfg = cfg or load_config()
    rm = resolve(role, cfg)
    if rm.usable:
        if rm.native:  # anthropic native SDK
            return _AnthropicClient(rm.model, rm.api_key)
        return _OpenAIClient(rm.model, rm.api_key, base_url=rm.base_url)

    # Offensive roles (exploit_fast/exploit_deep/code_audit): explicit model-level fallback
    # chain preferring DeepSeek open-weight models before the final claude-haiku-5-5 net.
    offensive = OFFENSIVE_FALLBACKS.get(rm.role)
    if offensive is not None:
        tried: list[str] = []
        for gw_name, model in offensive:
            key = cfg.gateway_key(gw_name)
            if not key or gw_name == rm.gateway:
                continue
            # Honour provider fallback model env overrides (e.g. ANTHROPIC_FALLBACK_MODEL,
            # DEEPINFRA_FALLBACK_MODEL, OPENROUTER_FALLBACK_MODEL); otherwise use the listed id.
            if gw_name == "anthropic":
                m = cfg.anthropic_fallback_model or model
            elif gw_name in ("deepinfra", "openrouter"):
                m = default_model_for_gateway(gw_name) or model
            else:
                m = model
            tried.append(f"{gw_name}:{m}")
            try:
                if gw_name == "anthropic":
                    return _AnthropicClient(m, key)
                return _OpenAIClient(m, key, base_url=GATEWAYS[gw_name].base_url)
            except LLMError:
                continue
        raise LLMUnavailable(
            f"No key for offensive role '{role}' primary gateway '{rm.gateway}', and no "
            f"usable fallback could be built (tried: {tried or 'none configured'}). "
            f"Set OPENROUTER_API_KEY / DEEPINFRA_API_KEY (or ANTHROPIC_API_KEY) in .env."
        )

    # Non-offensive roles (router/triage/synth): ordered cross-provider fallback chain.
    # DeepInfra (DeepSeek) precedes Groq (gpt-oss-20b). Gemini removed (gemini-2.0-flash
    # deprecated); set RTS_<ROLE>_GATEWAY=google explicitly with GOOGLE_FALLBACK_MODEL to use it.
    order = ("openrouter", "deepinfra", "anthropic", "openai", "groq")

    tried = []
    for gw_name in order:
        key = cfg.gateway_key(gw_name)
        if not key or gw_name == rm.gateway:
            # rm.gateway has no key (rm.usable False), so gw_name == rm.gateway is redundant
            # defensively; never retry a gateway already known to be unkeyed.
            continue
        tried.append(gw_name)
        if gw_name == "anthropic":
            model = cfg.anthropic_fallback_model or default_model_for_gateway("anthropic")
        elif gw_name == "openai":
            model = cfg.openai_fallback_model or default_model_for_gateway("openai")
        else:
            model = default_model_for_gateway(gw_name)
        try:
            if gw_name == "anthropic":
                return _AnthropicClient(model, key)
            base_url = GATEWAYS[gw_name].base_url
            return _OpenAIClient(model, key, base_url=base_url)
        except LLMError:
            # E.g. provider SDK missing or client init failed for bad base_url/key shape:
            # keep walking other configured gateways instead of failing the whole role.
            continue
    raise LLMUnavailable(
        f"No key for role '{role}' gateway '{rm.gateway}', and no fallback gateway client "
        f"could be built (tried: {tried or 'none configured'}). Set a provider key in .env "
        f"(see .env.example) or ANTHROPIC_API_KEY / OPENAI_API_KEY."
    )
