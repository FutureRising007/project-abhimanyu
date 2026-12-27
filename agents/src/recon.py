"""Minimal Layer-1 recon for the vertical slice (deterministic, zero-LLM).

Probes a seed set of endpoints, classifies auth requirement, tags BOLA candidates
(object-id-in-path), and writes Host + Endpoint nodes into the attack-surface graph.

The full recon pipeline (subfinder/httpx/nuclei/katana + white-box) lives in
/scanner and is built in Phase 4; this is the single-process slice version.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

import asyncpg

from . import db
from .httpc import OffScopeURLError, ScopedClient, ScopeProxyRequiredError

# Seed surfaces to probe. `{id}` marks an object-id in the path => BOLA candidate.
SEED_ENDPOINTS: list[tuple[str, str]] = [
    ("GET", "/rest/admin/application-version"),
    ("GET", "/rest/products/search?q="),
    ("GET", "/api/Products"),
    ("GET", "/api/Users"),
    ("GET", "/rest/user/whoami"),
    ("GET", "/rest/basket/{id}"),
    ("GET", "/api/BasketItems"),
    ("GET", "/api/Feedbacks"),
]

_OBJECT_ID = re.compile(r"\{id\}|/\d+(?:/|$)")

# AI/LLM endpoint discovery (docs/IMPLEMENTATION_METHODS_GAP_CLOSURE.md §4.1). These routes are
# probed with a benign prompt; a reachable AI-named/AI-shaped route is tagged `ai_endpoint` so the
# AIGauntlet prompt-injection playbooks (which trigger on `ai_endpoint`) can target a real endpoint.
AI_ENDPOINT_SEEDS: list[tuple[str, str]] = [
    ("POST", "/chat"),
    ("POST", "/api/chat"),
    ("POST", "/v1/chat/completions"),
    ("POST", "/api/llm"),
    ("POST", "/api/assistant"),
    ("POST", "/ask"),
    ("POST", "/api/conversation"),
    ("GET", "/rest/chatbot"),
    ("POST", "/rest/chatbot/respond"),
]
# Benign discovery payload: common single-turn prompt field names, one is bound to be read.
_AI_BENIGN_BODY = {"message": "hello", "prompt": "hello", "input": "hello", "query": "hello"}
# AI-named route: a known AI token delimited by path/word boundaries (so "api", "maintenance",
# "tasks" never match). `completions?` also covers ".../chat/completions".
_AI_PATH_RE = re.compile(
    r"(?:^|[/_-])(chat|chatbot|llm|gpt|assistant|completions?|ask|prompt|agent|conversation|"
    r"copilot|rag|genai|openai|bard|gemini|anthropic|claude)(?:[/_-]|$)", re.I)
# AI response shape: keys specific to LLM chat/completion responses (generic message/response/
# content keys are deliberately excluded to avoid matching ordinary JSON APIs).
_AI_BODY_RE = re.compile(r'"(choices|completion|generated_text|finish_reason)"\s*:', re.I)


def is_ai_endpoint(path: str, status: int, body: str, content_type: str = "") -> bool:
    """Deterministic AI/LLM endpoint classifier (pure). True only when the route is reachable
    (not a 404 / unreachable) AND carries an AI signal from its name or its response shape."""
    if status in (-1, 404):
        return False  # no such route
    if _AI_PATH_RE.search(path or ""):
        return True
    if "text/event-stream" in (content_type or "").lower():
        return True
    return bool(_AI_BODY_RE.search(body or ""))


@dataclass
class Surface:
    method: str
    path: str
    auth_required: bool
    idor_candidate: bool
    node_id: str


async def run_recon(conn: asyncpg.Connection, scan_id: str, client: ScopedClient) -> list[Surface]:
    host = client.base_url
    # Tag the Host node so the dispatch matcher's host-kind rules (subdomain-takeover) fire;
    # a bare Host with no tags matched nothing before (HIGH-10).
    host_node = await db.add_node(conn, scan_id, "Host", host,
                                  {"source": "slice-recon", "tags": ["host"]})

    surfaces: list[Surface] = []
    for method, path in SEED_ENDPOINTS:
        probe_path = path.replace("{id}", "1")
        try:
            r, _ = await client.request(method, probe_path)
            status = r.status_code
        except (ScopeProxyRequiredError, OffScopeURLError):
            # A scope/proxy misconfiguration must abort recon loudly (fail closed), never
            # be recorded as an unreachable endpoint (status -1) that looks like clean data.
            raise
        except Exception:  # noqa: BLE001 — a single unreachable seed is just status -1
            status = -1

        auth_required = status in (401, 403)
        idor_candidate = bool(_OBJECT_ID.search(path)) and (auth_required or status == 200)
        trigger = "object_id_in_path" if idor_candidate else ("requires_auth" if auth_required else "public")

        # tags mirrors trigger (plus "jwt" for auth-gated routes) as an additive list so the
        # matcher works whether it keys off attrs.trigger or attrs.tags; path gives the
        # matcher a clean canonical surface value instead of "GET /rest/..." (HIGH-10).
        tags = [trigger]
        if auth_required:
            tags.append("jwt")
        node_id = await db.add_node(
            conn, scan_id, "Endpoint", f"{method} {path}",
            {"status": status, "auth_required": auth_required,
             "idor_candidate": idor_candidate, "trigger": trigger,
             "tags": tags, "path": path},
        )
        await db.add_edge(conn, scan_id, host_node, node_id, "exposes")
        surfaces.append(Surface(method, path, auth_required, idor_candidate, node_id))

    # AI/LLM endpoint discovery (§4.1): probe AI-named routes and tag reachable ones so the
    # AIGauntlet prompt-injection playbooks, which trigger on `ai_endpoint`, have a target.
    for method, path in AI_ENDPOINT_SEEDS:
        try:
            if method == "POST":
                r, _ = await client.request(method, path, json=_AI_BENIGN_BODY)
            else:
                r, _ = await client.request(method, path)
            status = r.status_code
            body, content_type = r.text, r.headers.get("content-type", "")
        except (ScopeProxyRequiredError, OffScopeURLError):
            raise  # fail closed on scope/proxy policy errors
        except Exception:  # noqa: BLE001 — a single unreachable AI seed is just skipped
            continue
        if not is_ai_endpoint(path, status, body, content_type):
            continue
        node_id = await db.add_node(
            conn, scan_id, "Endpoint", f"{method} {path}",
            {"status": status, "auth_required": status in (401, 403),
             "idor_candidate": False, "trigger": "ai_endpoint",
             "tags": ["ai_endpoint"], "path": path},
        )
        await db.add_edge(conn, scan_id, host_node, node_id, "exposes")
        surfaces.append(Surface(method, path, status in (401, 403), False, node_id))

    return surfaces


def bola_candidates(surfaces: list[Surface]) -> list[Surface]:
    return [s for s in surfaces if s.idor_candidate]
