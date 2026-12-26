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

    return surfaces


def bola_candidates(surfaces: list[Surface]) -> list[Surface]:
    return [s for s in surfaces if s.idor_candidate]
