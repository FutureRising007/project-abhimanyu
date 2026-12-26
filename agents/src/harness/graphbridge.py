"""Bridge findings into the attack-surface graph so kill-chains can assemble.

The emitter writes a Finding row; Phase-6 synthesis needs a Finding *node* in the
graph, linked to the surface it was proven on. We attach the finding to a REAL scanner
Endpoint node when the route matches (so the finding inherits that endpoint's inbound
CodeFile->CodeSink edges and the chain reads Host -> route -> finding), otherwise we
create a single canonical Endpoint under the matched Host. A finding whose location is
not an on-target HTTP endpoint (a `tool:` pseudo-location, or an external SaaS origin) is
linked straight to the Host with `proves` — we never fabricate an Endpoint for it.
"""
from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from rts_contracts import Finding

_HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}

# Collapse concrete ids / {templates} / :params / UUIDs so "GET /rest/basket/8",
# "GET /rest/basket/{id}", "GET /rest/basket/:id" and "/rest/basket/<uuid>" all normalize
# to one canonical route.
_UUID = re.compile(r"/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?=/|$)")
_NUM = re.compile(r"/(?:\d+|\{[^}]+\})(?=/|$)")
_PARAM = re.compile(r"/:[A-Za-z_][A-Za-z0-9_]*(?=/|$)")


def _norm_path(path: str) -> str:
    path = (path or "").split("?", 1)[0]
    if "://" in path:
        path = urlsplit(path).path or "/"
    if not path:
        return ""
    if not path.startswith("/"):
        path = "/" + path
    path = _UUID.sub("/:id", path)
    path = _NUM.sub("/:id", path)
    path = _PARAM.sub("/:id", path)
    return path.rstrip("/") or "/"


def canonical_route(value: str | None, method: str | None = None,
                    attrs: dict | None = None) -> tuple[str, str]:
    """Parse any endpoint spelling into (METHOD_or_empty, normalized_path). A methodless
    scanner Endpoint (method "") matches a method-specific oracle endpoint via the wildcard
    rule in bridge_finding; the path is the real join key."""
    attrs = attrs or {}
    m = str(method or attrs.get("method") or "").strip().upper()
    path: str
    if attrs.get("route"):
        path = str(attrs["route"])
    elif attrs.get("path"):
        path = str(attrs["path"])
    else:
        v = (value or "").strip()
        if " " in v:
            tok, rest = v.split(" ", 1)
            if tok.upper() in _HTTP_METHODS:
                if not m:
                    m = tok.upper()
                v = rest
        # whitebox legacy "routes/users.js:/users/:id" -> take the route part after ":/"
        if "://" not in v:
            i = v.find(":/")
            if i >= 0:
                v = v[i + 1:]
        path = v
    if m and m not in _HTTP_METHODS:
        m = ""
    return m, _norm_path(path)


def normalize_endpoint(ep: str | None) -> str:
    """Back-compat string form "METHOD /norm/path" (empty string for empty input)."""
    if not (ep or "").strip():
        return ""
    m, p = canonical_route(ep)
    return f"{m} {p}".strip()


def _netloc(host: str | None) -> str:
    h = (host or "").strip()
    if not h:
        return ""
    if "://" not in h:
        h = "http://" + h
    return urlsplit(h).netloc.lower().rstrip(".")


def _parse_attrs(raw) -> dict:
    if isinstance(raw, str):
        try:
            return json.loads(raw)
        except Exception:  # noqa: BLE001
            return {}
    return raw or {}


async def bridge_finding(conn, scan_id: str, finding: Finding) -> str:
    """Insert a Finding node for `finding` and link it into the scan's graph.
    Returns the new Finding node id. Best-effort: callers wrap in try/except."""
    from .. import db  # late import keeps this module importable without a DB

    loc = finding.location

    # ---- choose the Host node by loc.host / scan target (never an arbitrary UUID) ----
    want = _netloc(loc.host)
    if not want:
        scan_row = await conn.fetchrow("SELECT target FROM scans WHERE id=$1::uuid", scan_id)
        if scan_row is not None:
            want = _netloc(scan_row["target"])
    hosts = await conn.fetch(
        "SELECT id, value FROM nodes WHERE scan_id=$1 AND kind='Host' ORDER BY created_at, id", scan_id)
    host_id = None
    if hosts:
        if want:
            for r in hosts:
                if _netloc(r["value"]) == want:
                    host_id = str(r["id"])
                    break
        if host_id is None:
            host_id = str(hosts[0]["id"])  # deterministic (ordered) single/target-host fallback

    # ---- is loc.endpoint a real on-target HTTP endpoint? ----
    ep = (loc.endpoint or "").strip()
    is_http = bool(ep) and not ep.lower().startswith("tool:")
    if is_http and "://" in ep and want and _netloc(ep) and _netloc(ep) != want:
        is_http = False  # off-target / external origin — not an endpoint under THIS host

    ep_id = None
    if is_http:
        tgt_m, tgt_p = canonical_route(ep)
        rows = await conn.fetch(
            "SELECT id, value, attrs FROM nodes WHERE scan_id=$1 AND kind='Endpoint' "
            "ORDER BY created_at, id", scan_id)
        candidates = []
        for r in rows:
            attrs = _parse_attrs(r["attrs"])
            rm, rp = canonical_route(r["value"], attrs=attrs)
            if rp == tgt_p and (rm == "" or tgt_m == "" or rm == tgt_m):
                # prefer a real recon/whitebox endpoint over one a prior finding synthesized,
                # then an exact method match, then creation order (rows already ordered).
                candidates.append((0 if attrs.get("source") != "finding" else 1,
                                   0 if rm == tgt_m else 1, str(r["id"])))
        if candidates:
            candidates.sort()
            ep_id = candidates[0][2]
        else:  # a concrete endpoint the scanner never saw — create ONE canonical node
            ep_id = await db.add_node(conn, scan_id, "Endpoint", loc.endpoint,
                                      {"source": "finding", "method": tgt_m,
                                       "path": tgt_p, "route": tgt_p})
            if host_id:
                await db.add_edge(conn, scan_id, host_id, ep_id, "exposes")

    # Idempotent per finding.id (MED-05): re-emitting the same finding id after an ambiguous
    # commit must NOT insert a second Finding node or duplicate `proves` edges. When found,
    # its edges were already committed atomically with it, so return the existing node id.
    prior = await conn.fetch(
        "SELECT id FROM nodes WHERE scan_id=$1 AND kind='Finding' "
        "AND attrs->>'finding_id'=$2 LIMIT 1", scan_id, str(finding.id))
    if prior:
        return str(prior[0]["id"])

    fnode = await db.add_node(conn, scan_id, "Finding", finding.type, {
        "type": finding.type,  # parity with scanner Finding nodes (Swimlane findingByType fallback)
        "confidence": finding.confidence, "squad": finding.squad,
        "oracle": finding.oracle_result.oracle if finding.oracle_result else None,
        "finding_id": finding.id,
    })

    # Forward chain tail: Endpoint -proves-> Finding (or Host -proves-> Finding for a
    # non-HTTP/external finding). We do NOT add a CodeFile -> Finding shortcut (HIGH-08):
    # real source linkage is carried by the scanner's CodeFile/CodeSink nodes and the
    # finding's location.file, keeping runtime chains honest (Host -> Endpoint -> Finding).
    if ep_id:
        await db.add_edge(conn, scan_id, ep_id, fnode, "proves")
    elif host_id:
        await db.add_edge(conn, scan_id, host_id, fnode, "proves")

    return fnode
