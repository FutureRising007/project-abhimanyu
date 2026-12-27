"""Map white-box CodeItems and secret hits into the typed attack graph."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from ..graph_sink import GraphSink, Node
from ..secrets.scanner import SecretHit
from .extract import CodeItem

_HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
_UUID_RX = re.compile(
    r"/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?=/|$)")
_NUM_RX = re.compile(r"/(?:\d+|\{[^}]+\})(?=/|$)")
_PARAM_RX = re.compile(r"/:[A-Za-z_][A-Za-z0-9_]*(?=/|$)")


def _canon_route(path: str) -> str:
    """Normalized route path (mirrors graphbridge canonical path rules)."""
    p = (path or "").split("?", 1)[0].strip()
    if "://" in p:
        p = urlsplit(p).path or "/"
    if not p.startswith("/"):
        p = "/" + p
    p = _UUID_RX.sub("/:id", p)
    p = _NUM_RX.sub("/:id", p)
    p = _PARAM_RX.sub("/:id", p)
    return p.rstrip("/") or "/"


def _find_matching_endpoint(sink: GraphSink, method: str, norm_route: str) -> Node | None:
    """Find an existing Endpoint node (e.g. from recon) for the same (method, route).

    Methodless (method "") matches any concrete method; otherwise methods must agree so
    whitebox GET /x and POST /x stay DISTINCT while whitebox GET /x unifies with recon GET
    /x (MED-06 Step 3 / HIGH-08 Part C). Prefers real recon nodes over whitebox-created.
    """
    candidates: list[tuple[int, int, int, Node]] = []
    for idx, n in enumerate(sink.nodes):
        if n.kind != "Endpoint":
            continue
        em = str(n.attrs.get("method") or "").strip().upper()
        ep_route = str(n.attrs.get("route") or n.attrs.get("path") or "")
        if not ep_route:
            v = (n.value or "").strip()
            if " " in v:
                tok, rest = v.split(" ", 1)
                if tok.upper() in _HTTP_METHODS:
                    em = em or tok.upper()
                    v = rest
            if "://" not in v and ":/" in v:
                v = v[v.find(":/") + 1:]
            ep_route = v
        if _canon_route(ep_route) != norm_route:
            continue
        if not (em == "" or method == "" or em == method):
            continue
        candidates.append((0 if n.attrs.get("source") != "whitebox" else 1,
                           0 if (em and em == method) else 1, idx, n))
    if not candidates:
        return None
    candidates.sort(key=lambda c: (c[0], c[1], c[2]))
    return candidates[0][3]

# Public configuration URLs (shipped in every browser bundle by design) and filename-only
# .p12 references are NOT credential leaks — tag their anchor file as config context
# instead of emitting false-positive `exposed-secret` findings.
_NON_CREDENTIAL_PATTERNS = {
    "supabase-url": "baas-supabase",
    "firebase-db": "baas-firebase",
    "pkcs12": "pkcs12-reference",
}


def populate_code(sink: GraphSink, items: list[CodeItem]) -> None:
    # Track per-file route declarations (with their source line) and sink nodes so we
    # can wire each sink to its OWNING route without cross-route mixing.
    file_sinks: dict[str, list] = {}
    file_routes: dict[str, list[tuple[int, Node]]] = {}
    host_node = next((n for n in sink.nodes if n.kind == "Host"), None)

    for it in items:
        if it.kind not in ("Endpoint", "CodeSink", "AuthIdentity", "ORMModel", "SourceReview"):
            continue  # don't create an orphan CodeFile anchor for an unhandled kind
        cf = sink.node("CodeFile", it.file)
        if it.kind == "SourceReview":
            finding = sink.finding(
                it.value, "Recon", f"{it.value}:{it.file}:{it.line}",
                location={"file": it.file, "line": it.line},
                evidence={"snippet": it.line_text, "notes": it.detail},
            )
            sink.edge(cf, finding, "evidences")
        elif it.kind == "Endpoint":
            method = (getattr(it, "method", "") or "").strip().upper()
            norm_route = _canon_route(it.value)
            # Canonical Endpoint identity = (method, normalized route), NEVER "<file>:<path>":
            # `app.get('/x')` and `app.post('/x')` must be two separate nodes (previously they
            # collapsed into one and overwrote method/line, corrupting handler attribution).
            ep = _find_matching_endpoint(sink, method, norm_route)
            if ep is None:
                ep = sink.node("Endpoint", f"{method} {norm_route}".strip(),
                               route=norm_route, path=norm_route, method=method,
                               tags=list(it.tags or []), line=it.line,
                               source="whitebox", inferred_from_repo=True)
            else:
                # Reusing a real recon Endpoint (or matching whitebox one): keep its own
                # line/method if already set, add code provenance + union tags via sink.node.
                ep = sink.node(ep.kind, ep.value, tags=list(it.tags or []), code_line=it.line)
                if not ep.attrs.get("route"):
                    ep.attrs["route"] = norm_route
            sink.edge(cf, ep, "defines")
            # Attach whitebox route into the live graph under the target Host (when recon
            # already created one in this same sink). Use "exposes" only if the Host isn't
            # already linked to this Endpoint (recon uses "routes_to") — avoids parallel edges.
            if host_node is not None and not any(
                e.src == host_node.id and e.dst == ep.id for e in sink.edges
            ):
                sink.edge(host_node, ep, "exposes")
            file_routes.setdefault(it.file, []).append((it.line, ep))
        elif it.kind == "CodeSink":
            sk = sink.node("CodeSink", f"{it.file}:{it.line}", expr=it.value,
                           detail=it.detail, tags=it.tags, line=it.line)
            sink.edge(cf, sk, "contains")
            file_sinks.setdefault(it.file, []).append(sk)
            # Surface the sink as a (potential) finding so it is not a graph dead-end:
            # reverse-BFS kill-chains anchor on Finding nodes, and the findings list
            # must report everything Layer-1 discovered.
            snippet = getattr(it, "line_text", "") or it.value
            fn = sink.finding(
                "dangerous-code-sink", "WebExploit", f"dangerous-code-sink:{it.file}:{it.line}",
                location={"file": it.file, "line": it.line},
                evidence={"snippet": snippet, "notes": it.detail or ", ".join(it.tags)})
            sink.edge(sk, fn, "enables")
        elif it.kind == "AuthIdentity":
            ai = sink.node("AuthIdentity", f"{it.file}:{it.line}", detail=it.detail,
                           tags=it.tags, line=it.line)
            sink.edge(cf, ai, "contains")
        elif it.kind == "ORMModel":
            models = cf.attrs.setdefault("orm_models", [])
            if it.value not in models:
                models.append(it.value)

    # Attribute each sink to the route whose HANDLER SPAN contains it: the nearest route
    # declared at or before L within an 80-line window; a single-route file links all its
    # sinks to that route as a fallback. Never claims "/health reaches eval()" when eval()
    # lives in "/run"'s handler (HIGH-08 Part C / MED-06 Step 3).
    _HANDLER_SPAN = 80
    for f in set(file_routes) | set(file_sinks):
        routes = sorted(file_routes.get(f, []), key=lambda pair: pair[0])
        sinks = file_sinks.get(f, [])
        if not routes or not sinks:
            continue
        single = len({ln for ln, _ in routes}) == 1
        for sk in sinks:
            sl = sk.attrs.get("line", 0)
            owner, owner_line = None, 0
            for ln, e in routes:
                if ln <= sl:
                    owner, owner_line = e, ln  # nearest route at/before the sink
                else:
                    break
            if owner is not None and (sl - owner_line) > _HANDLER_SPAN:
                owner = None  # too far from any handler start — don't fabricate a link
            if owner is None and single:
                owner = routes[0][1]  # one-handler file: attribute its sinks to it
            if owner is None:
                continue
            sink.edge(owner, sk, "reaches")


def populate_secrets(sink: GraphSink, hits: list[SecretHit]) -> None:
    for h in hits:
        if h.pattern_id in _NON_CREDENTIAL_PATTERNS:
            tag = _NON_CREDENTIAL_PATTERNS[h.pattern_id]
            anchor = sink.node("CodeFile", h.file) if h.file else sink.node("Host", "scan")
            # Tag anchor as BaaS config / reference context WITHOUT a false 'exposed-secret'
            # finding and without mangling a public URL into a fake redacted secret.
            sink.node(anchor.kind, anchor.value, tags=[tag])
            continue
        anchor = sink.node("CodeFile", h.file) if h.file else sink.node("Host", "scan")
        # Include start_offset so two DIFFERENT secrets on the SAME line do not collapse
        # into one Secret node and one Finding row at the graph/DB boundary.
        off = getattr(h, "start_offset", 0) or getattr(h, "col", 0) or 0
        s = sink.node("Secret", f"{h.file}:{h.line}:{off}:{h.pattern_id}",
                      pattern=h.pattern_id, severity=h.severity, redacted=h.match_redacted,
                      confidence=h.confidence, tags=h.tags, line=h.line)
        sink.edge(anchor, s, "leaks")
        # A leaked secret is a (potential) finding in its own right — link it so it
        # reaches a Finding node for kill-chains and lands in the findings list.
        fn = sink.finding(
            "exposed-secret", "SupplyChain", f"exposed-secret:{h.file}:{h.line}:{off}:{h.pattern_id}",
            location={"file": h.file, "line": h.line},
            evidence={"snippet": h.match_redacted, "notes": f"{h.pattern_id} (severity {h.severity})"})
        sink.edge(s, fn, "evidences")
