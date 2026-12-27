"""Typed attack-surface graph sink.

The scanner emits typed nodes (Host, Endpoint, CodeFile, CodeSink, AuthIdentity,
Secret, AIEndpoint, Finding) and directed edges. GraphSink collects them in
memory (so it is unit-testable with zero infrastructure) and, when given an
asyncpg connection, also persists them to the shared nodes/edges tables the Go
control plane reads for surface-match + kill-chain path-finding.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any, Optional

NODE_KINDS = {
    "Host", "Endpoint", "CodeFile", "CodeSink",
    "AuthIdentity", "Secret", "AIEndpoint", "Finding",
}


@dataclass
class Node:
    kind: str
    value: str
    attrs: dict[str, Any] = field(default_factory=dict)
    id: str = field(default_factory=lambda: str(uuid.uuid4()))

    def __post_init__(self) -> None:
        if self.kind not in NODE_KINDS:
            raise ValueError(f"unknown node kind: {self.kind!r}")


@dataclass
class Edge:
    src: str
    dst: str
    relation: str
    attrs: dict[str, Any] = field(default_factory=dict)


@dataclass
class FindingRow:
    """A findings-table row mirroring a Finding graph node, so Layer-1 static
    detections show up in the report's findings list (not only in the graph)."""
    ftype: str
    squad: str
    confidence: str
    location: dict[str, Any] = field(default_factory=dict)
    evidence: dict[str, Any] = field(default_factory=dict)
    owasp_ref: str = ""
    node_id: str = ""


class GraphSink:
    """Accumulates typed nodes/edges; optionally persists to Postgres."""

    def __init__(self, scan_id: str, conn: Any = None) -> None:
        self.scan_id = scan_id
        self._conn = conn
        self.nodes: list[Node] = []
        self.edges: list[Edge] = []
        self.findings: list[FindingRow] = []
        self._by_value: dict[tuple[str, str], Node] = {}
        self._edge_by_key: dict[tuple[str, str, str], Edge] = {}
        self._flushed = False

    def node(self, kind: str, value: str, **attrs: Any) -> Node:
        """Add (or reuse) a node, de-duplicated by (kind, value)."""
        key = (kind, value)
        existing = self._by_value.get(key)
        if existing is not None:
            # Union tag lists instead of clobbering: when two rules match the same
            # file:line node, the later rule used to WIPE the earlier rule's tags/expr.
            merged_tags = list(existing.attrs.get("tags") or [])
            for t in (attrs.get("tags") or []):
                if t not in merged_tags:
                    merged_tags.append(t)
            existing.attrs.update(attrs)
            if merged_tags:
                existing.attrs["tags"] = merged_tags
            return existing
        # Deterministic node UUID5 from (scan_id, kind, value): re-running a scan with a
        # fresh GraphSink produces the SAME node ids, so DB-level ON CONFLICT works across
        # processes instead of duplicating every node/edge/finding with fresh uuid4s.
        nid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"rts-scan:{self.scan_id}:{kind}:{value}"))
        n = Node(kind=kind, value=value, attrs=dict(attrs), id=nid)
        self.nodes.append(n)
        self._by_value[key] = n
        return n

    def edge(self, src: Node, dst: Node, relation: str, **attrs: Any) -> Edge:
        # Dedup identical (src, dst, relation) edges in memory too (re-detecting the same
        # route/sink pair across rules must not fan out parallel identical edges).
        key = (src.id, dst.id, relation)
        existing = self._edge_by_key.get(key)
        if existing is not None:
            if attrs:
                existing.attrs.update(attrs)
            return existing
        e = Edge(src=src.id, dst=dst.id, relation=relation, attrs=dict(attrs))
        self._edge_by_key[key] = e
        self.edges.append(e)
        return e

    def finding(self, ftype: str, squad: str, value: str, *,
                location: Optional[dict] = None, evidence: Optional[dict] = None,
                owasp_ref: str = "") -> Node:
        """Record a Layer-1 static finding: create a Finding graph node (so reverse-BFS
        kill-chains can reach it, instead of the detection being a dead-end) and queue a
        findings-table row (so it appears in the report's findings list).

        Static detections carry NO runtime oracle proof, so they are always 'potential'
        — a scanner row can never be 'confirmed' (ground rule #2: confirmed ⟺ a passing
        oracle). Confidence is forced here so no caller can violate that invariant.
        """
        is_new = ("Finding", value) not in self._by_value
        node = self.node("Finding", value, type=ftype, squad=squad,
                         confidence="potential", location=dict(location or {}))
        # The findings-table row id == this Finding node id (see flush: row_id = f.node_id),
        # so expose it as attrs.finding_id for the frontend chain->finding join (HIGH-07).
        node.attrs["finding_id"] = node.id
        if is_new:  # one row per distinct Finding node (no double-count on re-detection)
            self.findings.append(FindingRow(
                ftype=ftype, squad=squad, confidence="potential",
                location=dict(location or {}), evidence=dict(evidence or {}),
                owasp_ref=owasp_ref, node_id=node.id))
        return node

    def counts(self) -> tuple[int, int]:
        return len(self.nodes), len(self.edges)

    def tag_counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for n in self.nodes:
            for t in (n.attrs.get("tags") or []):  # tags may be explicitly None
                out[t] = out.get(t, 0) + 1
        return out

    async def flush(self) -> None:
        """Persist to Postgres if a connection was provided (no-op otherwise).

        Node ids are reused as the DB primary keys so edges line up without a
        second round-trip.
        """
        if self._conn is None:
            return
        # Idempotent against an accidental second flush of the same sink: edges/findings
        # use plain INSERTs, so re-running would duplicate them (nodes are guarded by
        # ON CONFLICT (id)). The guard + a single transaction make flush atomic and
        # safe to call once; a partial failure rolls the whole graph back.
        if self._flushed:
            return
        import json
        async with self._conn.transaction():
            for n in self.nodes:
                await self._conn.execute(
                    "INSERT INTO nodes (id, scan_id, kind, value, attrs) "
                    "VALUES ($1,$2,$3,$4,$5) ON CONFLICT (id) DO NOTHING",
                    uuid.UUID(n.id), uuid.UUID(self.scan_id), n.kind, n.value,
                    json.dumps(n.attrs, allow_nan=False),
                )
            for e in self.edges:
                # Deterministic edge id + explicit PK + ON CONFLICT -> re-running scan_target
                # with a fresh GraphSink on the same --scan-id never duplicates edges.
                eid = uuid.uuid5(uuid.NAMESPACE_URL, f"rts-edge:{self.scan_id}:{e.src}:{e.dst}:{e.relation}")
                await self._conn.execute(
                    "INSERT INTO edges (id, scan_id, src, dst, relation, attrs) "
                    "VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (id) DO NOTHING",
                    eid, uuid.UUID(self.scan_id), uuid.UUID(e.src), uuid.UUID(e.dst), e.relation,
                    json.dumps(e.attrs, allow_nan=False),
                )
            for f in self.findings:
                # Explicit deterministic row id + ON CONFLICT (id) makes re-scans idempotent
                # for findings too. chain_id anchors the row to its Finding graph node;
                # oracle_result stays NULL (potential, no oracle) per confirmed CHECK.
                row_id = uuid.UUID(f.node_id) if f.node_id else uuid.uuid5(
                    uuid.NAMESPACE_URL, f"rts-finding:{self.scan_id}:{f.ftype}:{f.location}")
                await self._conn.execute(
                    "INSERT INTO findings "
                    "(id, scan_id, type, squad, confidence, location, evidence, oracle_result, chain_id, owasp_ref) "
                    "VALUES ($1,$2,$3,$4,$5,$6,$7,NULL,$8,$9) ON CONFLICT (id) DO NOTHING",
                    row_id, uuid.UUID(self.scan_id), f.ftype, f.squad, f.confidence,
                    json.dumps(f.location, allow_nan=False), json.dumps(f.evidence, allow_nan=False),
                    uuid.UUID(f.node_id) if f.node_id else None, f.owasp_ref or None,
                )
        self._flushed = True
