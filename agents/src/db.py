"""Postgres access (asyncpg) for the vertical slice.

Writes into the Phase-0 schema: scans, nodes, edges, findings. The findings row
IS the /shared Finding contract.
"""
from __future__ import annotations

import json
from typing import Any, Optional

import asyncpg
from rts_contracts import Finding


def _dsn(url: str) -> str:
    # asyncpg accepts postgres:// and postgresql://
    return url


def _json(obj: Any) -> str:
    # allow_nan=False: NaN/Infinity are not valid JSON and Postgres jsonb rejects them.
    # Fail loudly here (at the source attr) instead of emitting a bytestring that aborts
    # the whole flush with an opaque driver error.
    return json.dumps(obj, allow_nan=False)


async def connect(postgres_url: str, *, command_timeout: float = 30.0,
                  connect_timeout: float = 10.0) -> asyncpg.Connection:
    # command_timeout caps every query so a row-lock / hung statement can't pin this
    # connection forever (asyncpg defaults to None = wait indefinitely); connect_timeout
    # stops a blackholed DB from hanging startup forever.
    return await asyncpg.connect(_dsn(postgres_url), command_timeout=command_timeout,
                                 timeout=connect_timeout)


async def create_scan(conn: asyncpg.Connection, target: str, repo_url: Optional[str] = None) -> str:
    row = await conn.fetchrow(
        "INSERT INTO scans (target, repo_url, status) VALUES ($1, $2, 'recon') RETURNING id",
        target, repo_url,
    )
    return str(row["id"])


async def set_scan_status(conn: asyncpg.Connection, scan_id: str, status: str) -> None:
    # Mirror Go store.SetStatus: set finished_at on terminal transitions and clear it on
    # non-terminal (reopen/running) transitions so status and finished_at never disagree.
    await conn.execute(
        "UPDATE scans SET status=$2, "
        "finished_at = CASE WHEN $2 IN ('done','failed') THEN now() ELSE NULL END WHERE id=$1",
        scan_id, status,
    )


async def add_node(
    conn: asyncpg.Connection, scan_id: str, kind: str, value: str, attrs: Optional[dict[str, Any]] = None
) -> str:
    row = await conn.fetchrow(
        "INSERT INTO nodes (scan_id, kind, value, attrs) VALUES ($1, $2, $3, $4::jsonb) RETURNING id",
        scan_id, kind, value, _json(attrs or {}),
    )
    return str(row["id"])


async def add_edge(
    conn: asyncpg.Connection, scan_id: str, src: str, dst: str, relation: str,
    attrs: Optional[dict[str, Any]] = None,
) -> str:
    row = await conn.fetchrow(
        "INSERT INTO edges (scan_id, src, dst, relation, attrs) VALUES ($1,$2,$3,$4,$5::jsonb) RETURNING id",
        scan_id, src, dst, relation, _json(attrs or {}),
    )
    return str(row["id"])


async def add_finding(conn: asyncpg.Connection, f: Finding) -> str:
    # Insert the Finding's OWN id (a valid UUID) rather than letting Postgres mint a
    # different one: otherwise the DB row id, the bridged graph node, and the published
    # `finding` event each carried a different UUID for the same finding (F_db != F_py).
    # ON CONFLICT DO NOTHING makes a retry after an ambiguous commit timeout idempotent.
    row = await conn.fetchrow(
        """INSERT INTO findings
           (id, scan_id, type, squad, confidence, location, evidence, oracle_result, owasp_ref)
           VALUES ($1::uuid,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8::jsonb,$9)
           ON CONFLICT (id) DO NOTHING RETURNING id""",
        f.id, f.scan_id, f.type, f.squad, f.confidence,
        f.location.model_dump_json(), f.evidence.model_dump_json(),
        f.oracle_result.model_dump_json() if f.oracle_result else None,
        f.owasp_ref,
    )
    if row is None:  # conflict skipped — row already exists with this exact id
        return str(f.id)
    return str(row["id"])


async def set_finding_chain_node(conn: asyncpg.Connection, finding_id: str, node_id: str) -> None:
    """Point a finding's chain_id at its Finding graph node (nodes.id) — the tail node of
    its kill-chain. Additive: agent findings had chain_id NULL, so the frontend could not
    join a chain to its finding (HIGH-07). Cast ::uuid so str params bind cleanly."""
    await conn.execute(
        "UPDATE findings SET chain_id=$1::uuid WHERE id=$2::uuid", str(node_id), str(finding_id))


async def start_playbook_run(conn: asyncpg.Connection, scan_id: str, playbook_id: str,
                             squad: str, mode: str) -> str:
    """Record that a playbook attempt STARTED. Returns the run id so finish_playbook_run can
    close it. Lets the scoreboard distinguish "ran, control held" from "never fired" (HIGH-09)."""
    row = await conn.fetchrow(
        "INSERT INTO playbook_runs (scan_id, playbook_id, squad, mode, status) "
        "VALUES ($1::uuid,$2,$3,$4,'started') RETURNING id::text",
        scan_id, playbook_id, squad, mode)
    return row["id"]


async def finish_playbook_run(conn: asyncpg.Connection, run_id: str, status: str, *,
                              oracle_verdict: Optional[str] = None,
                              finding_id: Optional[str] = None, detail: str = "",
                              mode: Optional[str] = None) -> None:
    """Close a playbook run with its outcome. status in (completed|error|budget_stopped);
    oracle_verdict/finding_id are optional (NULL when the control held or the run errored).
    When `mode` is given, also persists the ACTUAL executed mode (e.g. `direct` after an
    LLM fallback) rather than the initially requested mode (MED-01 honest reporting)."""
    await conn.execute(
        "UPDATE playbook_runs SET status=$2, oracle_verdict=$3, finding_id=$4::uuid, "
        "detail=NULLIF($5,''), finished_at=now() WHERE id=$1::uuid",
        str(run_id), status, oracle_verdict,
        str(finding_id) if finding_id else None, detail or "")
    if mode:
        await conn.execute(
            "UPDATE playbook_runs SET mode=$2 WHERE id=$1::uuid", str(run_id), mode)


async def fetch_findings(conn: asyncpg.Connection, scan_id: str) -> list[dict[str, Any]]:
    rows = await conn.fetch(
        """SELECT id, scan_id, type, squad, confidence, location, evidence, oracle_result,
                  chain_id, owasp_ref, created_at
           FROM findings WHERE scan_id=$1 ORDER BY created_at, id""",
        scan_id,
    )
    out = []
    for r in rows:
        d = dict(r)
        # scan_id is REQUIRED by finding.schema.json / the Finding model: omitting it made
        # Finding.model_validate(fetch_findings(...)[0]) raise ValidationError. id/scan_id/
        # chain_id are UUIDs -> stringify for the string-typed contract.
        for uid in ("id", "scan_id", "chain_id"):
            if d.get(uid) is not None:
                d[uid] = str(d[uid])
        for jcol in ("location", "evidence", "oracle_result"):
            if isinstance(d.get(jcol), str):
                d[jcol] = json.loads(d[jcol])
        d["created_at"] = d["created_at"].isoformat() if d.get("created_at") else None
        out.append(d)
    return out


async def count_endpoints(conn: asyncpg.Connection, scan_id: str) -> int:
    return await conn.fetchval(
        "SELECT COUNT(*) FROM nodes WHERE scan_id=$1 AND kind='Endpoint'", scan_id
    )


async def load_surfaces(conn: asyncpg.Connection, scan_id: str) -> list[dict[str, Any]]:
    """Read the attack-surface nodes a scan's recon produced (Host/Endpoint/Secret/AIEndpoint)
    so an attach-mode run (--scan-id) can forward the TARGET's discovered route — method, path,
    tags, fields — into the harness, instead of attacking hardcoded Juice-Shop paths. Returns
    [{kind, value, attrs}] in insertion order; attrs is the decoded jsonb (tags/path/method/…)."""
    rows = await conn.fetch(
        """SELECT kind, value, attrs FROM nodes
           WHERE scan_id=$1 AND kind IN ('Host','Endpoint','Secret','AIEndpoint')
           ORDER BY id""",
        scan_id,
    )
    out: list[dict[str, Any]] = []
    for r in rows:
        attrs = r["attrs"]
        if isinstance(attrs, str):
            try:
                attrs = json.loads(attrs)
            except (json.JSONDecodeError, ValueError):
                attrs = {}
        out.append({"kind": r["kind"], "value": r["value"], "attrs": attrs or {}})
    return out
