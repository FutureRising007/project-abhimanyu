"""Optional live Postgres contract tests — gated on RTS_IT=1 (LOW-05 #1).

Offline by default (skipped unless RTS_IT=1 and a Postgres with infra/postgres/schema.sql
applied is reachable). Uses a rolled-back transaction so it leaves ZERO rows behind.
"""
from __future__ import annotations

import os

import pytest

from rts_contracts import Evidence, Finding, Location, OracleResult
from src import db


@pytest.mark.skipif(os.getenv("RTS_IT") != "1",
                    reason="set RTS_IT=1 with Docker Postgres running to run live DB tests")
@pytest.mark.asyncio
async def test_live_db_finding_chain_id_and_constraints_round_trip():
    pg_url = os.getenv("POSTGRES_URL",
                       "postgres://rts:rts_postgres_dev_change_me@localhost:5433/redteam")
    conn = await db.connect(pg_url, connect_timeout=5.0)
    marker = "rts-live-test-rollback"

    class _Rollback(Exception):
        pass

    try:
        async with conn.transaction():
            scan_id = await db.create_scan(conn, "http://live-test.local", None)
            f = Finding(
                id="55555555-5555-4555-8555-555555555555",
                scan_id=scan_id,
                type="bola-cross-tenant", squad="SaaSLogic", confidence="confirmed",
                location=Location(host="http://live-test.local", endpoint="GET /rest/basket/2"),
                evidence=Evidence(request="GET /rest/basket/2", response="HTTP 200"),
                oracle_result=OracleResult(oracle="multi-session-diff", verdict="pass", detail=marker),
            )
            assert await db.add_finding(conn, f) == f.id
            # Idempotent insert on same id must NOT raise UniqueViolationError.
            assert await db.add_finding(conn, f) == f.id
            fnode = await db.add_node(conn, scan_id, "Finding", f.type, {"finding_id": f.id})
            await db.set_finding_chain_node(conn, f.id, fnode)

            rows = await db.fetch_findings(conn, scan_id)
            assert len(rows) == 1 and rows[0]["chain_id"] == fnode
            assert Finding.model_validate(rows[0]).confidence == "confirmed"

            await db.set_scan_status(conn, scan_id, "done")
            st = await conn.fetchrow("SELECT status, finished_at FROM scans WHERE id=$1", scan_id)
            assert st["status"] == "done" and st["finished_at"] is not None

            # DB CHECK itself refuses an oracle-less 'confirmed' row even on raw SQL insert.
            with pytest.raises(Exception):
                async with conn.transaction():
                    await conn.execute(
                        "INSERT INTO findings (scan_id, type, squad, confidence, oracle_result) "
                        "VALUES ($1::uuid, 'x', 'WebExploit', 'confirmed', "
                        "'{\"verdict\":\"pass\"}'::jsonb)", scan_id)
            raise _Rollback()
    except _Rollback:
        pass
    finally:
        await conn.close()
