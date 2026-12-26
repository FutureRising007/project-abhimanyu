"""Medium/Low lifecycle & contract tests with strict recording doubles (MED-05, LOW-05)."""
from __future__ import annotations

import json
import re
import uuid
from pathlib import Path

import pytest

from rts_contracts import Evidence, Finding, Location, OracleResult
from src import db
from src.harness.events import RedisEventSink
from src.render import console_summary, write_html

_UID = "11111111-1111-4111-8111-111111111111"


class _StrictConn:
    """Fake asyncpg connection that validates SQL arity & parameter JSON/UUID shapes."""

    def __init__(self):
        self.executed: list[tuple[str, tuple]] = []
        self.fetchrow_queue: list = []
        self.fetchval_result = None
        self.closed = False

    async def execute(self, sql: str, *args):
        self.executed.append((sql, args))
        return "OK"

    async def fetchrow(self, sql: str, *args):
        self.executed.append((sql, args))
        return self.fetchrow_queue.pop(0) if self.fetchrow_queue else None

    async def fetchval(self, sql: str, *args):
        return self.fetchval_result

    async def close(self):
        self.closed = True


def _sample_finding(confidence: str = "potential") -> Finding:
    return Finding(
        id=_UID, scan_id="22222222-2222-4222-8222-222222222222",
        type="bola-cross-tenant", squad="SaaSLogic", confidence=confidence,
        location=Location(endpoint="GET /rest/basket/2", host="http://t"),
        evidence=Evidence(request="GET /rest/basket/2", response="200"),
        oracle_result=OracleResult(
            oracle="multi-session-diff",
            verdict="pass" if confidence == "confirmed" else "inconclusive",
            detail="d",
        ),
    )


@pytest.mark.asyncio
async def test_set_scan_status_sql_sets_and_clears_finished_at():
    conn = _StrictConn()
    await db.set_scan_status(conn, _UID, "done")
    sql, args = conn.executed[0]
    assert "finished_at" in sql and "'done'" in sql and "'failed'" in sql
    assert args == (_UID, "done")


@pytest.mark.asyncio
async def test_add_finding_on_conflict_arity_and_idempotent_return():
    # Case 1: insert succeeds -> RETURNING id row
    conn = _StrictConn()
    conn.fetchrow_queue = [{"id": uuid.UUID(_UID)}]
    f = _sample_finding("confirmed")
    assert await db.add_finding(conn, f) == _UID
    sql, args = conn.executed[0]
    cols_part = sql.split("(", 1)[1].split(")", 1)[0]
    n_cols = len([c for c in cols_part.split(",") if c.strip()])
    placeholders = {int(m.group(1)) for m in re.finditer(r"\$(\d+)", sql)}
    assert n_cols == len(args) == len(placeholders) == 9
    assert "ON CONFLICT (id) DO NOTHING" in sql
    # JSONB string params parse cleanly
    json.loads(args[5]); json.loads(args[6]); json.loads(args[7])

    # Case 2: conflict skipped (fetchrow returns None) -> must NOT TypeError on row["id"]
    conn2 = _StrictConn()
    conn2.fetchrow_queue = [None]
    assert await db.add_finding(conn2, f) == f.id


def test_render_handles_null_detail_and_null_fields(tmp_path: Path):
    rows = [{
        "id": _UID, "type": "t", "squad": "Identity", "confidence": "potential",
        "location": None, "evidence": None,
        "oracle_result": {"oracle": None, "verdict": None, "detail": None},
        "owasp_ref": None,
    }]
    p = write_html(_UID, "http://t", rows, tmp_path)
    assert p.exists() and "t" in p.read_text(encoding="utf-8")
    s = console_summary(_UID, "http://t", rows)
    assert "t" in s


def test_redis_event_sink_sets_socket_timeouts(monkeypatch):
    import redis.asyncio as aioredis

    captured = {}

    def fake_from_url(url, **kw):
        captured["url"] = url
        captured.update(kw)
        return object()

    monkeypatch.setattr(aioredis, "from_url", fake_from_url)
    RedisEventSink("redis://localhost:6379")
    assert captured.get("socket_timeout") == 2
    assert captured.get("socket_connect_timeout") == 2


@pytest.mark.asyncio
async def test_run_scan_setup_failures_exit_2_not_1_and_close_resources(monkeypatch):
    import src.run_scan as rs

    cfg = rs.load_config()
    # Ensure non-empty proxy so config-level checks don't fail before our intended target
    monkeypatch.setenv("SCOPE_PROXY_URL", cfg.scope_proxy_url or "http://proxy.local:8081")

    # 1) Unknown playbook -> exit 2 (not exit 1 'control held'), sink closed, db.connect not called
    closed_sinks = []

    class _FakeSink:
        def __init__(self, _url):
            self.closed = False
            closed_sinks.append(self)

        async def aclose(self):
            self.closed = True

        async def publish(self, _ev):
            pass

    monkeypatch.setattr(rs, "RedisEventSink", _FakeSink)

    async def _should_not_connect(_url):
        raise AssertionError("db.connect must not be called before playbook lookup")

    monkeypatch.setattr(db, "connect", _should_not_connect)
    rc = await rs.run("direct", "definitely-not-a-playbook")
    assert rc == 2
    # Playbook validation fails before any sink is even allocated (nothing left open).
    assert all(s.closed for s in closed_sinks)

    # 2) DB connect failure -> exit 2 (no traceback) and sink still closed in finally
    async def _fail_connect(_url):
        raise OSError("connection refused")

    monkeypatch.setattr(db, "connect", _fail_connect)
    rc2 = await rs.run("direct", "bola-cross-tenant")
    assert rc2 == 2
    assert closed_sinks[-1].closed


@pytest.mark.asyncio
async def test_run_scan_attached_crash_does_not_clobber_shared_scan_status(monkeypatch, capsys):
    import src.run_scan as rs

    monkeypatch.setenv("SCOPE_PROXY_URL", "http://proxy.local:8081")
    conn = _StrictConn()
    # Attached run: run_scan reads (target, status) for the scan row (CRIT-04). Currently in
    # recon (attached, not created here).
    conn.fetchrow_queue = [{"target": "http://t", "status": "recon"}]

    async def _fake_connect(_url):
        return conn

    statuses: list[str] = []

    async def _track_status(_c, _sid, st):
        statuses.append(st)

    published = []

    class _Sink:
        def __init__(self, _url):
            pass

        async def aclose(self):
            pass

        async def publish(self, ev):
            published.append(ev)

    class _FakeHarness:
        toolbox = rs.build_default_harness().toolbox

        async def run(self, *_a, **_k):
            raise RuntimeError("boom in harness")

    monkeypatch.setattr(db, "connect", _fake_connect)
    monkeypatch.setattr(db, "set_scan_status", _track_status)
    monkeypatch.setattr(rs, "build_default_harness", lambda: _FakeHarness())
    monkeypatch.setattr(rs, "RedisEventSink", _Sink)

    rc = await rs.run("direct", "bola-cross-tenant", scan_id=_UID)
    assert rc == 2
    assert "failed" not in statuses and "done" not in statuses  # shared scan untouched
    assert conn.closed  # connection closed in finally
    assert published  # error event emitted even for attached runs
    assert any(ev.kind.value == "error" or str(ev.kind) == "error" for ev in published)


@pytest.mark.asyncio
async def test_run_scan_render_failure_nonfatal_and_exit_test_uses_current_run(monkeypatch, capsys):
    import src.run_scan as rs

    monkeypatch.setenv("SCOPE_PROXY_URL", "http://proxy.local:8081")
    conn = _StrictConn()
    # Attached run reads (target, status) for the scan row (CRIT-04).
    conn.fetchrow_queue = [{"target": "http://t", "status": "recon"}]

    async def _fake_connect(_url):
        return conn

    statuses: list[str] = []

    async def _track_status(_c, _sid, st):
        statuses.append(st)

    # Historical confirmed row in scan from an EARLIER run, while THIS run only gets potential:
    hist = _sample_finding("confirmed").model_dump(mode="json")
    pot_finding = _sample_finding("potential")

    async def _fake_fetch_findings(_c, _sid):
        return [hist]

    async def _fake_emit(_c, _sid, _pb, _res, _out, _sink):
        return pot_finding

    class _FakeHarness:
        toolbox = rs.build_default_harness().toolbox

        async def run(self, *_a, **_k):
            from src.harness.core import HarnessResult
            return HarnessResult(playbook_id="bola-cross-tenant", mode="direct",
                                 blackboard={}, exchanges=[])

        def verify(self, *_a, **_k):
            from src.harness.oracles import OracleOutcome
            return OracleOutcome(OracleResult(oracle="multi-session-diff", verdict="inconclusive", detail="p"),
                                 evidence_index=0, location=Location(endpoint="/x"))

    class _Sink:
        def __init__(self, _url):
            pass

        async def aclose(self):
            pass

        async def publish(self, _ev):
            pass

    class _FakeClient:
        def __init__(self, *_a, **_k):
            pass

        async def aclose(self):
            pass

    monkeypatch.setattr(db, "connect", _fake_connect)
    monkeypatch.setattr(db, "set_scan_status", _track_status)
    monkeypatch.setattr(db, "fetch_findings", _fake_fetch_findings)
    monkeypatch.setattr(rs, "emit_finding", _fake_emit)
    monkeypatch.setattr(rs, "build_default_harness", lambda: _FakeHarness())
    monkeypatch.setattr(rs, "RedisEventSink", _Sink)
    monkeypatch.setattr(rs, "ScopedClient", _FakeClient)
    monkeypatch.setattr(rs, "write_html", lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("disk full")))

    rc = await rs.run("direct", "bola-cross-tenant", scan_id=_UID)
    out = capsys.readouterr().out
    assert rc == 0  # render failure never flips a persisted finding run to failed
    assert "SOFT-PASS (potential only)" in out  # NOT PASS from historical confirmed row
    assert "failed" not in statuses and "done" not in statuses  # attached run leaves shared status to orchestrator
