"""DB read-back contract, bounded telemetry, and a robust canary."""
from __future__ import annotations

import json
import urllib.request
from datetime import datetime, timezone

import pytest

from rts_contracts import Finding
from src import db
from src.harness.canary import Canary
from src.harness.events import RedisEventSink, make_event


# --------------------------------------------------------------------------- #
#  db.fetch_findings — rows must validate as Finding (scan_id was missing)     #
# --------------------------------------------------------------------------- #
class _FakeConn:
    def __init__(self, rows):
        self._rows = rows

    async def fetch(self, _q, *_a):
        return self._rows


@pytest.mark.asyncio
async def test_fetch_findings_includes_scan_id_and_validates():
    rows = [{
        "id": "11111111-1111-1111-1111-111111111111",
        "scan_id": "22222222-2222-2222-2222-222222222222",
        "type": "xss-reflected", "squad": "WebExploit", "confidence": "potential",
        "location": json.dumps({"host": "http://t", "endpoint": "/q"}),
        "evidence": json.dumps({"notes": "n"}),
        "oracle_result": None, "chain_id": None, "owasp_ref": "A03",
        "created_at": datetime.now(timezone.utc),
    }]
    out = await db.fetch_findings(_FakeConn(rows), "22222222-2222-2222-2222-222222222222")
    assert out[0]["scan_id"] == "22222222-2222-2222-2222-222222222222"
    # The whole point: this used to raise ValidationError (scan_id required).
    f = Finding.model_validate(out[0])
    assert f.scan_id == "22222222-2222-2222-2222-222222222222"
    assert f.location.endpoint == "/q"


class _RecConn:
    """Records fetchrow/execute calls; fetchrow returns a canned run id."""
    def __init__(self, run_id="33333333-3333-3333-3333-333333333333"):
        self.run_id = run_id
        self.fetchrow_calls = []
        self.execute_calls = []

    async def fetchrow(self, q, *a):
        self.fetchrow_calls.append((q, a))
        return {"id": self.run_id}

    async def execute(self, q, *a):
        self.execute_calls.append((q, a))


@pytest.mark.asyncio
async def test_start_playbook_run_inserts_started_and_returns_id():
    conn = _RecConn()
    rid = await db.start_playbook_run(conn, "scan-1", "bola-cross-tenant", "SaaSLogic", "direct")
    assert rid == conn.run_id
    q, args = conn.fetchrow_calls[0]
    assert "INSERT INTO playbook_runs" in q and "'started'" in q
    # (scan_id, playbook_id, squad, mode)
    assert args == ("scan-1", "bola-cross-tenant", "SaaSLogic", "direct")


@pytest.mark.asyncio
async def test_finish_playbook_run_records_outcome_and_finished_at():
    conn = _RecConn()
    await db.finish_playbook_run(conn, "run-9", "completed",
                                 oracle_verdict="fail", finding_id=None, detail="")
    q, args = conn.execute_calls[0]
    assert "UPDATE playbook_runs" in q and "finished_at=now()" in q
    # (run_id, status, oracle_verdict, finding_id, detail)
    assert args == ("run-9", "completed", "fail", None, "")


@pytest.mark.asyncio
async def test_finish_playbook_run_passes_finding_id_when_present():
    conn = _RecConn()
    await db.finish_playbook_run(conn, "run-9", "budget_stopped",
                                 oracle_verdict=None, finding_id="f-7", detail="budget_exceeded")
    _q, args = conn.execute_calls[0]
    assert args == ("run-9", "budget_stopped", None, "f-7", "budget_exceeded")


def test_json_rejects_nan():
    # NaN/Inf are not valid JSON and Postgres jsonb rejects them — fail at the source.
    with pytest.raises(ValueError):
        db._json({"x": float("nan")})
    assert db._json({"ok": 1}) == '{"ok": 1}'


# --------------------------------------------------------------------------- #
#  RedisEventSink — XADD must cap the stream                                   #
# --------------------------------------------------------------------------- #
class _FakeRedis:
    """Strict redis-py XADD double (LOW-05 #1): rejects non-scalar field values with
    redis.exceptions.DataError like real redis-py, checks maxlen on events streams,
    and supports an injectable failure mode to prove publish() never raises."""
    def __init__(self, raise_on_xadd: bool = False):
        self.calls = []
        self.raise_on_xadd = raise_on_xadd

    async def xadd(self, stream, fields, **kw):
        import redis as _redis
        if self.raise_on_xadd:
            raise _redis.exceptions.ConnectionError("injected Redis outage")
        for k, v in fields.items():
            if not isinstance(k, (str, bytes, int, float)) or not isinstance(v, (str, bytes, int, float)):
                raise _redis.exceptions.DataError(f"Invalid input type for XADD field {k!r}")
        if stream.startswith("events:scan:") and not kw.get("maxlen"):
            raise AssertionError("events stream XADD must pass maxlen cap")
        self.calls.append({"stream": stream, "fields": fields, **kw})
        return b"1-1"


@pytest.mark.asyncio
async def test_event_sink_caps_stream_length():
    sink = RedisEventSink.__new__(RedisEventSink)
    fake = _FakeRedis()
    sink._r = fake
    await sink.publish(make_event("probe", "agent:x", {"tool": "t"}, scan_id="s1"))
    assert fake.calls and fake.calls[0]["maxlen"] == RedisEventSink.MAXLEN
    assert fake.calls[0]["approximate"] is True
    # Strict double really enforces flat scalar XADD values and maxlen:
    with pytest.raises(Exception):
        await fake.xadd("events:scan:s1", {"bad": {"nested": 1}}, maxlen=10)
    with pytest.raises(AssertionError):
        await fake.xadd("events:scan:s1", {"ok": "1"})


@pytest.mark.asyncio
async def test_event_sink_swallows_xadd_outage_and_counts_drop():
    sink = RedisEventSink.__new__(RedisEventSink)
    sink._r = _FakeRedis(raise_on_xadd=True)
    # Must NEVER raise into the harness even when Redis is down — increments _dropped.
    await sink.publish(make_event("status", "agent:x", {"phase": "p"}, scan_id="s1"))
    assert sink._dropped == 1


# --------------------------------------------------------------------------- #
#  Canary — reachability, encoding, and crash-free lifecycle                   #
# --------------------------------------------------------------------------- #
def test_canary_empty_marker_never_matches():
    c = Canary()
    assert c.received("") is False  # m missing used to append "" and match


def test_canary_callback_url_encodes_marker():
    c = Canary()
    url = c.callback_url("a b/c?d")
    assert " " not in url and "a%20b%2Fc%3Fd" in url


def test_canary_stop_before_start_is_safe():
    c = Canary()
    c.stop()  # must not deadlock on a serve_forever that never ran
    c.stop()  # double-stop also safe


def test_canary_round_trip_records_structured_hit():
    with Canary() as c:
        with urllib.request.urlopen(c.callback_url("m-xyz"), timeout=3) as r:
            assert r.read() == b"ok"
        assert c.received("m-xyz")
        assert c.records and c.records[-1]["marker"] == "m-xyz"
        assert "ts" in c.records[-1]


def test_canary_advertise_host_overrides_bind_host():
    c = Canary(host="127.0.0.1", advertise_host="rts-agents")
    assert c.base_url.startswith("http://rts-agents:")
    c.stop()


# --------------------------------------------------------------------------- #
#  LOW-05 #1 strict asyncpg double + transaction rollback on bridge failure    #
# --------------------------------------------------------------------------- #
class _StrictFakeConn:
    """Asyncpg double that enforces INSERT column/placeholder/arg arity, $N::uuid
    parameter UUID validity, and transaction() commit/rollback semantics (LOW-05 #1)."""
    def __init__(self):
        self.committed: list[tuple[str, tuple]] = []
        self.rolled_back: list[tuple[str, tuple]] = []
        self._stack: list[list] = []

    def _sink_list(self) -> list:
        return self._stack[-1] if self._stack else self.committed

    def _record(self, sql: str, args: tuple) -> None:
        import re
        import uuid as _uuid
        s = sql.lstrip()
        if s.startswith("INSERT INTO"):
            m = re.search(r"INSERT\s+INTO\s+\w+\s*\(([^)]*)\)", s, re.S | re.I)
            assert m, f"INSERT without explicit column list: {sql}"
            cols = [c.strip() for c in m.group(1).split(",") if c.strip()]
            placeholders = {int(x) for x in re.findall(r"\$(\d+)", s)}
            # Placeholders must be exactly $1..$len(args) (SQL literals like 'recon' in the
            # VALUES list legitimately take a column slot without consuming an arg).
            if placeholders:
                assert sorted(placeholders) == list(range(1, len(args) + 1)), (sql, placeholders, len(args))
            assert len(cols) >= len(args), f"cols {len(cols)} < args {len(args)} in {sql}"
        for m in re.finditer(r"\$(\d+)::uuid", sql):
            idx = int(m.group(1)) - 1
            if args[idx] is not None:
                try:
                    _uuid.UUID(str(args[idx]))
                except Exception as e:
                    raise AssertionError(f"param ${idx + 1} not a valid UUID: {args[idx]!r}") from e
        self._sink_list().append((sql, args))

    def transaction(self):
        conn = self

        class _Tx:
            async def __aenter__(self):
                conn._stack.append([])
                return self

            async def __aexit__(self, exc_type, _exc, _tb):
                buf = conn._stack.pop()
                if exc_type is None:
                    conn._sink_list().extend(buf)
                else:
                    conn.rolled_back.extend(buf)
                return False  # never suppress exception

        return _Tx()

    async def execute(self, sql, *args):
        self._record(sql, args)
        return "OK"

    async def fetchrow(self, sql, *args):
        self._record(sql, args)
        return {"id": args[0] if args else "11111111-1111-4111-8111-111111111111"}

    async def fetch(self, sql, *args):
        return []


@pytest.mark.asyncio
async def test_db_writes_and_emit_finding_atomic_bridge_rollback(monkeypatch):
    from src.harness import emitter
    from src.harness.core import HarnessResult
    from src.harness.models import Playbook
    from src.harness.oracles import OracleOutcome
    from src.httpc import Exchange

    conn = _StrictFakeConn()
    sid = "22222222-2222-4222-8222-222222222222"
    new_scan = await db.create_scan(conn, "http://t:3000")
    assert new_scan
    await db.set_scan_status(conn, sid, "attacking")

    # Simulate mid-bridge failure AFTER partial node INSERT inside the bridge transaction:
    # transaction must roll back partial graph work while the committed findings row survives.
    async def _boom_bridge(c, _sid, f):
        await c.execute(
            "INSERT INTO nodes (scan_id, kind, value, attrs) VALUES ($1,$2,$3,$4::jsonb) RETURNING id",
            sid, "Finding", f.type, "{}")
        raise RuntimeError("simulated mid-bridge SQL error")

    monkeypatch.setattr("src.harness.graphbridge.bridge_finding", _boom_bridge)
    pb = Playbook(id="bola-cross-tenant", squad="SaaSLogic",
                  surface_match={"trigger": "object_id_in_path"}, objective="x",
                  direct_sequence=[{"tool": "establish_two_sessions"}],
                  verification_oracle={"type": "multi-session-diff"})
    from rts_contracts import Location as _Loc, OracleResult
    ex = Exchange(method="GET", url="http://t:3000/rest/basket/2", status=200,
                  request_headers={}, request_body=None, response_headers={}, response_body="{}")
    res = HarnessResult(playbook_id=pb.id, mode="direct", blackboard={}, exchanges=[ex])
    out = OracleOutcome(OracleResult(oracle="multi-session-diff", verdict="pass", detail="d"),
                        evidence_index=0, location=_Loc(host="http://t:3000", endpoint="GET /rest/basket/2"))

    f = await emitter.emit_finding(conn, sid, pb, res, out)
    assert f is not None, "bridge failure must never fail a proven finding"
    committed_sql = [s for s, _ in conn.committed]
    rolled_sql = [s for s, _ in conn.rolled_back]
    assert any("INSERT INTO findings" in s for s in committed_sql)
    assert not any("UPDATE findings SET chain_id" in s for s in committed_sql)
    assert any("INSERT INTO nodes" in s for s in rolled_sql)
    assert not any("INSERT INTO nodes" in s for s in committed_sql)


# --------------------------------------------------------------------------- #
#  LOW-06 #1 / LOW-05 #3 canary bind, path scoping, conn_timeout, LAN reach    #
# --------------------------------------------------------------------------- #
def test_canary_auto_wildcard_bind_when_advertise_env_configured(monkeypatch):
    for k in ("RTS_CANARY_BIND", "RTS_CANARY_BIND_HOST", "RTS_CANARY_ADVERTISE_HOST"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("RTS_CANARY_HOST", "agents-canary")
    c = Canary()
    try:
        assert c._srv.server_address[0] == "0.0.0.0"
        assert c.base_url.startswith("http://agents-canary:")
        assert c._advertise == "agents-canary"  # never advertise 0.0.0.0 wildcard
    finally:
        c.stop()


def test_canary_only_records_c_path_and_stop_is_fast_with_large_conn_timeout():
    import time
    c = Canary(conn_timeout=30.0).start()
    with urllib.request.urlopen(c.base_url + "/not-c?m=nope", timeout=3) as r:
        assert r.status == 200
    assert not c.received("nope") and c.records == []
    with urllib.request.urlopen(c.callback_url("yes-1"), timeout=3) as r:
        assert r.read() == b"ok"
    assert c.received("yes-1") and not c.received("")
    t0 = time.monotonic()
    c.stop()
    # stop() must never block for conn_timeout (30s): serve_forever poll interval stays short.
    assert time.monotonic() - t0 < 2.5
    c.stop()  # idempotent after started+stopped


def test_canary_conn_timeout_applies_to_client_socket_reads():
    import socket
    import time
    with Canary(conn_timeout=0.25) as c:
        s = socket.create_connection(("127.0.0.1", c.port), timeout=3)
        try:
            s.sendall(b"GET /c?m=slow HTTP/1.1\r\nHost: localhost\r\n")  # incomplete headers
            t0 = time.monotonic()
            try:
                s.recv(128)
            except OSError:
                pass  # server closed (or reset) timed-out connection — expected
            elapsed = time.monotonic() - t0
            assert elapsed < 2.5, f"conn_timeout not applied to socket read ({elapsed:.2f}s)"
            assert not c.received("slow")
        finally:
            s.close()


def test_canary_bound_wildcard_reachable_via_non_loopback_ip():
    import socket
    ips = sorted({ai[4][0] for ai in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
                  if ai[4][0] and not ai[4][0].startswith("127.")})
    if not ips:
        pytest.skip("host has no non-loopback IPv4 interface")
    # ProxyHandler({}) bypasses any ambient HTTP_PROXY so the LAN callback goes direct.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with Canary(host="0.0.0.0", advertise_host="127.0.0.1") as c:
        assert c._srv.server_address[0] == "0.0.0.0"
        ok_ip = None
        for ip in ips:
            try:
                with opener.open(f"http://{ip}:{c.port}/c?m=lan-cb", timeout=2) as r:
                    if r.status == 200:
                        ok_ip = ip
                        break
            except OSError:
                continue
        assert ok_ip is not None, f"none of non-loopback IPs {ips} reached 0.0.0.0 listener"
        assert c.received("lan-cb")
