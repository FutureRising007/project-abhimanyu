"""Finding emitter tests (pure build_finding, no DB)."""
from __future__ import annotations

from rts_contracts import Location, OracleResult
from src.harness import Playbook, build_finding
from src.harness.core import HarnessResult
from src.harness.oracles import OracleOutcome
from src.httpc import Exchange


def _pb():
    return Playbook(id="bola-cross-tenant", squad="SaaSLogic",
                    owasp_ref="API1:2023-Broken Object Level Authorization",
                    surface_match={"trigger": "object_id_in_path"},
                    objective="x", direct_sequence=[{"tool": "establish_two_sessions"}],
                    verification_oracle={"type": "multi-session-diff"})


def _exchange():
    return Exchange(method="GET", url="http://localhost:3000/rest/basket/6",
                    status=200, request_headers={"Authorization": "Bearer abc"},
                    request_body=None, response_headers={}, response_body='{"data":{"id":6,"UserId":2}}')


def _result():
    return HarnessResult(playbook_id="bola-cross-tenant", mode="agent", blackboard={},
                         exchanges=[_exchange()], narrative="A read B's basket")


def test_pass_builds_confirmed_finding_with_evidence():
    out = OracleOutcome(OracleResult(oracle="multi-session-diff", verdict="pass", detail="cross read"),
                        evidence_index=0, location=Location(host="http://localhost:3000",
                                                            endpoint="GET /rest/basket/6"))
    f = build_finding("scan1", _pb(), _result(), out)
    assert f is not None
    assert f.confidence == "confirmed"
    assert f.type == "bola-cross-tenant" and f.squad == "SaaSLogic"
    assert "Bearer <redacted>" in f.evidence.request  # scheme kept, secret fully redacted
    assert "Bearer abc" not in f.evidence.request  # raw token prefix never leaks
    assert "UserId" in f.evidence.response
    assert f.oracle_result.verdict == "pass"


def test_inconclusive_builds_located_potential():
    # HIGH-01 sufficiency gate: a 'potential' must be located.
    out = OracleOutcome(OracleResult(oracle="multi-session-diff", verdict="inconclusive"),
                        evidence_index=0, location=Location(endpoint="GET /rest/basket/6"))
    f = build_finding("scan1", _pb(), _result(), out)
    assert f is not None and f.confidence == "potential"


def test_inconclusive_without_location_is_dropped():
    # A located-less 'potential' is dropped — never emit an unlocatable finding (HIGH-01).
    out = OracleOutcome(OracleResult(oracle="multi-session-diff", verdict="inconclusive"))
    assert build_finding("scan1", _pb(), _result(), out) is None


def test_confirmed_without_evidence_exchange_is_dropped():
    # A 'confirmed' with no valid proof exchange is dropped (HIGH-01 sufficiency gate).
    out = OracleOutcome(OracleResult(oracle="multi-session-diff", verdict="pass", detail="x"),
                        evidence_index=None, location=Location(endpoint="GET /rest/basket/6"))
    assert build_finding("scan1", _pb(), _result(), out) is None


def test_fail_builds_no_finding():
    out = OracleOutcome(OracleResult(oracle="multi-session-diff", verdict="fail"))
    assert build_finding("scan1", _pb(), _result(), out) is None


class _FakeConn:
    """Records just enough of asyncpg for emit_finding -> graphbridge -> db to run."""
    def __init__(self):
        self.executed: list[tuple] = []
        self._seq = 0

    def transaction(self):
        class _Txn:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False
        return _Txn()

    async def fetchval(self, sql, *args):
        if "kind='Host'" in sql:
            return "11111111-1111-1111-1111-111111111111"
        return None  # no CodeFile

    async def fetch(self, sql, *args):
        return []  # no existing Endpoint nodes -> a new one is created

    async def fetchrow(self, sql, *args):
        if "INSERT INTO nodes" in sql:
            self._seq += 1
            return {"id": f"00000000-0000-0000-0000-00000000000{self._seq}"}
        if "INSERT INTO edges" in sql:
            return {"id": "edge"}
        if "INSERT INTO findings" in sql:
            return {"id": args[0]}  # echo the finding's own id
        return None

    async def execute(self, sql, *args):
        self.executed.append((sql, args))


async def test_emit_finding_sets_chain_id_to_finding_node(monkeypatch):
    # HIGH-07 Step C: a persisted agent finding must have chain_id pointed at its Finding
    # graph node (the kill-chain tail), so the frontend can join the chain to the finding.
    from src.harness import emitter
    out = OracleOutcome(OracleResult(oracle="multi-session-diff", verdict="pass", detail="cross read"),
                        evidence_index=0, location=Location(host="http://localhost:3000",
                                                            endpoint="GET /rest/basket/6"))
    conn = _FakeConn()
    f = await emitter.emit_finding(conn, "scan1", _pb(), _result(), out)
    assert f is not None
    updates = [(sql, args) for sql, args in conn.executed if "UPDATE findings SET chain_id" in sql]
    assert len(updates) == 1, f"expected one chain_id update, got {conn.executed}"
    _, args = updates[0]
    # Endpoint node created first (seq 1), Finding node second (seq 2) == the chain tail.
    assert args[0] == "00000000-0000-0000-0000-000000000002"
    assert args[1] == f.id
