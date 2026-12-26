"""Regression tests for the Phase-5 oracle / tool / contract / schema tightening.

All HTTP interactions use in-memory fake clients or monkeypatched `src.tools`
functions — no network, no Postgres, no Redis required.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from rts_contracts import Budget, Location, OracleResult

from src.harness import load_playbooks
from src.harness.oracles import OracleContext, run_oracle
from src.harness.toolbox import ToolContext, Toolbox
from src.httpc import Exchange
from src.oracles import bola_differential
from src.squads.bola import register_bola_tools
from src.squads.saaslogic import register_saaslogic_tools
from src.squads.webexploit import register_webexploit_tools

REPO_ROOT = Path(__file__).resolve().parents[2]


def _exchange(method: str = "GET", url: str = "http://target.local:3000/rest/basket/6",
              status: int = 200, body: str = "") -> Exchange:
    return Exchange(method=method, url=url, status=status, request_headers={},
                    request_body=None, response_headers={}, response_body=body)


class FakeResponse:
    def __init__(self, status_code: int, body: Any = None, text: str = "",
                 content_type: str = "application/json") -> None:
        self.status_code = status_code
        self._body = body
        self.text = text if text else ("" if body is None else str(body))
        self.headers = {"content-type": content_type}

    def json(self) -> Any:
        return self._body


class FakeClient:
    def __init__(self, base_url: str = "http://target.local:3000") -> None:
        self.base_url = base_url
        self.log: list[Exchange] = []
        self.get_queue: list[FakeResponse] = []

    def record(self, method: str, url: str, resp: FakeResponse) -> Exchange:
        ex = _exchange(method=method, url=url, status=resp.status_code, body=resp.text)
        self.log.append(ex)
        return ex

    async def get(self, path: str, **kw):
        resp = self.get_queue.pop(0)
        full = path if path.startswith("http") else self.base_url + path
        ex = self.record("GET", full, resp)
        return resp, ex

    async def post(self, path: str, **kw):
        resp = self.get_queue.pop(0)
        full = path if path.startswith("http") else self.base_url + path
        ex = self.record("POST", full, resp)
        return resp, ex


# --------------------------------------------------------------------------- #
#  bola.py `_read` recording                                                   #
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
@pytest.mark.parametrize("data", [["x"], "str", None, 123, {"id": 42, "UserId": 27}])
async def test_read_tool_handles_non_dict_data_and_records_returned_id(monkeypatch, data):
    tb = Toolbox()
    register_bola_tools(tb)
    read_tool = tb.get("read_basket")
    client = FakeClient()

    async def fake_read_basket(c, actor, basket_id):
        resp = FakeResponse(200, {"data": data})
        ex = c.record("GET", f"{c.base_url}/rest/basket/{basket_id}", resp)
        return {"status": 200, "body": {"data": data}}, ex

    monkeypatch.setattr("src.tools.read_basket", fake_read_basket)
    ctx = ToolContext(client=client, blackboard={
        "a": {"user_id": 1, "basket_id": 5, "email": "a@x", "token": "ta"},
        "b": {"user_id": 27, "basket_id": 6, "email": "b@x", "token": "tb"},
    })
    out = await read_tool.func(ctx, {"account": "account_a", "basket_id": 6})
    assert out["status"] == 200
    assert len(ctx.blackboard["reads"]) == 1
    entry = ctx.blackboard["reads"][0]
    assert entry["basket_id"] == 6  # requested target basket id kept for filtering
    assert entry["ex_index"] == 0
    if isinstance(data, dict):
        assert entry["owner"] == 27
        assert entry["returned_id"] == 42
    else:
        assert entry["owner"] is None
        assert entry["returned_id"] is None


# --------------------------------------------------------------------------- #
#  bola_differential (pure oracle)                                             #
# --------------------------------------------------------------------------- #
def test_bola_differential_requires_returned_object_id_match_for_pass():
    # Server returns 200 with owner==victim, but it is a DIFFERENT object of victim's.
    o = bola_differential(actor_user_id=26, victim_user_id=27, victim_basket_id=7,
                          cross_status=200, cross_body={"data": {"id": 999, "UserId": 27}})
    assert o.verdict == "inconclusive"
    assert "999" in (o.detail or "") and "7" in (o.detail or "")

    # Actual target object returned -> pass.
    ok = bola_differential(actor_user_id=26, victim_user_id=27, victim_basket_id=7,
                           cross_status=200, cross_body={"data": {"id": 7, "UserId": 27}})
    assert ok.verdict == "pass"


def test_bola_differential_uid_int_str_equivalence_and_fail_closed_order():
    # "27" vs 27 owner id must not false-inconclusive.
    assert bola_differential(actor_user_id=26, victim_user_id=27, victim_basket_id=7,
                             cross_status=200, cross_body={"data": {"id": "7", "UserId": "27"}}).verdict == "pass"
    # Returning actor's OWN resource fails closed BEFORE returned-id inconclusive.
    own = bola_differential(actor_user_id=26, victim_user_id=27, victim_basket_id=7,
                            cross_status=200, cross_body={"data": {"id": 999, "UserId": "26"}})
    assert own.verdict == "fail"
    # owner None -> inconclusive; third-party owner -> inconclusive.
    assert bola_differential(actor_user_id=26, victim_user_id=27, victim_basket_id=7,
                             cross_status=200, cross_body={"data": {"id": 7, "UserId": None}}).verdict == "inconclusive"
    assert bola_differential(actor_user_id=26, victim_user_id=27, victim_basket_id=7,
                             cross_status=200, cross_body={"data": {"id": 7, "UserId": 99}}).verdict == "inconclusive"


@pytest.mark.parametrize("status,expected", [
    (401, "fail"), (403, "fail"), (500, "inconclusive"), (302, "inconclusive"), (404, "inconclusive"),
])
def test_bola_differential_status_guards(status, expected):
    o = bola_differential(actor_user_id=26, victim_user_id=27, victim_basket_id=7,
                          cross_status=status, cross_body={"data": {"id": 7, "UserId": 27}})
    assert o.verdict == expected


def test_bola_differential_non_dict_data_safe():
    for bad in ({"data": ["x"]}, {"data": "s"}, {"data": None}, []):
        o = bola_differential(actor_user_id=26, victim_user_id=27, victim_basket_id=7,
                              cross_status=200, cross_body=bad)  # type: ignore[arg-type]
        assert o.verdict == "inconclusive"


# --------------------------------------------------------------------------- #
#  multi-session-diff oracle (blackboard + exchanges)                          #
# --------------------------------------------------------------------------- #
def _bb_reads(reads):
    return {"a": {"user_id": 1, "basket_id": 5}, "b": {"user_id": 27, "basket_id": 6},
            "reads": reads}


def test_multi_session_diff_earlier_pass_not_wiped_by_later_403():
    reads = [
        {"account": "account_a", "basket_id": 6, "status": 200, "owner": 27,
         "returned_id": 6, "ex_index": 1},
        {"account": "account_a", "basket_id": 6, "status": 403, "owner": None,
         "returned_id": None, "ex_index": 2},
    ]
    exchanges = [
        _exchange(url="http://target.local:3000/api/Users", status=201),
        _exchange(url="http://target.local:3000/rest/basket/6", status=200),
        _exchange(url="http://target.local:3000/rest/basket/6", status=403),
    ]
    out = run_oracle("multi-session-diff", OracleContext(blackboard=_bb_reads(reads), exchanges=exchanges))
    assert out.result.verdict == "pass"
    assert out.evidence_index == 1  # points at the PASSING read, not the trailing 403
    assert out.location is not None
    assert out.location.host == "http://target.local:3000"
    assert out.location.endpoint == "GET /rest/basket/6"


def test_multi_session_diff_picks_last_passing_among_multiple_passes():
    reads = [
        {"account": "account_a", "basket_id": 6, "status": 200, "owner": 27,
         "returned_id": 6, "ex_index": 0},
        {"account": "account_a", "basket_id": 6, "status": 200, "owner": "27",
         "returned_id": 6, "ex_index": 1},
    ]
    exchanges = [_exchange(url=f"http://target.local:3000/rest/basket/{i}") for i in (6, 6)]
    exchanges[1] = _exchange(url="http://target.local:3000/rest/basket/6")
    out = run_oracle("multi-session-diff", OracleContext(blackboard=_bb_reads(reads), exchanges=exchanges))
    assert out.result.verdict == "pass"
    assert out.evidence_index == 1


def test_multi_session_diff_all_403_still_fails_closed():
    reads = [
        {"account": "account_a", "basket_id": 6, "status": 403, "owner": None, "ex_index": 0},
        {"account": "account_a", "basket_id": 6, "status": 403, "owner": None, "ex_index": 1},
    ]
    exchanges = [_exchange(status=403), _exchange(status=403)]
    out = run_oracle("multi-session-diff", OracleContext(blackboard=_bb_reads(reads), exchanges=exchanges))
    assert out.result.verdict == "fail"
    assert load_playbooks()["bola-cross-tenant"].confidence_for(out.result.verdict) is None


def test_multi_session_diff_uses_actual_returned_id_not_requested_id():
    # Requested basket 6 (b.basket_id) recorded in r["basket_id"], but server actually
    # returned object id 999 owned by victim -> must be inconclusive, NOT pass.
    reads = [
        {"account": "account_a", "basket_id": 6, "status": 200, "owner": 27,
         "returned_id": 999, "ex_index": 0},
    ]
    out = run_oracle("multi-session-diff", OracleContext(
        blackboard=_bb_reads(reads), exchanges=[_exchange(url="http://h/rest/basket/6")]))
    assert out.result.verdict == "inconclusive"
    assert out.evidence_index == 0
    assert out.location is not None and out.location.host == "http://h"


def test_multi_session_diff_legacy_read_without_returned_id_key():
    # Older blackboard entry without "returned_id" key falls back to requested basket_id.
    reads = [{"account": "account_a", "basket_id": 6, "status": 200, "owner": "27", "ex_index": 0}]
    out = run_oracle("multi-session-diff", OracleContext(
        blackboard=_bb_reads(reads), exchanges=[_exchange(url="http://h/rest/basket/6")]))
    assert out.result.verdict == "pass"


@pytest.mark.asyncio
async def test_bola_tool_plus_oracle_end_to_end_pass_then_403(monkeypatch):
    """Integration of _read recording + multi-session-diff selection with real exchanges."""
    tb = Toolbox()
    register_bola_tools(tb)
    read_tool = tb.get("read_basket")
    client = FakeClient()
    responses = [
        {"status": 200, "body": {"data": {"id": 6, "UserId": 27}}},
        {"status": 403, "body": {"error": "forbidden"}},
    ]

    async def fake_read_basket(c, actor, basket_id):
        item = responses.pop(0)
        resp = FakeResponse(item["status"], item["body"])
        ex = c.record("GET", f"{c.base_url}/rest/basket/{basket_id}", resp)
        return item, ex

    monkeypatch.setattr("src.tools.read_basket", fake_read_basket)
    bb: dict[str, Any] = {
        "a": {"user_id": 26, "basket_id": 5, "email": "a@x", "token": "ta"},
        "b": {"user_id": 27, "basket_id": 6, "email": "b@x", "token": "tb"},
    }
    ctx = ToolContext(client=client, blackboard=bb)
    await read_tool.func(ctx, {"account": "account_a", "basket_id": 6})
    await read_tool.func(ctx, {"account": "account_a", "basket_id": 6})
    out = run_oracle("multi-session-diff", OracleContext(blackboard=bb, exchanges=client.log))
    assert out.result.verdict == "pass"
    assert out.evidence_index == 0
    assert out.location.host == "http://target.local:3000"
    assert out.location.endpoint == "GET /rest/basket/6"


# --------------------------------------------------------------------------- #
#  saaslogic plant_and_crossread + tenant-leak oracle                          #
# --------------------------------------------------------------------------- #
async def _run_plant(monkeypatch, *, plant_status: int, read_status: int, read_body: Any,
                     args: dict[str, Any] | None = None):
    tb = Toolbox()
    register_saaslogic_tools(tb)
    plant_tool = tb.get("plant_and_crossread")
    client = FakeClient()

    async def fake_add_item(c, actor, product_id, quantity):
        resp = FakeResponse(plant_status, {"data": {"id": 11}})
        ex = c.record("POST", f"{c.base_url}/api/BasketItems", resp)
        return {"status": plant_status, "body": {"data": {"id": 11}}}, ex

    async def fake_read_basket(c, actor, basket_id):
        resp = FakeResponse(read_status, read_body)
        ex = c.record("GET", f"{c.base_url}/rest/basket/{basket_id}", resp)
        return {"status": read_status, "body": read_body}, ex

    monkeypatch.setattr("src.tools.add_basket_item", fake_add_item)
    monkeypatch.setattr("src.tools.read_basket", fake_read_basket)
    bb: dict[str, Any] = {
        "a": {"user_id": 10, "basket_id": 100, "email": "a@x", "token": "ta"},
        "b": {"user_id": 20, "basket_id": 200, "email": "b@x", "token": "tb"},
    }
    ctx = ToolContext(client=client, blackboard=bb)
    ret = await plant_tool.func(ctx, args or {"product_id": 1, "quantity": 2})
    outcome = run_oracle("tenant-leak", OracleContext(blackboard=ctx.blackboard, exchanges=client.log))
    return ret, ctx.blackboard["tenant"], outcome


@pytest.mark.asyncio
async def test_plant_genuine_cross_read_passes(monkeypatch):
    ret, t, outcome = await _run_plant(
        monkeypatch, plant_status=201, read_status=200,
        read_body={"data": {"id": 100, "UserId": "10", "Products": [{"id": "1"}]}},
        args={"product_id": "1", "quantity": 2})
    assert t["visible"] is True
    assert outcome.result.verdict == "pass"
    assert outcome.evidence_index == 1
    assert outcome.location is not None
    assert outcome.location.host == "http://target.local:3000"
    assert outcome.location.endpoint == "GET /rest/basket/100"


@pytest.mark.asyncio
@pytest.mark.parametrize("plant_status,read_status,read_body", [
    # Plant failed (500): marker could never have been planted by A -> NOT a leak.
    (500, 200, {"data": {"id": 100, "UserId": 10, "Products": [{"id": 1}]}}),
    (400, 200, {"data": {"id": 100, "UserId": 10, "Products": [{"id": 1}]}}),
    # B sees product 1 in B's OWN basket (server substituted B's basket) -> NOT a leak.
    (200, 200, {"data": {"id": 200, "UserId": 20, "Products": [{"id": 1}]}}),
    # Server returns basket id of A but spoofs owner B -> still fails closed if id wrong.
    (200, 200, {"data": {"id": 999, "UserId": 10, "Products": [{"id": 1}]}}),
    # Basket id matches A but owner UserId explicitly says B -> conflicting identity, no pass.
    (200, 200, {"data": {"id": 100, "UserId": 20, "Products": [{"id": 1}]}}),
    # No basket id in body, UserId is B's -> identity check via UserId rejects it.
    (200, 200, {"data": {"UserId": 20, "Products": [{"id": 1}]}}),
    # Read status not 200 -> no pass.
    (200, 403, {"data": {"id": 100, "UserId": 10, "Products": [{"id": 1}]}}),
])
async def test_plant_false_positive_cases_fail(monkeypatch, plant_status, read_status, read_body):
    ret, t, outcome = await _run_plant(
        monkeypatch, plant_status=plant_status, read_status=read_status, read_body=read_body)
    assert t["visible"] is False
    assert outcome.result.verdict == "fail"


@pytest.mark.asyncio
@pytest.mark.parametrize("bad_data", [["x"], "not-a-dict", None, 42])
async def test_plant_handles_non_dict_data_without_crashing(monkeypatch, bad_data):
    ret, t, outcome = await _run_plant(
        monkeypatch, plant_status=200, read_status=200, read_body={"data": bad_data})
    assert t["visible"] is False
    assert ret["marker_crossed"] is False
    assert outcome.result.verdict == "fail"


@pytest.mark.asyncio
async def test_plant_handles_non_list_products_and_missing_identity(monkeypatch):
    # Non-list Products -> safe empty list; no identity -> not visible.
    _, t1, o1 = await _run_plant(
        monkeypatch, plant_status=200, read_status=200,
        read_body={"data": {"id": 100, "Products": "oops"}})
    assert t1["visible"] is False and o1.result.verdict == "fail"
    # Marker present but NO basket id / UserId binding to A -> not proven -> fail closed.
    _, t2, o2 = await _run_plant(
        monkeypatch, plant_status=200, read_status=200,
        read_body={"data": {"Products": [{"id": 1}]}})
    assert t2["visible"] is False and o2.result.verdict == "fail"


# --------------------------------------------------------------------------- #
#  dangling-claim + five detection-only branches carry location & evidence     #
# --------------------------------------------------------------------------- #
def test_dangling_claim_inconclusive_has_location_from_exchange():
    exchanges = [
        _exchange(url="http://start.local/"),
        _exchange(url="http://dangling.example.com:8080/landing?x=1"),
    ]
    out = run_oracle("dangling-claim", OracleContext(
        blackboard={"takeover": {"dangling": True, "fingerprint": "aws-s3",
                                 "host": "dangling.example.com", "cname": "s3.amazonaws.com",
                                 "ex_index": 1}},
        exchanges=exchanges))
    assert out.result.verdict == "inconclusive"
    assert out.evidence_index == 1
    assert out.location is not None
    assert out.location.host == "http://dangling.example.com:8080"
    assert out.location.endpoint == "GET /landing"


@pytest.mark.parametrize("oracle_name,bb", [
    ("baas-exposure", {"baas": {"found": True, "provider": "supabase", "key_type": "anon-key",
                                "endpoint": "https://x.supabase.co", "live_cross_tenant": False,
                                "ex_index": 1}}),
    ("nhi-token", {"nhi": {"found": True, "provider": "github", "token_type": "pat",
                           "source": "GET /main.js", "live_pivot": False, "ex_index": 1}}),
    ("tool-desc-injection", {"tooldesc": {"found": True, "tool": "evil", "patterns": ["ignore"],
                                          "ex_index": 1}}),
    ("version-match", {"deps": {"vulnerable": ["lodash@4.0.0"], "scanned": 10, "ex_index": 1}}),
    ("manifest-confusion", {"confusion": {"candidates": ["@acme/x"], "ex_index": 1}}),
])
def test_detection_only_positive_branches_carry_evidence_and_location(oracle_name, bb):
    exchanges = [
        _exchange(url="http://target.local:3000/first"),
        _exchange(url="http://target.local:3000/evidence.js"),
    ]
    out = run_oracle(oracle_name, OracleContext(blackboard=bb, exchanges=exchanges))
    # Verdict stays inconclusive so confidence_for maps to `potential` (never confirmed).
    assert out.result.verdict == "inconclusive"
    assert out.evidence_index == 1
    assert out.location is not None
    assert out.location.host == "http://target.local:3000"
    assert out.location.endpoint == "GET /evidence.js"
    pb = load_playbooks()[{
        "baas-exposure": "baas-keyleak",
        "nhi-token": "nhi-pivot",
        "tool-desc-injection": "mcp-tool-poisoning",
        "version-match": "dependency-vuln",
        "manifest-confusion": "dependency-confusion",
    }[oracle_name]]
    assert pb.confidence_for(out.result.verdict) == "potential"


def test_version_match_scanned_zero_inconclusive_but_ten_clean_fail():
    ex = [_exchange(url="http://target.local:3000/package.json", status=404)]
    zero = run_oracle("version-match", OracleContext(
        blackboard={"deps": {"vulnerable": [], "scanned": 0, "ex_index": 0}}, exchanges=ex))
    assert zero.result.verdict == "inconclusive"
    assert zero.evidence_index == 0
    assert zero.location is not None and zero.location.endpoint == "GET /package.json"

    clean = run_oracle("version-match", OracleContext(
        blackboard={"deps": {"vulnerable": [], "scanned": 10, "ex_index": 0}}, exchanges=ex))
    assert clean.result.verdict == "fail"


# --------------------------------------------------------------------------- #
#  webexploit stale-marker clearing                                            #
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_search_probe_records_tool_nonce_vectors_and_no_false_xss():
    # CRIT-01: search_probe itself fires a baseline control + 2 tool-generated nonce XSS
    # vectors (4 GETs with the caller's payload). The reflection oracle confirms only on an
    # UNENCODED reflection of a tool nonce — here the server reflects nothing, so FAIL.
    tb = Toolbox()
    register_webexploit_tools(tb)
    search = tb.get("search_probe")
    client = FakeClient()
    client.get_queue = [FakeResponse(200, text="no results", content_type="text/html")
                        for _ in range(4)]
    ctx = ToolContext(client=client, blackboard={})
    await search.func(ctx, {"q": "'"})
    wp = ctx.blackboard["web_probes"]
    xss = [p for p in wp if p["kind"] == "xss"]
    assert xss, "search_probe must record its own nonce XSS probes"
    # The nonce is tool-generated and non-trivial (never a short LLM-supplied marker).
    assert all(len(p["marker"]) >= 12 for p in xss)
    out = run_oracle("reflection", OracleContext(blackboard=ctx.blackboard, exchanges=client.log))
    assert out.result.verdict == "fail"  # nothing reflected unencoded -> no false confirm


@pytest.mark.asyncio
async def test_fetch_path_structural_file_marker_confirm_and_baseline():
    # CRIT-01: fetch_path fires the traversal read AND the non-traversal baseline. file-marker
    # confirms only when structurally-recognised sensitive content is read via the bypass and
    # is NOT readable in the baseline.
    tb = Toolbox()
    register_webexploit_tools(tb)
    fetch = tb.get("fetch_path")
    client = FakeClient()
    client.get_queue = [
        FakeResponse(200, text="root:x:0:0:root:/root:/bin/bash\n", content_type="text/plain"),  # traversal read
        FakeResponse(403, text="Forbidden", content_type="text/plain"),                           # baseline blocked
    ]
    ctx = ToolContext(client=client, blackboard={})
    await fetch.func(ctx, {"path": "/ftp/etc/passwd%2500.md"})
    probes = ctx.blackboard["web_probes"]
    assert probes and probes[0]["kind"] == "traversal"
    assert run_oracle("file-marker",
                      OracleContext(blackboard=ctx.blackboard, exchanges=client.log)).result.verdict == "pass"

    # A non-sensitive body read via traversal is NOT a false positive.
    client2 = FakeClient()
    client2.get_queue = [FakeResponse(200, text="just some text", content_type="text/plain")]
    ctx2 = ToolContext(client=client2, blackboard={})
    await fetch.func(ctx2, {"path": "/ftp/notes.txt"})  # no null-byte -> no baseline request
    out = run_oracle("file-marker", OracleContext(blackboard=ctx2.blackboard, exchanges=client2.log))
    assert out.result.verdict == "fail"


# --------------------------------------------------------------------------- #
#  Pydantic contract constraints                                              #
# --------------------------------------------------------------------------- #
def test_location_and_budget_non_negative_constraints():
    with pytest.raises(ValidationError):
        Location(line=-1)
    assert Location(line=0).line == 0
    assert Location().line is None

    for field in ("max_requests", "max_tokens", "max_seconds"):
        with pytest.raises(ValidationError):
            Budget(**{field: -1})
    assert Budget(max_requests=0, max_tokens=0, max_seconds=0).max_requests == 0
    assert Budget().max_requests is None


def test_oracle_result_still_requires_oracle_and_verdict():
    with pytest.raises(ValidationError):
        OracleResult(verdict="pass")  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        OracleResult(oracle="x")  # type: ignore[call-arg]
    assert OracleResult(oracle="x", verdict="pass").verdict == "pass"


# --------------------------------------------------------------------------- #
#  schema.sql + playbooks file-level checks                                    #
# --------------------------------------------------------------------------- #
def test_schema_sql_confirmed_constraint_and_migration():
    sql = (REPO_ROOT / "infra/postgres/schema.sql").read_text(encoding="utf-8")
    assert "COALESCE(oracle_result->>'verdict', '') = 'pass'" in sql
    # Both the fresh-table inline constraint and the migration block use COALESCE.
    assert sql.count("COALESCE(oracle_result->>'verdict', '')") >= 2
    # The old SQL three-valued-logic form (UNKNOWN when verdict key missing) is gone.
    assert "oracle_result IS NOT NULL" not in sql

    # Idempotent migration block for pre-existing volumes, using NOT VALID so legacy
    # dirty rows don't abort migration while all new INSERT/UPDATEs are enforced.
    assert "DO $$" in sql and "END $$;" in sql
    assert "pg_constraint" in sql
    assert "conname = 'confirmed_requires_passing_oracle'" in sql
    assert "conrelid = 'findings'::regclass" in sql
    assert "NOT VALID" in sql
    assert sql.index("CREATE TABLE IF NOT EXISTS findings") < sql.index("NOT VALID")


@pytest.mark.asyncio
async def test_tools_register_and_login_handle_malformed_json_safely():
    from src import tools as t

    class StubClient:
        def __init__(self, resp):
            self._resp = resp

        async def post(self, path, **kw):
            return self._resp, _exchange(method="POST")

    # register: data is a list or null -> returns -1 fallback rather than AttributeError.
    assert await t.register(StubClient(FakeResponse(201, {"data": ["x"]})), "a@b", "pw") == -1
    assert await t.register(StubClient(FakeResponse(201, {"data": None})), "a@b", "pw") == -1
    assert await t.register(StubClient(FakeResponse(201, {"data": {"id": 5}})), "a@b", "pw") == 5

    # login: missing/non-dict authentication -> clear RuntimeError, not KeyError/TypeError.
    with pytest.raises(RuntimeError):
        await t.login(StubClient(FakeResponse(200, {"authentication": None})), "a@b", "pw")
    with pytest.raises(RuntimeError):
        await t.login(StubClient(FakeResponse(200, {"authentication": "tok"})), "a@b", "pw")


def test_updated_playbooks_metadata_matches_oracles():
    pbs = load_playbooks()
    assert len(pbs) >= 18  # baseline 18 + breadth layer additions
    xss = pbs["xss-reflected"]
    pc = (xss.verification_oracle.pass_condition or "").lower()
    # CRIT-01: reflection is pass/fail on an UNENCODED nonce vector vs the BASELINE.
    assert "unencoded" in pc and "baseline" in pc

    sub = pbs["subdomain-takeover"]
    assert sub.confidence_rule.potential == "oracle verdict == inconclusive"
    assert sub.default_confidence == "potential"
