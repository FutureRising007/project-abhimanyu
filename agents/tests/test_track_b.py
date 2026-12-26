"""Track B (open-ended exploitation agent) — B1 plumbing tests.

Offline only: HTTP runs through real `ScopedClient` over `httpx.MockTransport`; no network,
no LLM. Covers the generic primitives (src/squads/exploit.py), the oracle battery
(src/harness/battery.py), multi-finding emission (src/harness/emitter.py) and the open-ended
`Playbook` mode (src/harness/models.py). The core/run_scan wiring + the agent loop are B0-gated
and intentionally NOT exercised here (see docs/TRACK_B_OPEN_ENDED_EXPLOITATION.md).
"""
from __future__ import annotations

import httpx
import pytest
from rts_contracts import OracleResult

from src.harness.battery import DEFAULT_BATTERY, verify_all
from src.harness.core import HarnessResult
from src.harness.emitter import build_findings, oracle_finding_type
from src.harness.models import Playbook
from src.harness.oracles import OracleContext, OracleOutcome
from src.httpc import Exchange, ScopedClient
from src.harness.toolbox import ToolContext
from src.squads import exploit

SCAN_ID = "20202020-2020-4202-8202-202020202020"
_NONCE = "deadbeefdeadbeef"  # 16 hex chars (reflection requires >= 12)


def _ex(url: str = "http://lab.local/x", status: int = 200, body: str = "") -> Exchange:
    return Exchange(method="GET", url=url, status=status, request_headers={},
                    request_body=None, response_headers={}, response_body=body)


def _open_pb() -> Playbook:
    return Playbook(id="exploit-open", squad="WebExploit", surface_match={"trigger": "host"},
                    objective="probe the surface", open_ended=True, verification_oracles=["*"])


# --------------------------------------------------------------------------- #
#  blackboards that make specific oracles pass (real oracle code, crafted bb)   #
# --------------------------------------------------------------------------- #
def _sqli_bb():
    return {"web_probes": [{"kind": "sqli", "payload": "'", "status": 500, "ex_index": 0,
                            "path": "/api/x",
                            "body": 'SQLITE_ERROR: unrecognized token near "\'"'}]}


def _xss_bb():
    payload = f'"><img src=x onerror=alert("{_NONCE}")>'
    return {"web_probes": [{"kind": "xss", "payload": payload, "marker": _NONCE, "status": 200,
                            "ex_index": 1, "path": "/?q=", "baseline_body": "clean",
                            "baseline_status": 200, "body": f"<html>{payload}</html>"}]}


# --------------------------------------------------------------------------- #
#  battery: verify_all                                                          #
# --------------------------------------------------------------------------- #
def test_verify_all_returns_each_passing_oracle_confirmed_first():
    bb = {**_sqli_bb(), **{k: v for k, v in _xss_bb().items()}}
    # merge the two web_probes lists (both oracles read web_probes)
    bb["web_probes"] = _sqli_bb()["web_probes"] + _xss_bb()["web_probes"]
    ex = [_ex(status=500, body="err"), _ex(status=200, body="html")]
    outs = verify_all(OracleContext(bb, ex))
    names = [o.result.oracle for o in outs]
    assert "error-signature" in names and "reflection" in names
    assert all(o.result.verdict == "pass" for o in outs)
    # confirmed (pass) first — both pass here, so just assert no inconclusive sneaks ahead
    assert outs[0].result.verdict == "pass"


def test_verify_all_cross_attribution_guard():
    # ONLY an XSS probe is present: reflection must pass, and NO other oracle (incl.
    # error-signature, which also scans web_probes) may fire on the XSS evidence.
    bb = _xss_bb()
    ex = [_ex(), _ex(status=200, body="html")]
    outs = verify_all(OracleContext(bb, ex))
    names = {o.result.oracle for o in outs}
    assert names == {"reflection"}, names


def test_verify_all_skips_unknown_oracle_ids():
    outs = verify_all(OracleContext({}, []), oracle_ids=["definitely-not-real", "reflection"])
    assert outs == []  # reflection has no evidence -> fail; unknown id silently skipped


def test_default_battery_ids_are_all_registered():
    from src.harness.oracles import ORACLES
    assert set(DEFAULT_BATTERY).issubset(set(ORACLES))


# --------------------------------------------------------------------------- #
#  multi-finding emission                                                       #
# --------------------------------------------------------------------------- #
def test_build_findings_types_each_from_its_oracle():
    bb = dict(_sqli_bb())
    bb["web_probes"] = _sqli_bb()["web_probes"] + _xss_bb()["web_probes"]
    ex = [_ex(status=500, body="err"), _ex(status=200, body="html")]
    outs = verify_all(OracleContext(bb, ex))
    res = HarnessResult("exploit-open", "agent", bb, ex)
    findings = build_findings(SCAN_ID, _open_pb(), res, outs)
    types = {f.type for f in findings}
    assert "sqli-error-based" in types and "xss-reflected" in types
    assert all(f.confidence == "confirmed" and f.oracle_result.verdict == "pass" for f in findings)
    # discovery-only: no remediation/fix field ever
    assert all("remediation" not in f.model_dump() and "fix" not in f.model_dump() for f in findings)


def test_build_findings_dedups_same_type_and_location():
    bb = _sqli_bb()
    ex = [_ex(status=500, body="err")]
    outs = verify_all(OracleContext(bb, ex))
    assert len(outs) == 1
    res = HarnessResult("exploit-open", "agent", bb, ex)
    findings = build_findings(SCAN_ID, _open_pb(), res, outs + outs)  # same outcome twice
    assert len(findings) == 1


def test_build_findings_zero_fp_gate_drops_unproven_pass():
    # A 'pass' with no evidence exchange and no location must NOT become a confirmed finding.
    oc = OracleOutcome(OracleResult(oracle="reflection", verdict="pass", detail="x"))
    res = HarnessResult("exploit-open", "agent", {}, [])
    assert build_findings(SCAN_ID, _open_pb(), res, [oc]) == []


def test_oracle_finding_type_maps_and_passes_through():
    assert oracle_finding_type("reflection") == "xss-reflected"
    assert oracle_finding_type("some-new-oracle") == "some-new-oracle"


# --------------------------------------------------------------------------- #
#  primitives end-to-end over MockTransport (real ScopedClient, no LLM)         #
# --------------------------------------------------------------------------- #
def _reflect_handler(request: httpx.Request) -> httpx.Response:
    q = request.url.params.get("q", "")
    return httpx.Response(200, html=f"<html><body>{q}</body></html>")


def _sqli_handler(request: httpx.Request) -> httpx.Response:
    q = request.url.params.get("q", "")
    if "'" in q:
        return httpx.Response(500, text='SQLITE_ERROR: unrecognized token near "\'"')
    return httpx.Response(200, text="ok")


@pytest.mark.asyncio
async def test_inject_xss_records_probe_and_reflection_confirms():
    client = ScopedClient("http://lab.local", allow_direct=True,
                          transport=httpx.MockTransport(_reflect_handler))
    try:
        ctx = ToolContext(client=client, blackboard={})
        out = await exploit.inject(ctx, {"kind": "xss", "route": "/", "where": "query", "name": "q"})
        assert out["reflected_verbatim"] is True
        probes = ctx.blackboard["web_probes"]
        assert probes and probes[-1]["kind"] == "xss" and len(probes[-1]["marker"]) >= 12
        outs = verify_all(OracleContext(ctx.blackboard, client.log))
        assert any(o.result.oracle == "reflection" and o.result.verdict == "pass" for o in outs)
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_inject_sqli_records_probe_and_error_signature_confirms():
    client = ScopedClient("http://lab.local", allow_direct=True,
                          transport=httpx.MockTransport(_sqli_handler))
    try:
        ctx = ToolContext(client=client, blackboard={})
        await exploit.inject(ctx, {"kind": "sqli", "route": "/search", "where": "query", "name": "q"})
        outs = verify_all(OracleContext(ctx.blackboard, client.log))
        assert any(o.result.oracle == "error-signature" and o.result.verdict == "pass" for o in outs)
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_inject_stays_in_scope():
    from src.httpc import OffScopeURLError
    client = ScopedClient("http://lab.local", allow_direct=True,
                          transport=httpx.MockTransport(_reflect_handler))
    try:
        ctx = ToolContext(client=client, blackboard={})
        with pytest.raises(OffScopeURLError):
            await exploit.inject(ctx, {"kind": "generic", "route": "http://evil.example/x",
                                       "where": "query", "name": "q"})
    finally:
        await client.aclose()


# --------------------------------------------------------------------------- #
#  open-ended Playbook mode — and the normal mode stays strict                  #
# --------------------------------------------------------------------------- #
def test_open_ended_playbook_validates_without_sequence_or_single_oracle():
    pb = _open_pb()
    assert pb.open_ended and pb.direct_sequence == [] and pb.verification_oracle is None


def test_normal_playbook_still_requires_direct_sequence():
    with pytest.raises(Exception):
        Playbook(id="x", squad="WebExploit", surface_match={"trigger": "host"},
                 objective="o", verification_oracle={"type": "reflection"})  # no direct_sequence


def test_open_ended_requires_a_battery():
    with pytest.raises(Exception):
        Playbook(id="x", squad="WebExploit", surface_match={"trigger": "host"},
                 objective="o", open_ended=True)  # no verification_oracles


def test_open_ended_rejects_unknown_oracle():
    with pytest.raises(Exception):
        Playbook(id="x", squad="WebExploit", surface_match={"trigger": "host"},
                 objective="o", open_ended=True, verification_oracles=["nope-not-an-oracle"])


def test_star_battery_is_accepted():
    pb = Playbook(id="x", squad="WebExploit", surface_match={"trigger": "host"},
                  objective="o", open_ended=True, verification_oracles=["*"])
    assert pb.verification_oracles == ["*"]


# --------------------------------------------------------------------------- #
#  forge_token primitive -> forged-token-accept oracle                          #
# --------------------------------------------------------------------------- #
def _jwt_handler(request: httpx.Request) -> httpx.Response:
    if request.headers.get("authorization", "").startswith("Bearer "):
        return httpx.Response(200, json={"data": {"role": "admin", "email": "a@b.c"}})
    return httpx.Response(401, json={"error": "unauthorized"})


@pytest.mark.asyncio
async def test_forge_token_records_forged_and_oracle_confirms():
    client = ScopedClient("http://lab.local", allow_direct=True,
                          transport=httpx.MockTransport(_jwt_handler))
    try:
        ctx = ToolContext(client=client, blackboard={})
        out = await exploit.forge_token(ctx, {"endpoint": "/api/me"})
        assert out["body_authenticated"] is True and out["baseline_status"] == 401
        outs = verify_all(OracleContext(ctx.blackboard, client.log))
        assert any(o.result.oracle == "forged-token-accept" and o.result.verdict == "pass" for o in outs)
    finally:
        await client.aclose()


# --------------------------------------------------------------------------- #
#  end-to-end: agent loop (fake LLM) -> primitives -> battery -> findings       #
# --------------------------------------------------------------------------- #
from src.llm import AssistantTurn, ToolCall  # noqa: E402
from src.harness import build_default_harness, get_playbook  # noqa: E402
from src.squads import build_default_toolbox  # noqa: E402


class _FakeLLM:
    def __init__(self, script):
        self.script, self.i = script, 0

    def start(self, system, tools, *a):  # noqa: D401
        self.started = (system, tools)

    def send_user(self, text):
        return self._next()

    def send_tool_results(self, results):
        return self._next()

    def _next(self):
        t = self.script[self.i]
        self.i += 1
        return t


def test_exploit_tools_registered_in_default_toolbox():
    names = set(build_default_toolbox().names())
    assert {"inject", "fetch", "forge_token"}.issubset(names)


def test_exploit_open_playbook_loads_and_is_open_ended():
    pb = get_playbook("exploit-open")
    assert pb.open_ended and pb.verification_oracles == ["*"]
    assert {"inject", "fetch", "forge_token"}.issubset(set(pb.tools))
    assert pb.direct_sequence == [] and pb.verification_oracle is None


@pytest.mark.asyncio
async def test_open_ended_end_to_end_via_fake_llm_emits_confirmed_xss():
    pb = Playbook(id="exploit-open", squad="WebExploit", surface_match={"trigger": "host"},
                  objective="work the surface", tools=["inject", "fetch", "forge_token"],
                  open_ended=True, verification_oracles=["*"])
    harness = build_default_harness()
    client = ScopedClient("http://lab.local", allow_direct=True,
                          transport=httpx.MockTransport(_reflect_handler))
    script = [
        AssistantTurn(text="", tool_calls=[ToolCall(
            "1", "inject", {"kind": "xss", "route": "/", "where": "query", "name": "q"})]),
        AssistantTurn(text="", tool_calls=[ToolCall("2", "record_result", {"narrative": "done"})]),
    ]
    try:
        res = await harness.run(pb, client, mode="agent", scan_id=SCAN_ID, llm_client=_FakeLLM(script))
        outs = harness.verify_all(pb, res)
        assert any(o.result.oracle == "reflection" and o.result.verdict == "pass" for o in outs)
        findings = build_findings(SCAN_ID, pb, res, outs)
        assert any(f.type == "xss-reflected" and f.confidence == "confirmed" for f in findings)
    finally:
        await client.aclose()
