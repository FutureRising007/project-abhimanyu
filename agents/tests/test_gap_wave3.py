"""Wave 3 gap-closure tests (docs §3.5/3.10/3.14/3.15/3.19 + §4.2 commander).

Offline: oracles pure; tools through a ScopedClient over httpx.MockTransport. The commander is
LLM-driven and flag-gated, so it is verified by wiring (role resolves, playbook loads with the
role override) — never executed live (Rule 2.7).
"""
from __future__ import annotations

import base64
import json

import httpx
import pytest

from src.harness import get_playbook, load_playbooks
from src.harness.models import Playbook
from src.harness.oracles import ORACLES, OracleContext, run_oracle
from src.httpc import Exchange, ScopedClient
from src.harness.toolbox import ToolContext
from src.routing import OFFENSIVE_FALLBACKS, ROLE_DEFAULTS, role_for_squad
from src.squads import build_default_toolbox
from src.squads.identity import (classify_response_classes, looks_sequential, shannon_entropy,
                                 _flip_byte)

NEW_ORACLES = ["ssti-eval", "limit-overrun", "predictable-token", "padding-oracle", "ssrf-oob"]
WAVE3_PLAYBOOKS = ["ssti", "race", "ssrf", "predictable-token", "padding-oracle", "ai-commander"]


def _ex(url="http://lab.local/x", status=200, body=""):
    return Exchange(method="GET", url=url, status=status, request_headers={},
                    request_body=None, response_headers={}, response_body=body)


def _verdict(oid, bb, exchanges=None):
    ctx = OracleContext(blackboard=bb, exchanges=exchanges if exchanges is not None else [_ex()])
    return run_oracle(oid, ctx).result.verdict


# --------------------------------------------------------------------------- #
#  registry + empty fail                                                       #
# --------------------------------------------------------------------------- #
def test_new_oracles_registered_and_fail_on_empty():
    for oid in NEW_ORACLES:
        assert oid in ORACLES
        assert run_oracle(oid, OracleContext(blackboard={}, exchanges=[])).result.verdict == "fail"


# --------------------------------------------------------------------------- #
#  oracle units                                                                #
# --------------------------------------------------------------------------- #
def test_ssti_eval_pass_potential_fail():
    ok = {"ssti": {"product": 42189, "n1": 123, "n2": 343, "ex_index": 0,
          "attack_body": "result: 42189", "control_body": "you typed: 123*343"}}
    assert _verdict("ssti-eval", ok) == "pass"
    nolit = {"ssti": {"product": 42189, "n1": 123, "n2": 343, "ex_index": 0,
             "attack_body": "result: 42189", "control_body": "home page"}}
    assert _verdict("ssti-eval", nolit) == "inconclusive"
    echoed = {"ssti": {"product": 42189, "n1": 123, "n2": 343, "ex_index": 0,
              "attack_body": "you typed {{123*343}}", "control_body": "you typed 123*343"}}
    assert _verdict("ssti-eval", echoed) == "fail"  # product not evaluated


def test_limit_overrun_pass_and_fail():
    assert _verdict("limit-overrun", {"race": {"successes": 3, "allowed_max": 1, "ex_index": 0}}) == "pass"
    assert _verdict("limit-overrun", {"race": {"successes": 1, "allowed_max": 1, "ex_index": 0,
                    "counter_before": 0, "counter_after": 2}}) == "pass"  # counter delta > 1
    assert _verdict("limit-overrun", {"race": {"successes": 1, "allowed_max": 1, "ex_index": 0}}) == "fail"


def test_predictable_token_states():
    assert _verdict("predictable-token", {"reset_tokens": {"tokens": ["a"], "derivable_used": True,
                    "ex_index": 0}}) == "pass"
    assert _verdict("predictable-token", {"reset_tokens": {"tokens": ["t1", "t2"], "derivable_used": False,
                    "sequential": True, "min_entropy": 4.0, "max_len": 20, "ex_index": 0}}) == "inconclusive"
    assert _verdict("predictable-token", {"reset_tokens": {"tokens": ["t1"], "derivable_used": False,
                    "sequential": False, "min_entropy": 4.5, "max_len": 40, "ex_index": 0}}) == "fail"


def test_padding_oracle_states():
    assert _verdict("padding-oracle", {"padding": {"classes": 1, "decrypted_ok": True, "ex_index": 0}}) == "pass"
    assert _verdict("padding-oracle", {"padding": {"classes": 2, "decrypted_ok": False, "ex_index": 0}}) == "inconclusive"
    assert _verdict("padding-oracle", {"padding": {"classes": 1, "decrypted_ok": False, "ex_index": 0}}) == "fail"


def test_ssrf_oob_states():
    assert _verdict("ssrf-oob", {"ssrf": {"canary_received": True, "ex_index": 0}}) == "pass"
    assert _verdict("ssrf-oob", {"ssrf": {"canary_received": False, "inband_differential": True,
                    "ex_index": 0}}) == "inconclusive"
    assert _verdict("ssrf-oob", {"ssrf": {"canary_received": False, "inband_differential": False,
                    "ex_index": 0}}) == "fail"


# --------------------------------------------------------------------------- #
#  pure helpers                                                                #
# --------------------------------------------------------------------------- #
def test_pure_helpers():
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") > 1.5
    assert looks_sequential(["tok100", "tok101", "tok102"]) is True
    assert looks_sequential(["9fa2", "c71e"]) is False
    assert classify_response_classes([(200, "ok"), (500, "bad"), (200, "ok")]) == 2
    tok = base64.urlsafe_b64encode(bytes(range(16))).rstrip(b"=").decode()
    flipped = _flip_byte(tok, 0)
    assert flipped and flipped != tok
    assert len(base64.urlsafe_b64decode(flipped + "==")) == 16  # same length, one byte changed


# --------------------------------------------------------------------------- #
#  tool integration                                                            #
# --------------------------------------------------------------------------- #
def _client(handler, monkeypatch):
    monkeypatch.delenv("SCOPE_PROXY_URL", raising=False)
    return ScopedClient("http://t.local:3000", allow_direct=True,
                        transport=httpx.MockTransport(handler))


def _tool(name):
    return build_default_toolbox().get(name)


@pytest.mark.asyncio
async def test_ssti_probe_to_oracle(monkeypatch):
    import re as _re

    def handler(req):
        val = req.url.params.get("q", "")
        m = _re.fullmatch(r"\{\{(\d+)\*(\d+)\}\}", val)
        if m:
            return httpx.Response(200, text=f"result: {int(m.group(1)) * int(m.group(2))}")
        if _re.fullmatch(r"\d+\*\d+", val):
            return httpx.Response(200, text=f"you typed: {val}")
        return httpx.Response(200, text="home")

    c = _client(handler, monkeypatch)
    ctx = ToolContext(client=c, blackboard={})
    await _tool("ssti_probe").func(ctx, {"endpoint": "/render", "param": "q"})
    assert run_oracle("ssti-eval", OracleContext(blackboard=ctx.blackboard,
                      exchanges=c.log)).result.verdict == "pass"
    await c.aclose()


@pytest.mark.asyncio
async def test_race_probe_to_oracle(monkeypatch):
    def handler(req):
        return httpx.Response(200, json={"ok": True})  # once-only not enforced -> every request succeeds

    c = _client(handler, monkeypatch)
    ctx = ToolContext(client=c, blackboard={})
    await _tool("race_probe").func(ctx, {"action_endpoint": "/api/redeem", "n": 5, "allowed_max": 1})
    assert ctx.blackboard["race"]["successes"] == 5
    assert run_oracle("limit-overrun", OracleContext(blackboard=ctx.blackboard,
                      exchanges=c.log)).result.verdict == "pass"
    await c.aclose()


@pytest.mark.asyncio
async def test_reset_token_probe_sequential(monkeypatch):
    state = {"n": 1000}

    def handler(req):
        state["n"] += 1
        return httpx.Response(200, json={"reset_token": f"abc{state['n']}xyz"})

    c = _client(handler, monkeypatch)
    ctx = ToolContext(client=c, blackboard={})
    await _tool("reset_token_probe").func(ctx, {"reset_endpoint": "/users/v1/reset", "n": 4})
    assert ctx.blackboard["reset_tokens"]["sequential"] is True
    assert run_oracle("predictable-token", OracleContext(blackboard=ctx.blackboard,
                      exchanges=c.log)).result.verdict == "inconclusive"
    await c.aclose()


@pytest.mark.asyncio
async def test_padding_oracle_probe_distinguishable(monkeypatch):
    token = base64.urlsafe_b64encode(bytes(range(32))).rstrip(b"=").decode()

    def handler(req):
        tok = req.url.params.get("token", "")
        if tok == token:
            return httpx.Response(200, text="welcome")
        # any tampered token -> a distinct padding-error class
        return httpx.Response(500, text="bad padding block")

    c = _client(handler, monkeypatch)
    ctx = ToolContext(client=c, blackboard={})
    await _tool("padding_oracle_probe").func(ctx, {"endpoint": "/decrypt", "token": token, "param": "token"})
    assert ctx.blackboard["padding"]["classes"] >= 2
    assert run_oracle("padding-oracle", OracleContext(blackboard=ctx.blackboard,
                      exchanges=c.log)).result.verdict == "inconclusive"
    await c.aclose()


@pytest.mark.asyncio
async def test_ssrf_probe_inband_differential(monkeypatch):
    def handler(req):
        body = (req.content or b"").decode("utf-8", "replace")
        if "robots.txt" in body:
            return httpx.Response(200, text="User-agent: *\nDisallow:")
        return httpx.Response(404, text="not found")

    c = _client(handler, monkeypatch)
    ctx = ToolContext(client=c, blackboard={})
    await _tool("ssrf_probe").func(ctx, {"endpoint": "/fetch", "url_field": "url", "oob": False})
    assert ctx.blackboard["ssrf"]["inband_differential"] is True
    assert run_oracle("ssrf-oob", OracleContext(blackboard=ctx.blackboard,
                      exchanges=c.log)).result.verdict == "inconclusive"
    await c.aclose()


# --------------------------------------------------------------------------- #
#  commander wiring (no live LLM)                                              #
# --------------------------------------------------------------------------- #
def test_commander_role_registered():
    assert "commander" in ROLE_DEFAULTS
    assert ROLE_DEFAULTS["commander"][0] == "openrouter"
    assert "commander" in OFFENSIVE_FALLBACKS
    # the squad->role table is unchanged (commander is a role, not a squad)
    assert role_for_squad("Synthesis") == "synth"


def test_playbook_role_override_field():
    pb = Playbook(id="x", squad="Synthesis", surface_match={"trigger": "host"}, objective="o",
                  role="commander", open_ended=True, verification_oracles=["*"])
    assert pb.role == "commander"
    # default is None so existing playbooks are unaffected
    pb2 = Playbook(id="y", squad="WebExploit", surface_match={"trigger": "query_param"},
                   objective="o", tools=["ssti_probe"],
                   direct_sequence=[{"tool": "ssti_probe", "args": {}}],
                   verification_oracle={"type": "ssti-eval"})
    assert pb2.role is None


def test_ai_commander_playbook_loads():
    pb = get_playbook("ai-commander")
    assert pb.open_ended is True and pb.verification_oracles == ["*"]
    assert pb.role == "commander"
    tb = build_default_toolbox()
    for tname in pb.tools:
        tb.get(tname)  # every union tool is registered


# --------------------------------------------------------------------------- #
#  playbooks                                                                   #
# --------------------------------------------------------------------------- #
def test_wave3_playbooks_load_clean():
    pbs, errs = load_playbooks(use_cache=False, return_errors=True)
    assert errs == [], f"playbook load errors: {errs}"
    tb = build_default_toolbox()
    for pid in WAVE3_PLAYBOOKS:
        assert pid in pbs
        pb = get_playbook(pid)
        if pb.verification_oracle is not None:
            assert pb.verification_oracle.type in ORACLES
        for tname in pb.tools:
            tb.get(tname)
