"""DOM-XSS headless-browser oracle: proves CLIENT-SIDE execution that no response-body oracle
can. The real browser is mocked out (`_run_headless` monkeypatched) so the suite launches no
Chromium and touches no network. Invariant guard: a confirm requires proven DOM execution that a
benign baseline did NOT produce; browser-unavailable must never yield a false confirm.
"""
from __future__ import annotations

import pytest

from src.harness.oracles import OracleContext, run_oracle
from src.harness.toolbox import ToolContext
from src.httpc import Exchange
from src.squads import browser as browser_mod
from src.squads.browser import dom_xss_probe


class _C:
    """Minimal ScopedClient stand-in exposing base_url/proxy/log for the DOM tool."""
    def __init__(self, base: str = "http://target.local:3000",
                 proxy: str = "http://exploit-engine:8081") -> None:
        self.base_url, self.proxy, self.log = base, proxy, []


def _ex() -> Exchange:
    return Exchange(method="GET", url="http://target.local:3000/?maptitle=x", status=200,
                    request_headers={}, request_body=None, response_headers={}, response_body="")


# --------------------------------------------------------------------------- #
#  oracle units                                                                #
# --------------------------------------------------------------------------- #
def test_dom_xss_oracle_pass_on_proven_execution():
    bb = {"dom_probes": [{"executed": True, "nonce": "deadbeef1234", "baseline_executed": False,
                          "param": "maptitle", "ex_index": 0}]}
    out = run_oracle("dom-xss", OracleContext(bb, [_ex()], playbook_id="dom-xss"))
    assert out.result.oracle == "dom-xss"
    assert out.result.verdict == "pass"


def test_dom_xss_oracle_fail_without_execution():
    bb = {"dom_probes": [{"executed": False, "nonce": "deadbeef1234", "baseline_executed": False,
                          "ex_index": 0}]}
    out = run_oracle("dom-xss", OracleContext(bb, [_ex()], playbook_id="dom-xss"))
    assert out.result.verdict == "fail"


def test_dom_xss_oracle_fail_when_baseline_also_executed():
    # A sentinel the benign baseline ALSO set is not attack-dependent — never a confirm.
    bb = {"dom_probes": [{"executed": True, "nonce": "deadbeef1234", "baseline_executed": True,
                          "ex_index": 0}]}
    out = run_oracle("dom-xss", OracleContext(bb, [_ex()], playbook_id="dom-xss"))
    assert out.result.verdict == "fail"


def test_dom_xss_oracle_fail_on_empty_context():
    out = run_oracle("dom-xss", OracleContext({}, [], playbook_id="dom-xss"))
    assert out.result.verdict == "fail"


# --------------------------------------------------------------------------- #
#  tool                                                                        #
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_dom_xss_probe_targets_discovered_param_via_proxy_and_confirms(monkeypatch):
    captured: dict = {}

    async def fake(target_urls, baseline_url, nonce, *, proxy, timeout_ms=8000):
        captured.update(targets=target_urls, baseline=baseline_url, nonce=nonce, proxy=proxy)
        return {"executed": True, "unavailable": False, "hit_url": target_urls[0],
                "baseline_executed": False, "signal": "sentinel set"}

    monkeypatch.setattr(browser_mod, "_run_headless", fake)
    client = _C()
    ctx = ToolContext(client=client, blackboard={
        "surface": {"tags": ["query_param"], "path": "/", "query_params": ["maptitle"]}})
    out = await dom_xss_probe(ctx, {})

    assert out["executed"] is True
    # Injected into the DISCOVERED param (not the Juice-Shop default q), through the scope proxy.
    assert all("maptitle=" in u for u in captured["targets"])
    assert captured["proxy"] == "http://exploit-engine:8081"
    probe = ctx.blackboard["dom_probes"][-1]
    assert probe["executed"] and probe["param"] == "maptitle"
    assert client.log, "a synthetic exchange must anchor the finding location"
    res = run_oracle("dom-xss", OracleContext(ctx.blackboard, client.log, playbook_id="dom-xss"))
    assert res.result.verdict == "pass"


@pytest.mark.asyncio
async def test_dom_xss_probe_browser_unavailable_never_false_confirms(monkeypatch):
    async def fake(target_urls, baseline_url, nonce, *, proxy, timeout_ms=8000):
        return {"executed": False, "unavailable": True, "hit_url": None,
                "baseline_executed": False, "signal": "playwright unavailable"}

    monkeypatch.setattr(browser_mod, "_run_headless", fake)
    client = _C()
    ctx = ToolContext(client=client, blackboard={
        "surface": {"tags": ["query_param"], "path": "/marketplace", "query_params": ["videosrc"]}})
    out = await dom_xss_probe(ctx, {})
    assert out["executed"] is False and out["unavailable"] is True
    res = run_oracle("dom-xss", OracleContext(ctx.blackboard, client.log, playbook_id="dom-xss"))
    assert res.result.verdict == "fail"


def test_dom_xss_tool_registered_in_default_toolbox():
    from src.squads import build_default_toolbox
    assert "dom_xss_probe" in build_default_toolbox().names()


def test_dom_xss_playbook_loads_and_references_canonical_oracle():
    from src.harness.loader import load_playbooks
    pbs, errors = load_playbooks(use_cache=False, return_errors=True)
    assert errors == []
    assert "dom-xss" in pbs
    assert pbs["dom-xss"].verification_oracle.type == "dom-xss"
