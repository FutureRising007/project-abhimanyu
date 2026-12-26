"""Oracle-library tests via the registry + OracleContext (synthetic blackboards)."""
from __future__ import annotations

from src.harness.oracles import OracleContext, run_oracle


def _ctx(bb):
    return OracleContext(blackboard=bb, exchanges=[], playbook_id="x")


def test_multi_session_diff_pass():
    bb = {"a": {"user_id": 1, "basket_id": 5}, "b": {"user_id": 2, "basket_id": 6},
          "reads": [{"account": "account_a", "basket_id": 6, "status": 200, "owner": 2, "ex_index": 3}]}
    out = run_oracle("multi-session-diff", _ctx(bb))
    assert out.result.verdict == "pass"
    assert out.evidence_index == 3
    assert "/rest/basket/6" in out.location.endpoint


def test_multi_session_diff_fail_when_denied():
    bb = {"a": {"user_id": 1, "basket_id": 5}, "b": {"user_id": 2, "basket_id": 6},
          "reads": [{"account": "account_a", "basket_id": 6, "status": 403, "owner": None}]}
    assert run_oracle("multi-session-diff", _ctx(bb)).result.verdict == "fail"


def test_multi_session_diff_fail_without_cross_read():
    # No cross-read attempt recorded -> the probe never produced cross-tenant evidence ->
    # fail (HIGH-01 _not_executed), never a located-less 'potential'.
    bb = {"a": {"user_id": 1, "basket_id": 5}, "b": {"user_id": 2, "basket_id": 6}, "reads": []}
    assert run_oracle("multi-session-diff", _ctx(bb)).result.verdict == "fail"


# CRIT-01: reflection now requires a TOOL-generated nonce (>=12 chars) carried in an
# EXECUTABLE vector (img/svg/script/iframe/body + onerror/onload) that reflects unencoded
# and is absent from the baseline. The oracle reads the structured `web_probes` list.
def _xss_probe(nonce, body, *, status=200, baseline_body="", baseline_status=None):
    payload = f'<img src=x data-rts="{nonce}" onerror="void(0)">'
    return {"web_probes": [{"kind": "xss", "payload": payload, "marker": nonce,
                            "body": body, "status": status, "ex_index": 0,
                            "baseline_body": baseline_body, "baseline_status": baseline_status}]}


def test_reflection_pass_requires_unencoded_executable_vector():
    nonce = "a1b2c3d4e5f6a7b8"  # 16 hex chars
    payload = f'<img src=x data-rts="{nonce}" onerror="void(0)">'
    assert run_oracle("reflection", _ctx(_xss_probe(
        nonce, f"results for {payload} here"))).result.verdict == "pass"


def test_reflection_fail_when_html_encoded():
    # The vector reflected but HTML-encoded -> output encoding held -> fail (no false confirm).
    nonce = "a1b2c3d4e5f6a7b8"
    encoded = f'&lt;img src=x data-rts="{nonce}" onerror="void(0)"&gt;'
    assert run_oracle("reflection", _ctx(_xss_probe(
        nonce, f"results for {encoded} here"))).result.verdict == "fail"


def test_reflection_fail_when_not_reflected():
    nonce = "a1b2c3d4e5f6a7b8"
    assert run_oracle("reflection", _ctx(_xss_probe(nonce, "nothing here"))).result.verdict == "fail"


def test_reflection_fail_when_nonce_already_in_baseline():
    # The nonce is present in the clean baseline too -> the page emits it regardless of our
    # vector -> not attributable -> fail.
    nonce = "a1b2c3d4e5f6a7b8"
    payload = f'<img src=x data-rts="{nonce}" onerror="void(0)">'
    bb = _xss_probe(nonce, f"x {payload} y", baseline_body=f"x {nonce} y", baseline_status=200)
    assert run_oracle("reflection", _ctx(bb)).result.verdict == "fail"


def test_reflection_fail_without_probe():
    assert run_oracle("reflection", _ctx({})).result.verdict == "fail"
