"""Phase 5 WebExploit + Identity core: new oracles, playbook loading, tool packs."""
from __future__ import annotations

from src.harness import load_playbooks
from src.harness.oracles import ORACLES, OracleContext, run_oracle
from src.squads import build_default_toolbox


def _ctx(bb):
    return OracleContext(blackboard=bb, exchanges=[], playbook_id="x")


# ---- oracles ---- #
def test_auth_success():
    bb = {"login_attempts": [{"label": "sqli", "status": 200, "token": True, "ex_index": 0}]}
    assert run_oracle("auth-success", _ctx(bb)).result.verdict == "pass"
    bb = {"login_attempts": [{"label": "c", "status": 401, "token": False}]}
    assert run_oracle("auth-success", _ctx(bb)).result.verdict == "fail"
    # No login attempts recorded -> the probe never ran -> fail (HIGH-01 _not_executed),
    # NOT a located-less 'potential'.
    assert run_oracle("auth-success", _ctx({})).result.verdict == "fail"


def test_error_signature():
    assert run_oracle("error-signature", _ctx({"probe_status": 500,
        "probe_body": "SQLITE_ERROR: unrecognized token"})).result.verdict == "pass"
    assert run_oracle("error-signature", _ctx({"probe_status": 200,
        "probe_body": "[]"})).result.verdict == "fail"
    # No probe recorded -> fail (not reported), not 'inconclusive' (HIGH-01).
    assert run_oracle("error-signature", _ctx({})).result.verdict == "fail"


def test_file_marker():
    # CRIT-01: structural verification — a recognised package.json read via a traversal
    # path, absent from the non-traversal baseline, is a pass.
    pkg = '{"name": "juice-shop", "version": "1.0.0", "dependencies": {"express": "4"}}'
    bb = {"web_probes": [{"kind": "traversal", "path": "/ftp/package.json.bak%2500.md",
                          "body": pkg, "status": 200, "ex_index": 0,
                          "baseline_body": "Forbidden", "baseline_status": 403}]}
    assert run_oracle("file-marker", _ctx(bb)).result.verdict == "pass"
    # Not read back -> fail.
    bb2 = {"web_probes": [{"kind": "traversal", "path": "/ftp/x.json", "body": "not found",
                           "status": 404, "ex_index": 0}]}
    assert run_oracle("file-marker", _ctx(bb2)).result.verdict == "fail"


def test_forged_token_accept():
    # DIFFERENTIAL: pass only when the SAME endpoint denies an unauthenticated request
    # (401/403) but returns 200 WITH an authenticated (non-error) body for the forged token.
    assert run_oracle("forged-token-accept", _ctx({"forged": {"status": 200,
        "baseline_status": 401, "endpoint": "GET /x", "ex_index": 1,
        "body_authenticated": True, "forged_is_error_body": False}})).result.verdict == "pass"
    # 200 but an error-only body (e.g. {"error": "invalid token"}) -> NOT a pass (HIGH-13 13a).
    assert run_oracle("forged-token-accept", _ctx({"forged": {"status": 200,
        "baseline_status": 401, "endpoint": "GET /x",
        "body_authenticated": False, "forged_is_error_body": True}})).result.verdict == "inconclusive"
    # Forged token rejected -> fail.
    assert run_oracle("forged-token-accept", _ctx({"forged": {"status": 401,
        "baseline_status": 401}})).result.verdict == "fail"
    # 200 but the endpoint is public (unauthenticated also 200) -> cannot attribute -> inconclusive.
    assert run_oracle("forged-token-accept", _ctx({"forged": {"status": 200,
        "baseline_status": 200, "endpoint": "GET /x"}})).result.verdict == "inconclusive"


# ---- playbooks ---- #
PHASE5_IDS = {"sqli-auth-bypass", "sqli-error-based", "xss-reflected",
              "path-traversal", "cred-default", "jwt-alg-none"}


def test_phase5_playbooks_load_and_reference_known_oracles():
    pbs = load_playbooks()
    assert PHASE5_IDS <= set(pbs), f"missing: {PHASE5_IDS - set(pbs)}"
    for pid in PHASE5_IDS:
        pb = pbs[pid]
        assert pb.verification_oracle.type in ORACLES, f"{pid} -> unknown oracle"
        assert pb.direct_sequence, f"{pid} has no direct_sequence"
        for step in pb.direct_sequence:
            # every tool the direct path uses must exist in the toolbox
            assert step.tool in build_default_toolbox().names()


# ---- tools ---- #
def test_tool_packs_registered():
    names = set(build_default_toolbox().names())
    assert {"sqli_login", "search_probe", "fetch_path", "try_login", "jwt_none_forge"} <= names
