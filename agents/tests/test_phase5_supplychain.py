"""Phase 5 SupplyChain: dependency vuln / confusion / takeover scanners, oracles, playbooks."""
from __future__ import annotations

from src.harness import load_playbooks
from src.harness.oracles import ORACLES, OracleContext, run_oracle
from src.httpc import Exchange
from src.squads import build_default_toolbox
from src.squads.supplychain import (
    match_takeover_fingerprint,
    scan_confusion_text,
    scan_deps_text,
)


def _ctx(bb):
    return OracleContext(blackboard=bb, exchanges=[], playbook_id="x")


# ---- scanners ---- #
def test_scan_deps_flags_known_vulnerable():
    pkg = '{"dependencies": {"lodash": "^4.17.4", "express": "4.18.2", "marsdb": "0.0.11"}}'
    res = scan_deps_text(pkg)
    assert "lodash@^4.17.4" in res["vulnerable"]
    assert "marsdb@0.0.11" in res["vulnerable"]
    assert not any(v.startswith("express@") for v in res["vulnerable"])
    assert res["scanned"] == 3


def test_scan_deps_clean():
    pkg = '{"dependencies": {"lodash": "4.17.21", "express": "4.18.2"}}'
    assert scan_deps_text(pkg)["vulnerable"] == []


def test_scan_confusion_flags_internal_scope():
    pkg = '{"dependencies": {"@acme/secret-utils": "1.0.0", "@types/node": "20.0.0", "lodash": "4.0.0"}}'
    cands = scan_confusion_text(pkg)["candidates"]
    assert cands == ["@acme/secret-utils"]  # @types is a known public scope; lodash unscoped


def test_takeover_fingerprint():
    assert match_takeover_fingerprint("<h1>There isn't a GitHub Pages site here.</h1>") == "github-pages"
    assert match_takeover_fingerprint("<Code>NoSuchBucket</Code>") == "aws-s3"
    assert match_takeover_fingerprint("ordinary page") is None


# ---- oracles ---- #
def test_version_match_oracle():
    assert run_oracle("version-match", _ctx({"deps": {"vulnerable": ["lodash@4.0.0"],
        "scanned": 10, "manifest_ok": True}})).result.verdict == "inconclusive"  # detection -> potential
    assert run_oracle("version-match", _ctx({"deps": {"vulnerable": [],
        "scanned": 10, "manifest_ok": True}})).result.verdict == "fail"
    # 0 dependencies parsed means no readable manifest (404/empty/unparseable), NOT clean.
    zero = run_oracle("version-match", _ctx({"deps": {"vulnerable": [], "scanned": 0}}))
    assert zero.result.verdict == "inconclusive"
    # No dependency scan recorded at all -> the probe never ran -> fail (HIGH-01).
    assert run_oracle("version-match", _ctx({})).result.verdict == "fail"


def test_manifest_confusion_oracle():
    assert run_oracle("manifest-confusion", _ctx({"confusion": {"candidates":
        ["@acme/x"]}})).result.verdict == "inconclusive"
    assert run_oracle("manifest-confusion", _ctx({"confusion": {"candidates": []}})).result.verdict == "fail"


def _ex(url="http://lab.local/"):
    return Exchange(method="GET", url=url, status=200, request_headers={},
                    request_body=None, response_headers={}, response_body="")


def test_dangling_claim_oracle():
    # DETECTION ONLY: a dangling takeover fingerprint is `inconclusive` (-> potential),
    # NEVER `pass`/`confirmed` — the service is never claimed, so takeover isn't proven.
    exchanges = [_ex("http://lab.local/"), _ex("http://sub.lab.local/")]
    ctx = OracleContext(
        blackboard={"takeover": {"dangling": True, "fingerprint": "github-pages",
                                 "host": "sub.lab.local", "path": "/c", "ex_index": 1}},
        exchanges=exchanges, playbook_id="subdomain-takeover")
    out = run_oracle("dangling-claim", ctx)
    assert out.result.verdict == "inconclusive"
    assert out.evidence_index == 1  # evidence is still carried through
    assert out.location is not None and out.location.host == "http://sub.lab.local"

    # Missing / out-of-bounds / non-int ex_index -> evidence_index None, location fallback
    # still carries host/path (never location=None on a positive detection). HIGH-13 13d
    # records the real `path`, not the request path mislabelled under "cname".
    for bad_idx in (None, 99, -1, True, "1"):
        bad = run_oracle("dangling-claim", OracleContext(
            blackboard={"takeover": {"dangling": True, "fingerprint": "github-pages",
                                     "host": "fallback.host", "path": "/dangling",
                                     "ex_index": bad_idx}},
            exchanges=exchanges, playbook_id="subdomain-takeover"))
        assert bad.result.verdict == "inconclusive"
        assert bad.evidence_index is None
        assert bad.location is not None and bad.location.host == "fallback.host"
        assert bad.location.endpoint == "/dangling"

    assert run_oracle("dangling-claim", _ctx({"takeover": {"dangling": False,
        "fingerprint": None}})).result.verdict == "fail"


# ---- playbooks + tools ---- #
SUPPLYCHAIN_IDS = {"subdomain-takeover", "dependency-vuln", "dependency-confusion"}


def test_supplychain_playbooks_and_tools():
    pbs = load_playbooks()
    assert SUPPLYCHAIN_IDS <= set(pbs), f"missing: {SUPPLYCHAIN_IDS - set(pbs)}"
    tb = build_default_toolbox()
    for pid in SUPPLYCHAIN_IDS:
        pb = pbs[pid]
        assert pb.verification_oracle.type in ORACLES
        for step in pb.direct_sequence:
            assert step.tool in tb.names()
    assert {"scan_dependencies", "scan_dependency_confusion", "check_subdomain_takeover"} <= set(tb.names())
    # Breadth §3: dependency-vuln checks vendored JS library versions via known-cve-js
    # (structural version-range oracle -> confirmed on real range match; no /ftp path guess).
    assert pbs["dependency-vuln"].verification_oracle.type == "known-cve-js"
    assert all(s.tool == "check_vendored_libs" for s in pbs["dependency-vuln"].direct_sequence)
    assert pbs["dependency-vuln"].default_confidence == "confirmed"
    assert pbs["dependency-confusion"].default_confidence == "potential"  # still detection-only
