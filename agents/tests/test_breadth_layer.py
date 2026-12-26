"""Deterministic Breadth Layer (Track A) tests — oracles, contracts, tools & harness E2E.

Offline only: all HTTP runs through real `ScopedClient` over `httpx.MockTransport` (no
network, no LLM calls, LLM keys never read). Proves the guide's 0-FP guarantee: SPA
catch-all `200 <html>` pages NEVER produce `confirmed` (or `potential` on hardened headers).
"""
from __future__ import annotations

import inspect
from urllib.parse import urlsplit

import httpx
import pytest
from rts_contracts import Finding, constants

from src.harness import build_default_harness, get_playbook, load_playbooks
from src.harness.core import HarnessResult
from src.harness.emitter import build_finding
from src.harness.oracles import ORACLES, OracleContext, run_oracle
from src.httpc import Exchange, OffScopeURLError, ScopeProxyRequiredError, ScopedClient
from src.squads import build_default_toolbox
from src.squads import exposure as exposure_mod
from _schema_helper import finding_schema, validate_schema

BREADTH_IDS = [
    "exposed-vcs", "exposed-dotenv", "sensitive-config", "open-cors", "insecure-cookies",
    "directory-listing", "known-cve-js", "missing-security-headers", "open-redirect",
]
EXPECTED_CONF = {pid: ("potential" if pid == "missing-security-headers" else "confirmed")
                 for pid in BREADTH_IDS}

SCAN_ID = "10101010-1010-4101-8101-101010101010"


def _ex(url: str = "http://lab.local/", status: int = 200, body: str = "",
        method: str = "GET", req_headers: dict | None = None) -> Exchange:
    return Exchange(method=method, url=url, status=status,
                    request_headers=req_headers or {}, request_body=None,
                    response_headers={}, response_body=body)


def _assert_finding_contract(f, want_conf: str) -> Finding:
    assert isinstance(f, Finding)
    assert f.confidence == want_conf
    if want_conf == "confirmed":
        assert f.oracle_result is not None and f.oracle_result.verdict == "pass"
        assert f.oracle_result.oracle in constants()["oracle_ids"]
    assert any(v for v in f.location.model_dump().values()), "finding location must be non-empty"
    assert "remediation" not in f.model_dump() and "fix" not in f.model_dump()
    doc = f.model_dump(mode="json")
    assert validate_schema(doc, finding_schema()), "Finding failed finding.schema.json"
    assert Finding.model_validate(doc).confidence == want_conf
    return f


# --------------------------------------------------------------------------- #
#  1. Playbook loading, registration & constants/schema sync                   #
# --------------------------------------------------------------------------- #
def test_breadth_playbooks_load_and_reference_registered_oracles_and_tools():
    pbs, errs = load_playbooks(use_cache=False, return_errors=True)
    assert errs == [], f"playbook load errors: {errs}"
    assert len(pbs) >= 27 and set(BREADTH_IDS) <= set(pbs)
    tb = build_default_toolbox()
    assert {"fetch_exposure_paths", "probe_cors", "probe_open_redirect", "check_vendored_libs"} <= set(tb.names())
    oracle_ids = set(constants()["oracle_ids"])
    for pid in BREADTH_IDS:
        pb = get_playbook(pid)
        assert pb.squad == "Exposure"
        assert pb.verification_oracle.type == pid
        assert pb.verification_oracle.type in ORACLES
        assert pb.verification_oracle.type in oracle_ids
        assert pb.default_confidence == EXPECTED_CONF[pid]
        assert pb.direct_sequence and pb.tools
        for t in pb.tools:
            assert t in tb.names()
        for step in pb.direct_sequence:
            assert step.tool in tb.names()
    assert ORACLES.keys() == oracle_ids or set(ORACLES.keys()) == oracle_ids


def test_exposure_squad_added_consistently_across_contract_layers():
    from rts_contracts import Finding as _F
    c = constants()
    assert "Exposure" in c["squads"] and "Exposure" in c["streams"]["job_streams"]
    assert c["streams"]["job_streams"]["Exposure"] == "tasks:exposure"
    sq_enum = finding_schema()["properties"]["squad"]["enum"]
    assert "Exposure" in sq_enum and "Exposure" in __import__("typing").get_args(
        __import__("rts_contracts").Squad)


def test_no_raw_http_client_in_exposure_tools():
    import ast
    tree = ast.parse(inspect.getsource(exposure_mod))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert all(a.name != "httpx" for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.module != "httpx"  # tools MUST use ctx.client (ScopedClient) only


# --------------------------------------------------------------------------- #
#  2. Oracle positive/fail matrices (fabricated blackboard + real exchanges)   #
# --------------------------------------------------------------------------- #
SPA_HTML = "<!DOCTYPE html><html><head><title>SPA Lab</title></head><body><div id='app'>Welcome</div></body></html>"

_ORACLE_CASES = {
    "exposed-vcs": (
        {"exposure_probes": [{"path": "/.git/config", "status": 200,
                              "body": "[core]\n\trepositoryformatversion = 0\n\tbare = false\n", "ex_index": 0}]},
        "pass", "confirmed"),
    "exposed-dotenv": (
        {"exposure_probes": [{"path": "/.env", "status": 200,
                              "body": "APP_KEY=base64abcdef123456\nDB_PASSWORD=Sup3rSecret!\nDB_HOST=db.internal\n", "ex_index": 0}]},
        "pass", "confirmed"),
    "sensitive-config": (
        {"exposure_probes": [{"path": "/api/secrets", "status": 200,
                              "body": '{"api_key": "sk_live_secretvalue_123", "port": 8080}', "ex_index": 0}]},
        "pass", "confirmed"),
    "open-cors": (
        {"cors_probes": [{"path": "/", "origin_sent": "https://evil.example", "status": 200,
                          "acao": "https://evil.example", "acac": "true", "ex_index": 0}]},
        "pass", "confirmed"),
    "insecure-cookies": (
        {"exposure_probes": [{"path": "/rest/user/login", "status": 200, "body": "{}",
                              "set_cookies": ["token=eyJhbGciOiJIUzI1NiJ9abc; Path=/"], "ex_index": 0}]},
        "pass", "confirmed"),
    "directory-listing": (
        {"exposure_probes": [{"path": "/uploads/", "status": 200,
                              "body": '<html><title>Index of /uploads/</title><a href="a.txt">a.txt</a></html>',
                              "ex_index": 0}]},
        "pass", "confirmed"),
    "known-cve-js": (
        {"vendored_libs": [{"lib": "jquery", "version": "3.4.1", "path": "/assets/vendor/jquery.min.js",
                            "status": 200, "body": "/*! jQuery v3.4.1 | OpenJS */ !function(){}", "ex_index": 0}]},
        "pass", "confirmed"),
    "missing-security-headers": (
        {"exposure_probes": [{"path": "/", "status": 200, "body": SPA_HTML,
                              "headers": {"content-type": "text/html"}, "ex_index": 0}]},
        "inconclusive", "potential"),
    "open-redirect": (
        {"redirect_probes": [{"path": "/", "request_path": "/?url=https://redirect-canary.invalid/cb",
                              "param": "url", "sentinel_host": "redirect-canary.invalid", "status": 302,
                              "location": "https://redirect-canary.invalid/cb", "ex_index": 0}]},
        "pass", "confirmed"),
}


@pytest.mark.parametrize("oracle_name", BREADTH_IDS)
def test_oracle_positive_passes_and_builds_valid_finding(oracle_name):
    bb, want_verdict, want_conf = _ORACLE_CASES[oracle_name]
    ex = [_ex("http://lab.local/" + oracle_name)]
    pb = get_playbook(oracle_name)
    out = run_oracle(oracle_name, OracleContext(dict(bb), ex, playbook_id=pb.id))
    assert out.result.verdict == want_verdict, out.result.detail
    assert out.result.oracle == oracle_name
    assert out.evidence_index == 0 and out.location is not None
    f = build_finding(SCAN_ID, pb, HarnessResult(pb.id, "direct", dict(bb), ex), out)
    f = _assert_finding_contract(f, want_conf)
    assert f.squad == "Exposure"


@pytest.mark.parametrize("oracle_name", BREADTH_IDS)
def test_oracle_spa_catchall_never_confirms(oracle_name):
    # SPA serves HTTP 200 HTML for EVERY path (the classic false-confirm trap).
    path = {
        "exposed-vcs": "/.git/config", "exposed-dotenv": "/.env", "sensitive-config": "/api/config",
        "open-cors": "/", "insecure-cookies": "/", "directory-listing": "/uploads/",
        "known-cve-js": "/app.js", "missing-security-headers": "/", "open-redirect": "/?url=https://x",
    }[oracle_name]
    key = {"open-cors": "cors_probes", "known-cve-js": "vendored_libs",
           "open-redirect": "redirect_probes"}.get(oracle_name, "exposure_probes")
    probe = {"path": path, "status": 200, "body": SPA_HTML, "headers": {"content-type": "text/html"},
             "set_cookies": [], "ex_index": 0}
    if key == "cors_probes":
        probe.update({"origin_sent": "https://evil.example", "acao": "*", "acac": ""})
    elif key == "vendored_libs":
        probe.update({"lib": "", "version": ""})
    elif key == "redirect_probes":
        probe.update({"location": "", "sentinel_host": "redirect-canary.invalid"})
    ex = [_ex("http://lab.local" + path, 200, SPA_HTML)]
    pb = get_playbook(oracle_name)
    out = run_oracle(oracle_name, OracleContext({key: [probe]}, ex, playbook_id=pb.id))
    assert out.result.verdict != "pass", f"{oracle_name} false-confirmed on SPA 200 HTML"
    f = build_finding(SCAN_ID, pb, HarnessResult(pb.id, "direct", {key: [probe]}, ex), out)
    if oracle_name == "missing-security-headers":
        # Missing CSP/XFO on an HTML page IS an informational potential, NEVER confirmed.
        _assert_finding_contract(f, "potential")
    else:
        assert f is None, f"{oracle_name} emitted a finding on bare SPA 200 HTML"


@pytest.mark.parametrize("oracle_name", BREADTH_IDS)
def test_oracle_empty_context_fails_cleanly(oracle_name):
    out = run_oracle(oracle_name, OracleContext({}, [], playbook_id=oracle_name))
    assert out.result.verdict == "fail" and out.result.oracle == oracle_name


# --------------------------------------------------------------------------- #
#  3. Targeted 0-FP & boundary edge cases per oracle                           #
# --------------------------------------------------------------------------- #
def test_vcs_and_dotenv_edge_cases():
    ex = [_ex("http://lab.local/.git/HEAD", 200, "ref: refs/heads/main\n")]
    pb_vcs = get_playbook("exposed-vcs")
    out = run_oracle("exposed-vcs", OracleContext(
        {"exposure_probes": [{"path": "/.git/HEAD", "status": 200,
                              "body": "ref: refs/heads/main\n", "ex_index": 0}]}, ex))
    assert out.result.verdict == "pass" and out.location.endpoint == "GET /.git/HEAD"

    # Prose mentioning repositoryformatversion mid-sentence is not a config line start.
    prose = "The documentation mentions repositoryformatversion values in [core] sections."
    out_prose = run_oracle("exposed-vcs", OracleContext(
        {"exposure_probes": [{"path": "/.git/config", "status": 200, "body": prose, "ex_index": 0}]}, ex))
    assert out_prose.result.verdict == "fail"
    # 404 status never passes even with signature-like body.
    out_404 = run_oracle("exposed-vcs", OracleContext(
        {"exposure_probes": [{"path": "/.git/config", "status": 404,
                              "body": "[core]\nrepositoryformatversion = 0\n", "ex_index": 0}]}, ex))
    assert out_404.result.verdict == "fail"

    # Only 1 env line -> fail; HTML wrapping env-looking text -> fail.
    pb_env = get_playbook("exposed-dotenv")
    one = run_oracle("exposed-dotenv", OracleContext(
        {"exposure_probes": [{"path": "/.env", "status": 200, "body": "APP_KEY=abc123\n", "ex_index": 0}]}, ex))
    assert one.result.verdict == "fail"
    html_pre = run_oracle("exposed-dotenv", OracleContext(
        {"exposure_probes": [{"path": "/.env", "status": 200,
                              "body": '<html><pre>APP_KEY=abc123456\nDB_PASS=secret123\n</pre></html>', "ex_index": 0}]}, ex))
    assert html_pre.result.verdict == "fail"
    _ = pb_env


def test_sensitive_config_masked_and_nonjson_rejected():
    pb = get_playbook("sensitive-config")
    ex = [_ex("http://lab.local/api/config", 200, "{}")]
    for body in (
        '{"password": "******", "secret": "${SECRET}"}',
        '{"password": "ab"}',
        '{"theme": "dark", "apiName": "public"}',
        'null', '[1, 2, 3]', 'not json at all',
    ):
        out = run_oracle("sensitive-config", OracleContext(
            {"exposure_probes": [{"path": "/api/config", "status": 200, "body": body, "ex_index": 0}]}, ex))
        assert out.result.verdict == "fail", (body, out.result.detail)

    # Actuator nested propertySources with unmasked password passes; conn string passes.
    act = '{"propertySources": [{"name": "app", "properties": {"db.password": {"value": "Pr0dPassw0rd!"}}}]}'
    out_a = run_oracle("sensitive-config", OracleContext(
        {"exposure_probes": [{"path": "/actuator/env", "status": 200, "body": act, "ex_index": 0}]}, ex))
    assert out_a.result.verdict == "pass"
    conn = '{"spring": {"datasource": {"url": "jdbc:postgresql://db:5432/app", "password": "realpw123"}}}'
    out_c = run_oracle("sensitive-config", OracleContext(
        {"exposure_probes": [{"path": "/api/config", "status": 200, "body": conn, "ex_index": 0}]}, ex))
    assert out_c.result.verdict == "pass"
    url_only = '{"url": "postgres://user:passw0rd123@db.internal:5432/db"}'
    out_u = run_oracle("sensitive-config", OracleContext(
        {"exposure_probes": [{"path": "/config.json", "status": 200, "body": url_only, "ex_index": 0}]}, ex))
    assert out_u.result.verdict == "pass"


def test_open_cors_bare_wildcard_fail_reflection_tiers():
    pb = get_playbook("open-cors")
    ex = [_ex("http://lab.local/", 200, "ok")]

    def cors(origin_sent, acao, acac):
        return run_oracle("open-cors", OracleContext(
            {"cors_probes": [{"path": "/", "origin_sent": origin_sent, "status": 200,
                              "acao": acao, "acac": acac, "ex_index": 0}]}, ex))

    assert cors("https://evil.example", "*", "").result.verdict == "fail"
    assert cors("https://evil.example", "https://other.example", "true").result.verdict == "fail"
    r_reflect = cors("https://evil.example", "https://evil.example", "")
    assert r_reflect.result.verdict == "inconclusive"
    assert build_finding(SCAN_ID, pb, HarnessResult(pb.id, "direct", {}, ex), r_reflect).confidence == "potential"
    r_wc = cors("https://evil.example", "*", "true")
    assert r_wc.result.verdict == "inconclusive"


def test_insecure_cookies_deletion_and_non_session_excluded_https_secure():
    pb = get_playbook("insecure-cookies")
    ex_http = [_ex("http://lab.local/", 200)]
    ex_https = [_ex("https://lab.local/login", 200)]
    for c in ("token=; Path=/; Max-Age=0", "theme=dark; Path=/"):
        out = run_oracle("insecure-cookies", OracleContext(
            {"exposure_probes": [{"path": "/", "status": 200, "set_cookies": [c], "ex_index": 0}]}, ex_http))
        assert out.result.verdict == "fail", c
    # HttpOnly present on HTTP -> clean (Secure not required on plain HTTP); on HTTPS Secure required.
    good_http = run_oracle("insecure-cookies", OracleContext(
        {"exposure_probes": [{"path": "/", "status": 200, "set_cookies": ["session=abc123; HttpOnly"], "ex_index": 0}]},
        ex_http))
    assert good_http.result.verdict == "fail"
    bad_https = run_oracle("insecure-cookies", OracleContext(
        {"exposure_probes": [{"path": "/login", "status": 200, "set_cookies": ["session=abc123; HttpOnly"], "ex_index": 0}]},
        ex_https))
    assert bad_https.result.verdict == "pass" and "Secure" in bad_https.result.detail


@pytest.mark.parametrize("lib,ver,want_pass,cve_fragment", [
    ("jquery", "1.0.2", False, ""),
    ("jquery", "1.0.3", True, "CVE-2020-11023"),
    ("jquery", "1.12.4", True, "CVE-2020-11022"),
    ("jquery", "3.4.1", True, "CVE-2020-11023"),
    ("jquery", "3.5.0", False, ""),
    ("jquery", "3.7.1", False, ""),
    ("bootstrap", "3.4.0", True, "CVE-2019-8331"),
    ("bootstrap", "3.4.1", False, ""),
    ("bootstrap", "4.3.0", True, "CVE-2019-8331"),
    ("bootstrap", "4.3.1", False, ""),
    ("bootstrap", "4.4.0", False, ""),
    ("lodash", "4.17.20", True, "CVE-2021-23337"),
    ("lodash", "4.17.21", False, ""),
])
def test_known_cve_js_version_boundaries(lib, ver, want_pass, cve_fragment):
    banners = {
        "jquery": f"/*! jQuery v{ver} | OpenJS Foundation */ !function(){{}}",
        "bootstrap": f"/*! Bootstrap v{ver} (https://getbootstrap.com/) */ function x(){{}}",
        "lodash": f"/**\n * lodash.js v{ver}\n */\nvar _ = function(){{}};",
    }
    body = banners[lib]
    ex = [_ex(f"http://lab.local/vendor/{lib}.min.js", 200, body)]
    out = run_oracle("known-cve-js", OracleContext(
        {"vendored_libs": [{"lib": lib, "version": "FORGED-DO-NOT-TRUST", "path": f"/vendor/{lib}.min.js",
                            "status": 200, "body": body, "ex_index": 0}]}, ex))
    assert (out.result.verdict == "pass") == want_pass, (lib, ver, out.result.detail)
    if want_pass:
        assert cve_fragment in out.result.detail


def test_known_cve_js_path_version_and_unversioned_fail():
    # Filename carries version even when minified body has no banner.
    ex = [_ex("http://lab.local/lib/jquery-3.4.1.min.js", 200, "!function(a,b){}(window)")]
    out = run_oracle("known-cve-js", OracleContext(
        {"vendored_libs": [{"lib": "jquery", "version": "", "path": "/lib/jquery-3.4.1.min.js",
                            "status": 200, "body": "!function(a,b){}(window)", "ex_index": 0}]}, ex))
    assert out.result.verdict == "pass"
    # Known library filename with NO version anywhere -> never guesses -> fail.
    out_u = run_oracle("known-cve-js", OracleContext(
        {"vendored_libs": [{"lib": "jquery", "version": "9.9.9", "path": "/js/jquery.min.js",
                            "status": 200, "body": "!function(a){}(window)", "ex_index": 0}]}, ex))
    assert out_u.result.verdict == "fail"


def test_open_redirect_only_exact_sentinel_host_3xx_passes():
    ex = [_ex("http://lab.local/?url=x", 302, "")]
    pb = get_playbook("open-redirect")
    base = {"path": "/", "request_path": "/?url=https://redirect-canary.invalid/cb",
            "param": "url", "sentinel": "https://redirect-canary.invalid/cb",
            "sentinel_host": "redirect-canary.invalid", "ex_index": 0}
    for status, loc in ((302, "/dashboard"), (302, "https://unrelated.example/x"),
                        (200, "https://redirect-canary.invalid/cb"),
                        (302, "https://redirect-canary.invalid.evil.example/phish")):
        p = {**base, "status": status, "location": loc}
        out = run_oracle("open-redirect", OracleContext({"redirect_probes": [p]}, ex))
        assert out.result.verdict == "fail", (status, loc, out.result.detail)
    # Protocol-relative redirect to sentinel host also proves external redirect.
    p = {**base, "status": 302, "location": "//redirect-canary.invalid/cb"}
    assert run_oracle("open-redirect", OracleContext({"redirect_probes": [p]}, ex)).result.verdict == "pass"


# --------------------------------------------------------------------------- #
#  4. End-to-end direct harness via real ScopedClient over MockTransport       #
# --------------------------------------------------------------------------- #
def _vulnerable_handler(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    # Redirect parameters: return target 302 Location verbatim (never followed by client).
    for qp in ("url", "redirect", "next"):
        val = request.url.params.get(qp)
        if val and val.startswith("https://redirect-canary.invalid"):
            return httpx.Response(302, headers={"Location": val}, text="Found")
    if path == "/.git/config":
        return httpx.Response(200, text="[core]\n\trepositoryformatversion = 0\n\tbare = false\n")
    if path == "/.git/HEAD":
        return httpx.Response(200, text="ref: refs/heads/master\n")
    if path == "/.env":
        return httpx.Response(200, text="APP_ENV=production\nAPP_KEY=live_secret_value_123\n")
    if path == "/api/secrets":
        return httpx.Response(200, json={"api_key": "real_secret_key_98765", "region": "local"})
    if path in ("/api/config", "/config.json"):
        return httpx.Response(200, json={"public": True})  # benign config must NOT confirm
    if path == "/actuator/env":
        return httpx.Response(200, json={"propertySources": []})
    if path == "/uploads/":
        return httpx.Response(200, text='<html><title>Index of /uploads/</title><a href="doc.txt">doc.txt</a></html>')
    if path in ("/uploads", "/vendor", "/vendor/"):
        return httpx.Response(404, text="no dir")
    if path == "/assets/vendor/jquery.min.js":
        return httpx.Response(200, text="/*! jQuery v3.4.1 | (c) OpenJS Foundation */ !function(w){}(window)")
    headers = {}
    if request.headers.get("origin") == "https://evil.example":
        headers["Access-Control-Allow-Origin"] = "https://evil.example"
        headers["Access-Control-Allow-Credentials"] = "true"
    if path in ("/", "/rest/user/login"):
        if path == "/rest/user/login":
            headers["Set-Cookie"] = "token=session-jwt-value; Path=/"
    html = '<html><head><script src="/assets/vendor/jquery.min.js"></script></head><body>Lab App</body></html>'
    headers["Content-Type"] = "text/html; charset=utf-8"
    if path in ("/vendor/", "/static/", "/assets/", "/files/"):
        return httpx.Response(404, text="not found")
    if path in ("/.hg/requires", "/.svn/entries", "/.env.local", "/.env.backup"):
        return httpx.Response(404, text="not found")
    return httpx.Response(200, headers=headers, text=html)


def _hardened_spa_handler(request: httpx.Request) -> httpx.Response:
    # Classic SPA catch-all: EVERYTHING is 200 HTML, with proper security headers + bare CORS '*'.
    if request.url.path == "/static/app.js":
        return httpx.Response(200, text="console.log('modern bundle ok');",
                              headers={"Content-Type": "application/javascript"})
    return httpx.Response(
        200,
        text='<html><head><script src="/static/app.js"></script></head><body><div id="root">SPA</div></body></html>',
        headers={
            "Content-Type": "text/html; charset=utf-8",
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "Access-Control-Allow-Origin": "*",
        })


ALL_BREADTH_SWEEP = BREADTH_IDS + ["dependency-vuln"]


@pytest.mark.asyncio
@pytest.mark.parametrize("pid", ALL_BREADTH_SWEEP)
async def test_direct_harness_end_to_end_vulnerable_fixture_emits_expected_confidence(pid):
    pb = get_playbook(pid)
    harness = build_default_harness()
    client = ScopedClient("http://fixture.local", allow_direct=True,
                          transport=httpx.MockTransport(_vulnerable_handler))
    try:
        res = await harness.run(pb, client, mode="direct", scan_id=SCAN_ID)
        outcome = harness.verify(pb, res)
        f = build_finding(SCAN_ID, pb, res, outcome)
        _assert_finding_contract(f, EXPECTED_CONF.get(pid, "confirmed"))
        # Evidence must point at the proving exchange (not a random last request):
        ep = (f.location.endpoint or "")
        if pid == "exposed-vcs":
            assert ".git/" in ep
        elif pid == "exposed-dotenv":
            assert ".env" in ep and "APP_ENV" in (f.evidence.response or "")
        elif pid == "sensitive-config":
            assert "/api/secrets" in ep and "public" not in ep
        elif pid in ("known-cve-js", "dependency-vuln"):
            assert "jquery" in ep.lower() and "CVE-" in f.oracle_result.detail
        elif pid == "open-redirect":
            assert "url=" in (f.evidence.request or "") and "redirect-canary.invalid" in (f.evidence.response or "")
        elif pid == "open-cors":
            assert "Access-Control-Allow-Credentials" in (f.evidence.response or "") or "allow-credentials" in (f.evidence.response or "").lower()
        # Offline MockTransport client made real recorded exchanges through ScopedClient.
        assert len(client.log) >= 1 and all(isinstance(e, Exchange) for e in client.log)
    finally:
        await client.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("pid", ALL_BREADTH_SWEEP)
async def test_direct_harness_end_to_end_hardened_spa_emits_zero_findings(pid):
    pb = get_playbook(pid)
    harness = build_default_harness()
    client = ScopedClient("http://spa.local", allow_direct=True,
                          transport=httpx.MockTransport(_hardened_spa_handler))
    try:
        res = await harness.run(pb, client, mode="direct", scan_id=SCAN_ID)
        outcome = harness.verify(pb, res)
        assert outcome.result.verdict != "pass", (pid, outcome.result.detail)
        f = build_finding(SCAN_ID, pb, res, outcome)
        assert f is None, f"{pid} produced a finding on hardened SPA catch-all target: {outcome.result}"
    finally:
        await client.aclose()


# --------------------------------------------------------------------------- #
#  5. Tool scope safety & path hygiene                                         #
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
@pytest.mark.parametrize("tool_name,args", [
    ("fetch_exposure_paths", {"paths": ["/.env"]}),
    ("probe_cors", {"paths": ["/"]}),
    ("probe_open_redirect", {"paths": ["/"], "params": ["url"]}),
    ("check_vendored_libs", {"paths": ["/a.js"]}),
])
async def test_exposure_tools_fail_closed_on_scope_errors(tool_name, args):
    from src.harness.toolbox import ToolContext

    class _ScopeFailClient:
        base_url = "http://lab.local"
        log = []

        async def get(self, _p, **_kw):
            raise ScopeProxyRequiredError("scope proxy required")

    for exc in (ScopeProxyRequiredError("no proxy"), OffScopeURLError("off scope")):
        class _C:
            base_url = "http://lab.local"
            log = []

            async def get(self, _p, **_kw):
                raise exc

        tool = build_default_toolbox().get(tool_name)
        ctx = ToolContext(client=_C(), blackboard={})
        with pytest.raises(type(exc)):
            await tool.func(ctx, args)


@pytest.mark.asyncio
async def test_fetch_exposure_paths_ignores_off_origin_url_strings():
    from src.harness.toolbox import ToolContext
    calls = []

    class _C:
        base_url = "http://lab.local"
        log = []

        async def get(self, p, **_kw):
            calls.append(p)
            return type("R", (), {"status_code": 404, "text": "no", "headers": {}})(), None

    tool = build_default_toolbox().get("fetch_exposure_paths")
    out = await tool.func(ToolContext(client=_C(), blackboard={}), {
        "paths": ["http://evil.example/.env", "//evil.example/.env", "not-a-path", "/.env"]})
    assert calls == ["/.env"] and out["fetched"] == 1


@pytest.mark.asyncio
async def test_open_redirect_discovers_params_preserves_others_and_caps_12():
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(str(req.url))
        if req.url.path == "/" and not req.url.query:
            links = "".join(f'<a href="/go?keep=1&next=/safe">x</a>' for _ in range(20))
            # Use varied params so discovery list exceeds 12 candidates.
            links = "".join(f'<a href="/p{i}?keep=1&redirect=/safe">x</a>' for i in range(20))
            return httpx.Response(200, text=links, headers={"Content-Type": "text/html"})
        if req.url.path.startswith("/p") and req.url.params.get("redirect", "").startswith(
            "https://redirect-canary.invalid"
        ):
            assert req.url.params.get("keep") == "1"  # non-target param preserved
            return httpx.Response(302, headers={"Location": req.url.params["redirect"]})
        return httpx.Response(200, text="ok")

    pb = get_playbook("open-redirect")
    harness = build_default_harness()
    client = ScopedClient("http://disc.local", allow_direct=True,
                          transport=httpx.MockTransport(handler))
    try:
        res = await harness.run(pb, client, mode="direct", scan_id=SCAN_ID)
        # 1 root discovery GET + <=12 probe GETs (hard cap, no fuzzing)
        probe_gets = [u for u in seen if u != "http://disc.local/"]
        assert 1 <= len(probe_gets) <= 12, len(probe_gets)
        out = harness.verify(pb, res)
        f = build_finding(SCAN_ID, pb, res, out)
        _assert_finding_contract(f, "confirmed")
        assert "redirect-canary.invalid" in (f.evidence.response or "")
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_stream_limit_bounds_body_and_preserves_default():
    big_banner = "/*! jQuery v3.4.1 */" + ("x" * (8 * 1024 * 1024))  # ~8 MiB body

    def handler(_req):
        return httpx.Response(200, text=big_banner, headers={"Content-Type": "application/javascript"})

    # Default (stream_limit=None): full body preserved (backward-compatible for existing oracles).
    c1 = ScopedClient("http://big.local", allow_direct=True, transport=httpx.MockTransport(handler))
    r1, ex1 = await c1.get("/big.js")
    assert len(r1.text) == len(big_banner) and len(ex1.response_body) == len(big_banner)
    await c1.aclose()

    # Bounded stream_limit: never buffers beyond limit into response or client.log.
    c2 = ScopedClient("http://big.local", allow_direct=True, transport=httpx.MockTransport(handler))
    r2, ex2 = await c2.get("/big.js", stream_limit=4096)
    assert len(ex2.response_body) < 4096 + 128
    assert len(r2.text.encode()) <= 4096
    assert len(c2.log[0].response_body) < 4096 + 128
    await c2.aclose()


@pytest.mark.asyncio
async def test_check_vendored_libs_extracts_banner_from_stream_capped_huge_js():
    # Simulate a huge multi-MB bundle via streaming transport so even streaming transport sees limits.
    async def big_stream():
        yield b"/*! jQuery v3.4.1 */" + (b"a" * 4096)
        yield b"b" * (4 * 1024 * 1024)  # 4 MiB tail that must NOT be fully buffered by client

    def handler(_req):
        return httpx.Response(200, content=big_stream(), headers={"Content-Type": "application/javascript"})

    client = ScopedClient("http://huge.local", allow_direct=True, transport=httpx.MockTransport(handler))
    try:
        from src.harness.toolbox import ToolContext
        ctx = ToolContext(client=client, blackboard={})
        tool = build_default_toolbox().get("check_vendored_libs")
        out = await tool.func(ctx, {"paths": ["/jquery.min.js"], "max_bundles": 1})
        assert out["identified"] == 1
        assert all(len(e.response_body) < 262144 + 200 for e in client.log)
        res_out = run_oracle("known-cve-js", OracleContext(ctx.blackboard, client.log))
        assert res_out.result.verdict == "pass" and "jquery" in res_out.result.detail.lower()
    finally:
        await client.aclose()
