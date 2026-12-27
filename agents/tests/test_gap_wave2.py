"""Wave 2 gap-closure tests (docs §3.1/3.3/3.4/3.9/3.13/3.17).

Offline: oracles are pure; tools run through a real ScopedClient over httpx.MockTransport. The
JWT alg-confusion round-trip uses a mock server that verifies HS256 with the public-key bytes the
tool produces — proving the forge+replay path and the dependency-free JWK->PEM encoder.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json

import httpx
import pytest

from src.harness import get_playbook, load_playbooks
from src.harness.oracles import ORACLES, OracleContext, run_oracle
from src.httpc import Exchange, ScopedClient
from src.harness.toolbox import ToolContext
from src.squads import build_default_toolbox
from src.squads.identity import jwk_to_key_forms, _forge_hs256, _b64url_bytes

NEW_ORACLES = ["blind-sqli", "value-tamper", "csrf-missing", "upload-accepted"]
WAVE2_PLAYBOOKS = ["sqli-blind", "xxe", "upload", "value-tamper", "csrf", "jwt-alg-confusion"]


def _ex(url="http://lab.local/x", status=200, body=""):
    return Exchange(method="GET", url=url, status=status, request_headers={},
                    request_body=None, response_headers={}, response_body=body)


def _verdict(oid, bb, exchanges=None):
    ctx = OracleContext(blackboard=bb, exchanges=exchanges if exchanges is not None else [_ex()])
    return run_oracle(oid, ctx).result.verdict


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


# --------------------------------------------------------------------------- #
#  registry + empty-context fail                                               #
# --------------------------------------------------------------------------- #
def test_new_oracles_registered_and_fail_on_empty():
    for oid in NEW_ORACLES:
        assert oid in ORACLES
        assert run_oracle(oid, OracleContext(blackboard={}, exchanges=[])).result.verdict == "fail"


# --------------------------------------------------------------------------- #
#  oracle units                                                                #
# --------------------------------------------------------------------------- #
def test_blind_sqli_scaling_pass_potential_fail():
    scaling = {"blind_probes": [{"kind": "time", "A": 3, "B": 6, "ex_index": 0,
               "samples": {"0": [0.1, 0.12], "A": [3.1, 3.2], "B": [6.1, 6.0]}}]}
    assert _verdict("blind-sqli", scaling) == "pass"
    flat = {"blind_probes": [{"kind": "time", "A": 3, "B": 6, "ex_index": 0,
            "samples": {"0": [0.1], "A": [0.1], "B": [0.12]},
            "control_body": "x" * 100, "attack_body": "x" * 100}]}
    assert _verdict("blind-sqli", flat) == "fail"
    boolean = {"blind_probes": [{"kind": "time", "A": 3, "B": 6, "ex_index": 0,
               "samples": {"0": [0.1], "A": [0.1], "B": [0.11]},
               "control_body": "x" * 100, "attack_body": "x" * 400}]}
    assert _verdict("blind-sqli", boolean) == "inconclusive"


def test_value_tamper_pass_and_fail():
    ok = {"tamper": {"field": "price", "legit_value": 99, "tampered_value": 0.01,
          "readback_value": 0.01, "accepted": True, "ex_index": 0}}
    assert _verdict("value-tamper", ok) == "pass"
    owned = {"tamper": {"field": "price", "legit_value": 99, "tampered_value": 0.01,
             "readback_value": 99, "accepted": True, "ex_index": 0}}
    assert _verdict("value-tamper", owned) == "inconclusive"  # accepted but server kept its value


def test_csrf_missing_cookie_pass_and_header_fail():
    cookie = {"csrf": {"how": "cookie", "mutation_status": 200, "readback_changed": True,
              "csrf_token_present": False, "ex_index": 0}}
    assert _verdict("csrf-missing", cookie) == "pass"
    header = {"csrf": {"how": "bearer", "mutation_status": 200, "readback_changed": True,
              "csrf_token_present": False, "ex_index": 0}}
    assert _verdict("csrf-missing", header) == "fail"  # bearer auth is not CSRF-able


def test_upload_accepted_pass_and_benign_fail():
    ok = {"upload": {"nonce": "abc123", "upload_status": 201, "url": "/uploads/x.svg",
          "fetched_body": "<svg>abc123</svg>", "fetched_content_type": "image/svg+xml", "ex_index": 0}}
    assert _verdict("upload-accepted", ok) == "pass"
    txt = {"upload": {"nonce": "abc123", "upload_status": 201, "url": "/uploads/x.txt",
           "fetched_body": "abc123", "fetched_content_type": "text/plain", "ex_index": 0}}
    assert _verdict("upload-accepted", txt) == "inconclusive"  # retrievable but safe type


# --------------------------------------------------------------------------- #
#  JWK -> PEM encoder (pure)                                                    #
# --------------------------------------------------------------------------- #
def test_jwk_to_key_forms_shapes():
    n = _b64u(bytes(range(1, 129)))
    e = _b64u(b"\x01\x00\x01")
    forms = jwk_to_key_forms(n, e)
    assert len(forms) == 10  # 4 SPKI PEM + 4 PKCS1 PEM + 2 raw DER
    assert forms[0].startswith(b"-----BEGIN PUBLIC KEY-----")
    assert b"-----BEGIN RSA PUBLIC KEY-----" in forms[4]
    assert forms[8][0] == 0x30 and forms[9][0] == 0x30  # DER SEQUENCE tag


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
async def test_sqli_blind_probe_records_three_groups(monkeypatch):
    def handler(req):  # fast handler: no real delay -> oracle will NOT confirm
        return httpx.Response(200, text="ok")

    c = _client(handler, monkeypatch)
    ctx = ToolContext(client=c, blackboard={})
    await _tool("sqli_blind_probe").func(ctx, {"endpoint": "/items", "param": "id",
                                               "A": 2, "B": 3, "samples": 2})
    probe = ctx.blackboard["blind_probes"][0]
    assert set(probe["samples"].keys()) == {"0", "A", "B"}
    assert all(len(probe["samples"][k]) == 2 for k in ("0", "A", "B"))
    assert run_oracle("blind-sqli", OracleContext(blackboard=ctx.blackboard,
                      exchanges=c.log)).result.verdict == "fail"
    await c.aclose()


@pytest.mark.asyncio
async def test_xxe_probe_to_file_marker(monkeypatch):
    def handler(req):
        body = (req.content or b"").decode("utf-8", "replace")
        if "etc/passwd" in body:
            return httpx.Response(200, text="root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/:/usr/sbin/nologin\n")
        return httpx.Response(200, text="<r></r>")  # benign control entity

    c = _client(handler, monkeypatch)
    ctx = ToolContext(client=c, blackboard={})
    await _tool("xxe_probe").func(ctx, {"endpoint": "/parse", "target_file": "file:///etc/passwd"})
    assert run_oracle("file-marker", OracleContext(blackboard=ctx.blackboard,
                      exchanges=c.log)).result.verdict == "pass"
    await c.aclose()


@pytest.mark.asyncio
async def test_upload_probe_to_oracle(monkeypatch):
    def handler(req):
        if req.method == "POST":
            return httpx.Response(201, json={"status": "stored"})
        # serve the file back echoing its (nonce-bearing) path, with an inline content-type
        return httpx.Response(200, text=f"<svg><!-- {req.url.path} --></svg>",
                              headers={"content-type": "image/svg+xml"})

    c = _client(handler, monkeypatch)
    ctx = ToolContext(client=c, blackboard={})
    await _tool("upload_probe").func(ctx, {"endpoint": "/upload"})
    assert run_oracle("upload-accepted", OracleContext(blackboard=ctx.blackboard,
                      exchanges=c.log)).result.verdict == "pass"
    await c.aclose()


@pytest.mark.asyncio
async def test_tamper_probe_to_oracle(monkeypatch):
    def handler(req):
        body = json.loads(req.content or b"{}")
        return httpx.Response(200, json={"order_id": 1, "price": body.get("price"),
                                         "total": body.get("price")})

    c = _client(handler, monkeypatch)
    ctx = ToolContext(client=c, blackboard={})
    await _tool("tamper_probe").func(ctx, {"action_endpoint": "/api/order", "field": "price",
                                           "legit_value": 99, "tampered_value": 0.01})
    assert run_oracle("value-tamper", OracleContext(blackboard=ctx.blackboard,
                      exchanges=c.log)).result.verdict == "pass"
    await c.aclose()


@pytest.mark.asyncio
async def test_csrf_probe_cookie_to_oracle(monkeypatch):
    def handler(req):
        body = (req.content or b"").decode("utf-8", "replace")
        return httpx.Response(200, text=body)  # echo so the marker appears on readback

    c = _client(handler, monkeypatch)
    ctx = ToolContext(client=c, blackboard={"session": {"how": "cookie"}})
    await _tool("csrf_probe").func(ctx, {"mutation_endpoint": "/api/profile"})
    assert run_oracle("csrf-missing", OracleContext(blackboard=ctx.blackboard,
                      exchanges=c.log)).result.verdict == "pass"
    await c.aclose()


@pytest.mark.asyncio
async def test_jwt_alg_confusion_round_trip(monkeypatch):
    # Arbitrary (non-real) RSA JWK; the forge/verify round-trip only needs n,e to round-trip
    # through the SAME key-form encoder on both sides.
    n = _b64u(bytes(range(1, 129)))
    e = _b64u(b"\x01\x00\x01")
    server_secret = jwk_to_key_forms(n, e)[0]  # the first form the tool will try (SPKI PEM)
    # A real-looking RS256 token (signature need not verify — the tool only reads header/payload).
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "RS256", "typ": "JWT"}).encode()).rstrip(b"=").decode()
    pld = base64.urlsafe_b64encode(json.dumps({"user": "a", "role": "user"}).encode()).rstrip(b"=").decode()
    real_token = f"{hdr}.{pld}.cmVhbHJzMjU2c2ln"

    def handler(req):
        if req.url.path == "/jwks.json":
            return httpx.Response(200, json={"keys": [{"kty": "RSA", "n": n, "e": e}]})
        auth = req.headers.get("authorization", "")
        if not auth.lower().startswith("bearer "):
            return httpx.Response(401, json={"error": "unauthorized"})
        tok = auth[7:]
        parts = tok.split(".")
        if len(parts) != 3:
            return httpx.Response(401, json={"error": "bad"})
        try:
            h = json.loads(_b64url_bytes(parts[0]))
            p = json.loads(_b64url_bytes(parts[1]))
        except Exception:
            return httpx.Response(401, json={"error": "bad"})
        if str(h.get("alg")).upper() != "HS256":
            return httpx.Response(401, json={"error": "rs256 not accepted by this mock"})
        want = base64.urlsafe_b64encode(
            hmac.new(server_secret, f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest()
        ).rstrip(b"=").decode()
        if parts[2] == want and p.get("role") == "admin":
            return httpx.Response(200, json={"data": [{"secret": "crown-jewels"}]})
        return httpx.Response(401, json={"error": "bad sig"})

    c = _client(handler, monkeypatch)
    c.default_headers["Authorization"] = f"Bearer {real_token}"
    ctx = ToolContext(client=c, blackboard={})
    out = await _tool("jwt_alg_confusion_probe").func(
        ctx, {"jwks_endpoint": "/jwks.json", "protected_endpoint": "/vault"})
    assert out["accepted"] is True
    assert run_oracle("forged-token-accept", OracleContext(blackboard=ctx.blackboard,
                      exchanges=c.log)).result.verdict == "pass"
    await c.aclose()


# --------------------------------------------------------------------------- #
#  playbooks                                                                   #
# --------------------------------------------------------------------------- #
def test_wave2_playbooks_load_clean():
    pbs, errs = load_playbooks(use_cache=False, return_errors=True)
    assert errs == [], f"playbook load errors: {errs}"
    tb = build_default_toolbox()
    for pid in WAVE2_PLAYBOOKS:
        assert pid in pbs
        pb = get_playbook(pid)
        assert pb.verification_oracle.type in ORACLES
        for tname in pb.tools:
            tb.get(tname)
