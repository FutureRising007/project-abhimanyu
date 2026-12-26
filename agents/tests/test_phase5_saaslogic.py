"""Phase 5 SaaSLogic + flagships: new oracles, pure scanners, playbooks, tools."""
from __future__ import annotations

from src.harness import load_playbooks
from src.harness.oracles import ORACLES, OracleContext, run_oracle
from src.squads import build_default_toolbox
from src.squads.identity import scan_nhi_text
from src.squads.saaslogic import scan_bundle_text


def _ctx(bb):
    return OracleContext(blackboard=bb, exchanges=[], playbook_id="x")


# ---- oracles ---- #
def test_introspection_dump():
    # HIGH-13 13b: a real schema dump requires types WITH field definitions (has_fields).
    assert run_oracle("introspection-dump", _ctx({"graphql": {"has_schema": True,
        "has_fields": True, "type_count": 42, "status": 200}})).result.verdict == "pass"
    # Types present but no field definitions / HTTP 200 -> partial disclosure -> potential.
    assert run_oracle("introspection-dump", _ctx({"graphql": {"has_schema": False,
        "has_fields": False, "type_count": 2, "status": 200}})).result.verdict == "inconclusive"
    assert run_oracle("introspection-dump", _ctx({"graphql": {"has_schema": False,
        "status": 400}})).result.verdict == "fail"
    # No probe recorded -> fail (HIGH-01), not 'inconclusive'.
    assert run_oracle("introspection-dump", _ctx({})).result.verdict == "fail"


def test_tenant_leak():
    assert run_oracle("tenant-leak", _ctx({"tenant": {"visible": True, "status": 200,
        "actor_user": 5, "victim_user": 6}})).result.verdict == "pass"
    assert run_oracle("tenant-leak", _ctx({"tenant": {"visible": False, "status": 200}})).result.verdict == "fail"
    # No plant/read recorded -> fail (HIGH-01), not 'inconclusive'.
    assert run_oracle("tenant-leak", _ctx({})).result.verdict == "fail"


def test_baas_exposure():
    # detection only -> potential (inconclusive)
    assert run_oracle("baas-exposure", _ctx({"baas": {"found": True, "provider": "supabase",
        "key_type": "anon-key", "endpoint": "https://x.supabase.co",
        "live_cross_tenant": False}})).result.verdict == "inconclusive"
    # live cross-tenant read -> confirmed
    assert run_oracle("baas-exposure", _ctx({"baas": {"found": True, "provider": "supabase",
        "live_cross_tenant": True, "endpoint": "https://x.supabase.co"}})).result.verdict == "pass"
    assert run_oracle("baas-exposure", _ctx({"baas": {"found": False}})).result.verdict == "fail"


def test_nhi_token():
    assert run_oracle("nhi-token", _ctx({"nhi": {"found": True, "provider": "github",
        "token_type": "pat", "source": "GET /main.js", "live_pivot": False}})).result.verdict == "inconclusive"
    assert run_oracle("nhi-token", _ctx({"nhi": {"found": True, "provider": "aws",
        "live_pivot": True}})).result.verdict == "pass"
    assert run_oracle("nhi-token", _ctx({"nhi": {"found": False}})).result.verdict == "fail"


# ---- pure scanners ---- #
def test_scan_bundle_text():
    bundle = ('const SUPABASE_URL="https://abcdefghijklmnop.supabase.co";'
              'const KEY="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoiYW5vbiJ9.abcdefghijklmnop";')
    hit = scan_bundle_text(bundle)
    assert hit["found"] and hit["provider"] == "supabase" and hit["key_type"] == "anon-key"
    assert scan_bundle_text("const x = 1; // nothing here")["found"] is False


def test_scan_nhi_text():
    hit = scan_nhi_text('token = "ghp_' + "A" * 36 + '"')
    assert hit["found"] and hit["provider"] == "github"
    assert scan_nhi_text("harmless code")["found"] is False


# ---- playbooks ---- #
SAASLOGIC_IDS = {"graphql-introspection", "tenant-isolation", "baas-keyleak", "nhi-pivot"}


def test_saaslogic_playbooks_load_and_reference_known_oracles():
    pbs = load_playbooks()
    assert SAASLOGIC_IDS <= set(pbs), f"missing: {SAASLOGIC_IDS - set(pbs)}"
    tb = build_default_toolbox()
    for pid in SAASLOGIC_IDS:
        pb = pbs[pid]
        assert pb.verification_oracle.type in ORACLES, f"{pid} -> unknown oracle"
        assert pb.direct_sequence, f"{pid} has no direct_sequence"
        for step in pb.direct_sequence:
            assert step.tool in tb.names(), f"{pid} -> unknown tool {step.tool}"
    # detection-only flagships default to potential
    assert pbs["baas-keyleak"].default_confidence == "potential"
    assert pbs["nhi-pivot"].default_confidence == "potential"


# ---- tools ---- #
def test_saaslogic_tools_registered():
    names = set(build_default_toolbox().names())
    # race_burst was removed with the double-spend oracle (HIGH-13 13e).
    assert {"graphql_introspect", "scan_client_bundle",
            "plant_and_crossread", "scan_nhi_token"} <= names
    assert "race_burst" not in names
