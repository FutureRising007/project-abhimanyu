"""Contract tests for the agents service.

Validate that the Python Pydantic models and the canonical /shared JSON schemas
agree, and enforce the discovery-&-proof-only guardrail.
"""

from __future__ import annotations

import json

import pytest
from pydantic import ValidationError
from rts_contracts import (
    Event,
    Evidence,
    Finding,
    Job,
    OracleResult,
    Surface,
    constants,
    event_schema,
    event_stream,
    finding_schema,
    job_schema,
    job_stream,
)


def test_schemas_load_and_parse():
    for schema in (finding_schema(), job_schema(), event_schema()):
        assert isinstance(schema, dict)
        assert schema.get("$schema", "").startswith("https://json-schema.org/")


def test_finding_round_trips():
    f = Finding(
        id="11111111-1111-1111-1111-111111111111",
        scan_id="22222222-2222-2222-2222-222222222222",
        type="jwt-alg-none",
        squad="Identity",
        confidence="confirmed",
        location={"host": "localhost:3000", "endpoint": "/rest/user/whoami"},
        evidence={"request": "GET /rest/user/whoami", "response": "200 OK"},
        oracle_result={"oracle": "forged-token-accept", "verdict": "pass"},
        owasp_ref="API2:2023-Broken Authentication",
    )
    reparsed = Finding.model_validate(json.loads(f.model_dump_json()))
    assert reparsed.confidence == "confirmed"
    assert reparsed.squad == "Identity"


def test_confidence_is_constrained():
    with pytest.raises(Exception):
        Finding(
            id="x", scan_id="y", type="t", squad="Identity", confidence="definitely-maybe",
            location={}, evidence={},
        )


def test_confirmed_requires_passing_oracle():
    # Ground rule #2: `confirmed` must be backed by a passing non-LLM oracle. Make a
    # false "confirmed" structurally impossible — no oracle, or a non-pass verdict, is rejected.
    with pytest.raises(Exception):
        Finding(id="x", scan_id="y", type="t", squad="Identity", confidence="confirmed",
                location={}, evidence={})
    with pytest.raises(Exception):
        Finding(id="x", scan_id="y", type="t", squad="Identity", confidence="confirmed",
                location={}, evidence={},
                oracle_result={"oracle": "forged-token-accept", "verdict": "inconclusive"})
    # `potential` is unconstrained: detection-only findings may carry an inconclusive oracle.
    f = Finding(id="x", scan_id="y", type="t", squad="SupplyChain", confidence="potential",
                location={}, evidence={},
                oracle_result={"oracle": "dangling-claim", "verdict": "inconclusive"})
    assert f.confidence == "potential"


def test_confirmed_rejects_unknown_oracle_id():
    for bad in ("totally-fake-oracle", "forged_token_accept", "o"):
        with pytest.raises(ValidationError):
            Finding(id="x", scan_id="y", type="t", squad="Identity", confidence="confirmed",
                    location={"endpoint": "/x"}, evidence={"request": "r", "response": "s"},
                    oracle_result={"oracle": bad, "verdict": "pass"})
    # Schema's conditional enum and constants.json oracle_ids must stay identical.
    cond = finding_schema()["allOf"][0]["then"]["properties"]["oracle_result"]
    enum_ids = cond["properties"]["oracle"]["enum"]
    assert set(enum_ids) == set(constants()["oracle_ids"])


def test_location_and_evidence_required_like_schema():
    for missing in ("location", "evidence"):
        d = {"id": "x", "scan_id": "y", "type": "t", "squad": "WebExploit",
             "confidence": "potential", "location": {}, "evidence": {}}
        d.pop(missing)
        with pytest.raises(ValidationError):
            Finding.model_validate(d)


def test_open_models_preserve_extra_keys_like_schemas():
    o = OracleResult(oracle="x", verdict="pass", details={"a": 1}, evidence_ref="ex1")
    assert o.model_dump()["details"] == {"a": 1} and o.model_dump()["evidence_ref"] == "ex1"
    ev = Evidence(request="r", curl="curl http://t")
    assert ev.model_dump()["curl"] == "curl http://t"
    s = Surface(kind="Endpoint", value="/x", method="GET")
    assert s.model_dump()["method"] == "GET"


def test_job_and_stream_names():
    j = Job(scan_id="s", node_id="n", surface={"kind": "Endpoint", "value": "/login"})
    assert j.surface.kind == "Endpoint"
    assert job_stream("Identity") == "tasks:identity"
    assert event_stream("abc") == "events:scan:abc"
    for bad in ("Synthesis", "NotASquad", ["Identity"], 123):
        with pytest.raises(ValueError):
            job_stream(bad)


def test_event_builds():
    e = Event(ts="2026-12-26T00:00:00Z", actor="agent:Identity#1", kind="probe", data={"url": "/login"})
    assert e.kind.value == "probe"
    s = Event(ts="2026-12-26T00:00:00Z", actor="agent:Identity#1", kind="thought", data="probing")
    assert s.data == "probing"
    # `data` is required and constrained to object|string by event.schema.json.
    with pytest.raises(ValidationError):
        Event(ts="2026-12-26T00:00:00Z", actor="a", kind="status")
    with pytest.raises(ValidationError):
        Event(ts="2026-12-26T00:00:00Z", actor="a", kind="status", data=None)
    with pytest.raises(ValidationError):
        Event(ts="2026-12-26T00:00:00Z", actor="a", kind="status", data=[1, 2])


# GUARDRAIL: discovery & proof only — no remediation-shaped fields anywhere.
def test_no_remediation_fields_in_schemas():
    banned = ("fix", "patch", "remediation", "remediate", "autopatch", "auto_patch")
    for schema in (finding_schema(), job_schema(), event_schema()):
        blob = json.dumps(schema).lower()
        for word in banned:
            assert f'"{word}"' not in blob, f"banned remediation key {word!r} found in a schema"
