"""Permanent cross-language contract matrix (MED-04, LOW-05 #7, LOW-06 #2).

Asserts Pydantic (`rts_contracts`) == JSON Schema (`finding.schema.json` /
`event.schema.json`) on every accept and reject case, without needing `jsonschema`
installed in the runtime venv. Go `Finding.Validate()` parity on the oracle/shape
cases is enforced in `shared/finding_matrix_test.go`.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from rts_contracts import Event, Finding, Job, job_stream
from _schema_helper import event_schema, finding_schema, job_schema, validate_schema

_ROOT = Path(__file__).resolve().parents[2]
_CANON_ORACLE = json.loads(
    (_ROOT / "shared" / "constants.json").read_text(encoding="utf-8")
)["oracle_ids"][0]

_BASE: dict[str, Any] = {
    "id": "11111111-1111-1111-1111-111111111111",
    "scan_id": "22222222-2222-2222-2222-222222222222",
    "type": "bola-cross-tenant",
    "squad": "SaaSLogic",
    "confidence": "confirmed",
    "location": {"host": "http://t:3000", "endpoint": "GET /rest/basket/2"},
    "evidence": {"request": "GET /rest/basket/2 HTTP/1.1", "response": "HTTP/1.1 200"},
    "oracle_result": {"oracle": _CANON_ORACLE, "verdict": "pass", "detail": "ok"},
    "created_at": "2026-12-25T10:00:00Z",
}


def _merge(**over) -> dict[str, Any]:
    d = dict(_BASE)
    for k, v in over.items():
        if v is _DELETE:  # type: ignore[misc]
            d.pop(k, None)
        else:
            d[k] = v
    return d


_DELETE = object()


@pytest.mark.parametrize("name,doc,want", [
    ("confirmed+pass valid", _BASE, True),
    ("confirmed+pass canonical last oracle id", _merge(
        oracle_result={"oracle": json.loads((_ROOT / "shared" / "constants.json").read_text(encoding="utf-8"))["oracle_ids"][-1],
                       "verdict": "pass"}), True),
    ("confirmed no oracle_result", _merge(oracle_result=_DELETE), False),
    ("confirmed verdict null", _merge(oracle_result={"oracle": _CANON_ORACLE, "verdict": None}), False),
    ("confirmed verdict fail", _merge(oracle_result={"oracle": _CANON_ORACLE, "verdict": "fail"}), False),
    ("confirmed verdict inconclusive", _merge(oracle_result={"oracle": _CANON_ORACLE, "verdict": "inconclusive"}), False),
    ("confirmed unknown oracle", _merge(oracle_result={"oracle": "totally-fake-oracle", "verdict": "pass"}), False),
    ("confirmed stale underscore id", _merge(oracle_result={"oracle": "forged_token_accept", "verdict": "pass"}), False),
    ("confirmed bad squad", _merge(squad="NotASquad"), False),
    ("confirmed empty type", _merge(type=""), False),
    ("confirmed empty id", _merge(id=""), False),
    ("confirmed empty scan_id", _merge(scan_id=""), False),
    ("non-strict RFC3339 space timestamp", _merge(created_at="2026-12-25 10:00:00Z"), False),
    ("invalid calendar date 2026-02-30", _merge(created_at="2026-02-30T00:00:00Z"), False),
    ("potential without oracle_result", _merge(confidence="potential", oracle_result=_DELETE), True),
    ("potential with inconclusive canonical", _merge(
        confidence="potential", oracle_result={"oracle": _CANON_ORACLE, "verdict": "inconclusive"}), True),
    ("extra forbidden remediation key", _merge(remediation="patch the route"), False),
    ("extra forbidden patch key", _merge(fix="update auth"), False),
    ("extra forbidden location key", _merge(location={"endpoint": "/x", "fix": "patch"}), False),
    ("negative line rejected", _merge(location={"file": "a.js", "line": -1}), False),
    ("string line '5' rejected (no lax str->int coercion)", _merge(location={"line": "5"}), False),
    ("bool line True rejected (no bool->1 coercion)", _merge(location={"line": True}), False),
    ("whole float line 2.0 accepted per Draft 2020-12", _merge(location={"line": 2.0}), True),
    ("fractional line 2.5 rejected", _merge(location={"line": 2.5}), False),
    ("missing location rejected", _merge(location=_DELETE), False),
    ("missing evidence rejected", _merge(evidence=_DELETE), False),
])
def test_finding_pydantic_matches_json_schema(name: str, doc: dict, want: bool):
    schema_ok = validate_schema(doc, finding_schema())
    try:
        Finding.model_validate(doc)
        pyd_ok = True
    except ValidationError:
        pyd_ok = False
    assert schema_ok == want, f"JSON Schema mismatch on {name}: got {schema_ok}, want {want}"
    assert pyd_ok == want, f"Pydantic mismatch on {name}: got {pyd_ok}, want {want}"


@pytest.mark.parametrize("name,doc,want", [
    ("valid object data", {"ts": "2026-12-25T10:00:00Z", "actor": "a", "kind": "status", "data": {"x": 1}}, True),
    ("valid string data", {"ts": "2026-12-25T10:00:00Z", "actor": "a", "kind": "thought", "data": "hello"}, True),
    ("missing data rejected", {"ts": "2026-12-25T10:00:00Z", "actor": "a", "kind": "status"}, False),
    ("null data rejected", {"ts": "2026-12-25T10:00:00Z", "actor": "a", "kind": "status", "data": None}, False),
    ("int data rejected", {"ts": "2026-12-25T10:00:00Z", "actor": "a", "kind": "status", "data": 123}, False),
    ("list data rejected", {"ts": "2026-12-25T10:00:00Z", "actor": "a", "kind": "status", "data": [1]}, False),
    ("bad kind rejected", {"ts": "2026-12-25T10:00:00Z", "actor": "a", "kind": "bogus", "data": {}}, False),
])
def test_event_pydantic_matches_json_schema(name: str, doc: dict, want: bool):
    schema_ok = validate_schema(doc, event_schema())
    try:
        ev = Event.model_validate(doc)
        round_trip = ev.model_dump(mode="json")
        round_trip_ok = validate_schema(round_trip, event_schema())
        pyd_ok = True
    except ValidationError:
        pyd_ok = False
        round_trip_ok = False
    assert schema_ok == want and pyd_ok == want and round_trip_ok == want, name


@pytest.mark.parametrize("budget,want", [
    ({"max_tokens": 10, "max_seconds": 30}, True),
    ({"max_tokens": "10"}, False),
    ({"max_tokens": True}, False),
    ({"max_seconds": 5.0}, True),
    ({"max_seconds": 2.5}, False),
    ({"max_requests": -1}, False),
    ({"max_requests": None}, True),
])
def test_job_pydantic_matches_json_schema(budget: dict, want: bool):
    doc = {"scan_id": "s", "node_id": "n",
           "surface": {"kind": "Endpoint", "value": "/x", "tags": ["api"]}, "budget": budget}
    schema_ok = validate_schema(doc, job_schema())
    try:
        Job.model_validate(doc)
        pyd_ok = True
    except ValidationError:
        pyd_ok = False
    assert schema_ok == want and pyd_ok == want, (doc, schema_ok, pyd_ok)


def test_job_stream_guard_rejects_non_str_unhashable_and_synthesis_with_valueerror():
    assert job_stream("Identity") == "tasks:identity"
    for bad in (["Identity"], {"squad": "Identity"}, 123, None, "Synthesis", "UnknownSquad", ""):
        with pytest.raises(ValueError):
            job_stream(bad)  # type: ignore[arg-type]


def test_extra_allow_models_preserve_extra_keys_on_round_trip():
    from rts_contracts import Evidence, OracleResult, Surface
    ev = Evidence.model_validate({"request": "r", "custom_detail": {"k": 1}})
    assert ev.model_dump()["custom_detail"] == {"k": 1}
    o = OracleResult.model_validate({"oracle": "auth-success", "verdict": "pass", "details": [1, 2]})
    assert o.model_dump()["details"] == [1, 2]
    s = Surface.model_validate({"kind": "Endpoint", "value": "/x", "method": "GET"})
    assert s.model_dump()["method"] == "GET"


def test_schema_sql_enforces_nonempty_canonical_pass_and_no_remediation():
    sql = (_ROOT / "infra" / "postgres" / "schema.sql").read_text(encoding="utf-8")
    # Non-empty oracle + pass verdict in BOTH inline and migration definitions.
    assert sql.count("COALESCE(oracle_result->>'oracle', '') <> ''") >= 2
    assert sql.count("COALESCE(oracle_result->>'verdict', '') = 'pass'") >= 2
    assert "NOT VALID" in sql and "pg_constraint" in sql and "DO $$" in sql
    # Discovery & proof only (Rule 1): no remediation/fix/patch COLUMNS on findings table.
    import re
    tbl = sql.split("CREATE TABLE IF NOT EXISTS findings", 1)[1].split(");", 1)[0]
    cols = set(re.findall(r"^\s{4}([a-z_]+)\s+[A-Z]", tbl, re.MULTILINE))
    assert not (cols & {"remediation", "fix", "patch", "remediation_plan", "fix_suggestion"}), cols
    assert "remediation" not in Finding.model_fields and "fix" not in Finding.model_fields
