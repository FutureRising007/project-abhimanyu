"""Guard: shared/constants.json lists must match the real registry and JSON schemas.

Reads the registry from a CLEAN subprocess so test-only oracles can never pollute the
set even if a future test forgets to clean up, with a hard subprocess timeout.
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys

_AGENTS_DIR = pathlib.Path(__file__).resolve().parents[1]
_ROOT = _AGENTS_DIR.parent
_CONSTANTS = _ROOT / "shared" / "constants.json"
_FINDING_SCHEMA = _ROOT / "shared" / "finding.schema.json"


def _consts() -> dict:
    return json.loads(_CONSTANTS.read_text(encoding="utf-8"))


def test_constants_oracle_ids_match_registry():
    proc = subprocess.run(
        [sys.executable, "-c",
         "from src.harness.oracles import ORACLES; import json; print(json.dumps(sorted(ORACLES)))"],
        cwd=_AGENTS_DIR, capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 0, f"could not import registry: {proc.stderr}"
    registered = set(json.loads(proc.stdout))
    declared = set(_consts()["oracle_ids"])
    assert declared == registered, (
        f"constants.json oracle_ids drifted from the registry; "
        f"declared-only={sorted(declared - registered)} "
        f"registered-only={sorted(registered - declared)}"
    )


def test_finding_schema_confirmed_oracle_enum_matches_constants():
    consts = _consts()
    schema = json.loads(_FINDING_SCHEMA.read_text(encoding="utf-8"))
    cond = schema["allOf"][0]["then"]["properties"]["oracle_result"]
    enum_ids = cond["properties"]["oracle"]["enum"]
    assert set(enum_ids) == set(consts["oracle_ids"])
    assert len(enum_ids) == len(consts["oracle_ids"])  # no duplicate enum entries


def test_constants_streams_and_event_kinds_sync():
    from rts_contracts import EventKind, event_stream
    consts = _consts()
    streams = consts["streams"]["job_streams"]
    assert set(consts["event_kinds"]) == {e.value for e in EventKind}
    tmpl = consts["streams"]["event_stream_template"]
    assert tmpl.format(scan_id="abc") == "events:scan:abc"
    assert event_stream("abc") == tmpl.format(scan_id="abc")
    for squad, stream in streams.items():
        assert stream.startswith(consts["streams"]["job_stream_prefix"])


def test_all_registered_oracles_report_own_id_and_fail_on_empty_context():
    # LOW-04 #3: run in a clean subprocess with timeout so test monkeypatching of ORACLES
    # can never pollute it; catches hardcoded wrong oracle name strings / copy-paste bugs
    # and verifies HIGH-01 empty-blackboard fail-closed invariant for all 16 oracles.
    code = (
        "from src.harness.oracles import ORACLES, OracleContext\n"
        "import json\n"
        "bad = []\n"
        "for name, fn in sorted(ORACLES.items()):\n"
        "    r = fn(OracleContext({}, []))\n"
        "    res = getattr(r, 'result', None)\n"
        "    if res is None or res.oracle != name or res.verdict != 'fail':\n"
        "        bad.append([name, None if res is None else [res.oracle, res.verdict]])\n"
        "print(json.dumps(bad))\n"
    )
    proc = subprocess.run([sys.executable, "-c", code], cwd=_AGENTS_DIR,
                          capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr
    bad = json.loads(proc.stdout.strip().splitlines()[-1])
    assert bad == [], f"oracle registry name/empty-context mismatches: {bad}"


def test_real_playbooks_reference_canonical_oracles():
    sys.path.insert(0, str(_AGENTS_DIR)) if str(_AGENTS_DIR) not in sys.path else None
    from src.harness.loader import load_playbooks
    oracle_ids = set(_consts()["oracle_ids"])
    pbs, errors = load_playbooks(use_cache=False, return_errors=True)
    assert errors == [], f"playbook load errors: {errors}"
    for pid, pb in pbs.items():
        if pb.open_ended:
            # Open-ended playbooks name an oracle battery instead of one verification_oracle.
            for oid in (pb.verification_oracles or []):
                assert oid == "*" or oid in oracle_ids, (pid, oid)
        else:
            assert pb.verification_oracle.type in oracle_ids, (pid, pb.verification_oracle.type)
