"""Strict playbook model (typos/bad squad/bad oracle fail at load) + loader isolation."""
from __future__ import annotations

import pytest
from pydantic import ValidationError

from src.harness.loader import load_playbooks
from src.harness.models import Playbook

_GOOD = """\
id: {id}
squad: WebExploit
surface_match: {{trigger: login_form}}
objective: test
direct_sequence: [{{tool: search_probe}}]
verification_oracle: {{type: auth-success}}
"""


def _valid(**over):
    d = {"id": "x", "squad": "WebExploit", "surface_match": {"trigger": "t"},
         "objective": "o", "direct_sequence": [{"tool": "search_probe"}],
         "verification_oracle": {"type": "auth-success"}}
    d.update(over)
    return d


def test_extra_key_rejected():
    with pytest.raises(ValidationError):
        Playbook.model_validate({**_valid(), "steps": []})  # doc-style typo for direct_sequence


def test_bad_squad_rejected():
    with pytest.raises(ValidationError):
        Playbook.model_validate(_valid(squad="Nope"))


def test_unknown_oracle_rejected_at_load():
    with pytest.raises(ValidationError):
        Playbook.model_validate(_valid(verification_oracle={"type": "no-such-oracle"}))


def test_all_real_playbooks_load():
    pbs = load_playbooks(use_cache=False)
    known = {
        "baas-keyleak", "bola-cross-tenant", "cred-default", "dependency-confusion",
        "dependency-vuln", "encoding-jailbreak", "graphql-introspection", "jwt-alg-none",
        "mcp-tool-poisoning", "nhi-pivot", "path-traversal", "prompt-injection-indirect",
        "sqli-auth-bypass", "sqli-error-based", "subdomain-takeover", "tenant-isolation",
        "xss-reflected", "zero-click-exfil",
    }
    assert known <= set(pbs)
    assert len(pbs) >= len(known)


def test_direct_sequence_and_confidence_fields_validated():
    with pytest.raises(ValidationError):
        Playbook.model_validate(_valid(direct_sequence=[]))
    missing = _valid()
    del missing["direct_sequence"]
    with pytest.raises(ValidationError):
        Playbook.model_validate(missing)
    with pytest.raises(ValidationError):
        Playbook.model_validate(_valid(default_confidence="banana"))
    with pytest.raises(ValidationError):
        Playbook.model_validate(_valid(surface_match={"trigger": "   "}))


def test_loader_cache_invalidates_on_change_and_never_caches_missing_dir(tmp_path):
    from src.harness.loader import clear_cache
    missing = tmp_path / "not_yet_created"
    assert load_playbooks(missing) == {}
    missing.mkdir()
    (missing / "a.yaml").write_text(_GOOD.format(id="one"), encoding="utf-8")
    clear_cache()
    pbs1 = load_playbooks(missing)
    assert set(pbs1) == {"one"}
    # Add a second playbook with same dir path — mtime/size signature changes -> fresh load
    # without manual clear_cache (essential for long-lived workers).
    (missing / "b.yaml").write_text(_GOOD.format(id="two"), encoding="utf-8")
    pbs2 = load_playbooks(missing)
    assert set(pbs2) == {"one", "two"}


def test_loader_return_errors_reports_partial_load(tmp_path):
    (tmp_path / "good.yaml").write_text(_GOOD.format(id="ok"), encoding="utf-8")
    (tmp_path / "bad.yaml").write_text("[]\n", encoding="utf-8")
    pbs, errs = load_playbooks(tmp_path, use_cache=False, return_errors=True)
    assert set(pbs) == {"ok"} and len(errs) == 1


def test_validate_playbook_tools_catches_typos_before_run():
    from src.harness.loader import validate_playbook_tools
    from src.squads import build_default_toolbox
    tb = build_default_toolbox()
    good = Playbook.model_validate(_valid(
        tools=["search_probe"], direct_sequence=[{"tool": "search_probe"}]))
    validate_playbook_tools(good, tb)  # must not raise
    bad = Playbook.model_validate(_valid(
        tools=["no_such_tool"], direct_sequence=[{"tool": "search_probe"}]))
    with pytest.raises(ValueError, match="no_such_tool"):
        validate_playbook_tools(bad, tb)


def test_loader_isolates_bad_file_and_dedups(tmp_path):
    (tmp_path / "good.yaml").write_text(_GOOD.format(id="good-one"), encoding="utf-8")
    (tmp_path / "broken.yaml").write_text(": : not valid yaml : :\n\t- x", encoding="utf-8")
    (tmp_path / "empty.yaml").write_text("", encoding="utf-8")
    (tmp_path / "dupe.yaml").write_text(_GOOD.format(id="good-one"), encoding="utf-8")  # same id

    pbs = load_playbooks(tmp_path, use_cache=False)
    # The broken/empty files are skipped (not fatal); the duplicate id keeps the first.
    assert set(pbs) == {"good-one"}


def test_loader_cached_return_errors_and_caller_mutation_isolation(tmp_path):
    # MED-03: a cache hit must NOT lose return_errors=True error details, and callers
    # mutating the returned dict must not poison the process-wide cache.
    (tmp_path / "good.yaml").write_text(_GOOD.format(id="ok"), encoding="utf-8")
    (tmp_path / "bad.yaml").write_text("[]\n", encoding="utf-8")
    p1, e1 = load_playbooks(tmp_path, use_cache=True, return_errors=True)
    assert set(p1) == {"ok"} and len(e1) == 1
    # Second call with use_cache=True hits _CACHE — errors must still be reported.
    p2, e2 = load_playbooks(tmp_path, use_cache=True, return_errors=True)
    assert set(p2) == {"ok"} and e2 == e1
    # Mutating the returned dict must not alter cached contents.
    p2.clear()
    p3 = load_playbooks(tmp_path, use_cache=True)
    assert set(p3) == {"ok"}


def test_loader_skips_typo_tool_and_names_tool_and_file(tmp_path):
    bad_yaml = _GOOD.format(id="typo-tool").replace("tool: search_probe", "tool: no_such_tool_xyz")
    (tmp_path / "typo.yaml").write_text(bad_yaml, encoding="utf-8")
    pbs, errs = load_playbooks(tmp_path, use_cache=False, return_errors=True)
    assert pbs == {}
    assert len(errs) == 1 and "no_such_tool_xyz" in errs[0] and "typo.yaml" in errs[0]


@pytest.mark.asyncio
async def test_harness_run_rejects_unknown_tool_with_value_error():
    from src.harness.core import GenericHarness
    from src.harness.toolbox import Toolbox

    h = GenericHarness(Toolbox())  # empty toolbox — direct_sequence names a nonexistent tool
    pb = Playbook.model_validate(_valid(direct_sequence=[{"tool": "missing_tool_zzz"}]))

    class _C:
        log = []

    with pytest.raises(ValueError, match="missing_tool_zzz"):
        await h.run(pb, _C(), mode="direct")
