"""Docs-as-code guard: playbook YAML examples in README docs must pass real validation."""
from __future__ import annotations

import pathlib
import re

import yaml

from rts_contracts import constants
from src.harness.loader import load_playbook, validate_playbook_tools
from src.harness.models import Playbook
from src.squads import build_default_toolbox

_ROOT = pathlib.Path(__file__).resolve().parents[2]


def _playbook_yaml_blocks(doc_path: pathlib.Path) -> list[dict]:
    text = doc_path.read_text(encoding="utf-8")
    blocks = re.findall(r"```yaml\s*\n(.*?)```", text, re.S)
    out = []
    for b in blocks:
        d = yaml.safe_load(b)
        if isinstance(d, dict) and "verification_oracle" in d and "direct_sequence" in d:
            out.append(d)
    return out


def test_playbooks_readme_example_validates_and_tools_exist(tmp_path):
    doc = _ROOT / "playbooks" / "README.md"
    blocks = _playbook_yaml_blocks(doc)
    assert len(blocks) >= 1, "playbooks/README.md must contain a concrete playbook YAML example"
    oracle_ids = set(constants()["oracle_ids"])
    tb = build_default_toolbox()
    for i, d in enumerate(blocks):
        f = tmp_path / f"doc-{i}.yaml"
        f.write_text(yaml.safe_dump(d, sort_keys=False), encoding="utf-8")
        pb = load_playbook(f)  # real loader path (Playbook.model_validate + oracle check)
        assert isinstance(pb, Playbook)
        assert pb.verification_oracle.type in oracle_ids
        validate_playbook_tools(pb, tb)


def test_build_md_worked_example_validates():
    blocks = _playbook_yaml_blocks(_ROOT / "BUILD.md")
    assert len(blocks) >= 1, "BUILD.md worked playbook example missing direct_sequence block"
    for d in blocks:
        pb = Playbook.model_validate(d)
        assert pb.verification_oracle.type in set(constants()["oracle_ids"])
