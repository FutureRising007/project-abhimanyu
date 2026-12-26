"""Playbook schema + loader tests."""
from __future__ import annotations

import pytest
from src.harness import load_playbooks, get_playbook, Playbook


def test_loads_bola_playbook():
    pbs = load_playbooks()
    assert "bola-cross-tenant" in pbs
    pb = pbs["bola-cross-tenant"]
    assert isinstance(pb, Playbook)
    assert pb.squad == "SaaSLogic"
    assert pb.surface_match.trigger == "object_id_in_path"
    assert pb.verification_oracle.type == "multi-session-diff"
    assert "read_basket" in pb.tools
    assert pb.direct_sequence  # has a deterministic path


def test_direct_sequence_uses_blackboard_refs():
    pb = get_playbook("bola-cross-tenant")
    last = pb.direct_sequence[-1]
    assert last.tool == "read_basket"
    assert last.args["basket_id"] == {"$ref": "b.basket_id"}


def test_confidence_mapping():
    pb = get_playbook("bola-cross-tenant")
    assert pb.confidence_for("pass") == "confirmed"
    assert pb.confidence_for("inconclusive") == "potential"
    assert pb.confidence_for("fail") is None


def test_missing_playbook_raises():
    with pytest.raises(KeyError):
        get_playbook("does-not-exist")
