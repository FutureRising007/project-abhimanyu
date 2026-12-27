"""Smoke + contract tests for the scanner service."""

from __future__ import annotations

import src  # the scanner package
from rts_contracts import Surface, constants


def test_scanner_package_imports():
    assert src.__version__


def test_node_kinds_present_for_graph():
    # The scanner emits these node kinds into the attack-surface graph.
    kinds = constants()["node_kinds"]
    for k in ("Host", "Endpoint", "CodeFile", "CodeSink", "AuthIdentity", "Secret", "AIEndpoint"):
        assert k in kinds


def test_surface_rejects_unknown_kind():
    import pytest

    with pytest.raises(Exception):
        Surface(kind="NotARealKind")
