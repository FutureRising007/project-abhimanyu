"""The generic execution harness (Phase 2).

The force multiplier: every attack after this is a playbook (config) + a set of
tools registered in a toolbox + an oracle in the registry — never a new subsystem.

Public surface:
    build_default_harness()                  -> a GenericHarness wired with the
                                                default toolbox + oracle registry
    GenericHarness.run(playbook, ...)        -> HarnessResult (agent or direct)
    GenericHarness.verify(playbook, result)  -> OracleOutcome
    load_playbook / load_playbooks           -> Playbook(s) from /playbooks
"""
from .core import GenericHarness, HarnessResult, build_default_harness
from .emitter import build_finding, build_findings, emit_finding, emit_findings
from .events import InMemoryEventSink, RedisEventSink, make_event
from .loader import clear_cache, get_playbook, load_playbook, load_playbooks, validate_playbook_tools
from .models import Playbook
from .oracles import OracleOutcome, ORACLES, register_oracle
from .toolbox import Tool, ToolContext, Toolbox

__all__ = [
    "GenericHarness", "HarnessResult", "build_default_harness",
    "build_finding", "build_findings", "emit_finding", "emit_findings",
    "InMemoryEventSink", "RedisEventSink", "make_event",
    "clear_cache", "get_playbook", "load_playbook", "load_playbooks", "validate_playbook_tools", "Playbook",
    "OracleOutcome", "ORACLES", "register_oracle",
    "Tool", "ToolContext", "Toolbox",
]
