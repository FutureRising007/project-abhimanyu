"""Toolbox — the registry of tool implementations the harness exposes to agents.

A Tool is attack-agnostic plumbing: a name, an LLM-facing JSON-schema, and an async
implementation `func(ctx, args) -> dict`. Tools read/write a shared blackboard on the
ToolContext so oracles can later inspect what happened; the ScopedClient records every
HTTP exchange automatically (raw evidence).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Optional

from ..httpc import ScopedClient
from .events import EventSink, make_event


@dataclass
class ToolContext:
    client: ScopedClient
    blackboard: dict[str, Any]
    sink: Optional[EventSink] = None
    scan_id: Optional[str] = None
    actor: str = "agent"
    # Optional per-run budget (rts_contracts.Budget) and the recon Surface this run targets.
    # Kept as Any to avoid an import cycle; defaults keep all existing construction unchanged.
    budget: Optional[Any] = None
    surface: Optional[Any] = None
    # Mutable run-budget accounting state (set by the harness); None when unbudgeted.
    budget_state: Optional[Any] = None
    run_id: Optional[str] = None

    async def emit(self, kind: str, data: Any) -> None:
        if self.sink is not None:
            if self.run_id and isinstance(data, dict):
                data = {**data, "run_id": self.run_id}
            await self.sink.publish(make_event(kind, self.actor, data, self.scan_id))


ToolFunc = Callable[[ToolContext, dict[str, Any]], Awaitable[dict[str, Any]]]


@dataclass
class Tool:
    name: str
    description: str
    parameters: dict[str, Any]          # JSON schema for the LLM
    func: ToolFunc

    def spec(self) -> dict[str, Any]:
        return {"name": self.name, "description": self.description, "parameters": self.parameters}


class Toolbox:
    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> None:
        self._tools[tool.name] = tool

    def tool(self, name: str, description: str, parameters: dict[str, Any]):
        """Decorator form: @toolbox.tool("name", "desc", schema)"""
        def deco(func: ToolFunc) -> ToolFunc:
            self.register(Tool(name, description, parameters, func))
            return func
        return deco

    def get(self, name: str) -> Tool:
        if name not in self._tools:
            raise KeyError(f"unknown tool '{name}' (registered: {sorted(self._tools)})")
        return self._tools[name]

    def names(self) -> list[str]:
        return sorted(self._tools)

    def specs(self, names: list[str]) -> list[dict[str, Any]]:
        return [self.get(n).spec() for n in names]
