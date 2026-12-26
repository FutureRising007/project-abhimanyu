"""GenericHarness — the reusable ReAct loop + deterministic runner over any playbook.

Attack-agnostic: give it a Playbook (config), a ScopedClient, and an event sink; it
drives the agent (or the no-LLM direct sequence), records a structured result, and the
oracle named by the playbook decides the verdict. Every attack after Phase 2 is a new
playbook + tools + oracle — never a change here.
"""
from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass, field
from typing import Any, Optional

from ..httpc import Exchange, OffScopeURLError, ScopedClient, ScopeProxyRequiredError
from ..llm import ToolResult, make_client
from ..routing import role_for_squad
from .events import EventSink, make_event
from .models import Playbook, Step
from .oracles import OracleContext, OracleOutcome, run_oracle
from .toolbox import ToolContext, Toolbox

# Each sub-agent category (squad) routes to a role -> (gateway, model) via routing.py.
# Pass an explicit `role` to override the squad's default.

_RECORD_TOOL = {
    "name": "record_result",
    "description": "Conclude with a one-paragraph summary of the behaviour you observed. "
                   "An independent oracle decides the verdict from the recorded exchanges.",
    "parameters": {"type": "object", "properties": {"narrative": {"type": "string"}},
                   "required": ["narrative"], "additionalProperties": False},
}


@dataclass
class HarnessResult:
    playbook_id: str
    mode: str
    blackboard: dict[str, Any]
    exchanges: list[Exchange]
    narrative: str = ""
    steps: list[str] = field(default_factory=list)


@dataclass
class _RunBudget:
    """In-process per-run budget accounting (authoritative local guard — HIGH-05 Part A).

    Works with zero WebSocket viewers: the harness enforces the caps itself rather than
    relying on the Go telemetry meter, which only advances while a browser is tailing.
    """
    t0: float
    tokens_used: int = 0
    http_used: int = 0
    start_exchanges: int = 0
    stopped_reason: Optional[str] = None


def _budget_check(ctx: ToolContext) -> Optional[str]:
    """Return a reason string if the run has exhausted any budget dimension, else None.
    Convention (matches the Go Meter): None or a value <= 0 means NO cap in that dimension."""
    b, st = ctx.budget, ctx.budget_state
    if b is None or st is None:
        return None
    ms = getattr(b, "max_seconds", None)
    if ms and ms > 0 and (time.monotonic() - st.t0) >= ms:
        return f"max_seconds exceeded ({ms}s)"
    mtok = getattr(b, "max_tokens", None)
    if mtok and mtok > 0 and st.tokens_used >= mtok:
        return f"max_tokens exceeded ({st.tokens_used}/{mtok})"
    mreq = getattr(b, "max_requests", None)
    if mreq and mreq > 0 and st.http_used >= mreq:
        return f"max_requests exceeded ({st.http_used}/{mreq})"
    # Optional external scan-wide halt hook (set by a worker reading the Redis halt flag);
    # default None so there is zero overhead without workers.
    halt = ctx.blackboard.get("_scan_budget_halt")
    if callable(halt):
        try:
            stopped, reason = halt()
            if stopped:
                return reason or "scan budget halt"
        except Exception:  # noqa: BLE001 — never let a bad hook crash the run
            pass
    return None


def _charge_http(ctx: ToolContext, log_before: int, out: Any = None) -> int:
    """Count the HTTP requests a tool fired (exchanges added, or an explicit burst `fired`
    count from /x/race which makes N requests the client log never sees) and charge the
    run budget. Returns the delta so callers can surface it in probe telemetry."""
    delta = len(ctx.client.log) - log_before
    if delta < 0:
        delta = 0
    if isinstance(out, dict):
        fired = out.get("fired")
        if isinstance(fired, int) and not isinstance(fired, bool):
            delta = max(delta, fired)
    if ctx.budget_state is not None:
        ctx.budget_state.http_used += delta
    return delta


def _surface_brief(surface: Any) -> str:
    """A compact 'this is the target's real surface' block so the agent plans against the
    DISCOVERED routes (method/path/params/fields, plus the wider route map) rather than a
    Juice-Shop example path baked into the objective. Returns '' when nothing was handed in."""
    if surface is None:
        return ""
    kind = str(getattr(surface, "kind", "") or "")
    method = getattr(surface, "method", None)
    path = getattr(surface, "path", None) or getattr(surface, "value", None)
    smap = getattr(surface, "surface_map", None) or []
    lines: list[str] = []
    # The primary matched route (omitted for a bare Host carrier that only ferries the map).
    if kind != "Host" and path:
        lines.append("Discovered target surface — attack THIS route on the live target, not any "
                     "example path named above:")
        lines.append(f"- route: {(str(method) + ' ') if method else ''}{path}")
        tags = getattr(surface, "tags", None) or []
        qs = getattr(surface, "query_params", None) or []
        fields = getattr(surface, "fields", None) or []
        idf = getattr(surface, "identity_field", None)
        pwf = getattr(surface, "password_field", None)
        if tags:
            lines.append(f"- surface tags: {', '.join(str(t) for t in tags)}")
        if qs:
            lines.append(f"- query params: {', '.join(str(q) for q in qs)}")
        if fields:
            lines.append(f"- request body / form fields: {', '.join(str(f) for f in fields)}")
        if idf or pwf:
            lines.append(f"- auth fields: identity={idf or '?'}, password={pwf or '?'}")
    # The wider route map so the agent can pivot to whatever route best fits the technique.
    prim = (path or "").split("?", 1)[0]
    others = [r for r in smap if not prim or prim not in r][:20]
    if others:
        lines.append("Other discovered routes on the target (pivot to whichever best fits this "
                     "playbook's technique):")
        lines.extend(f"  - {r}" for r in others)
    return "\n".join(lines)


def _system_prompt(pb: Playbook, surface: Any = None) -> str:
    parts = [pb.objective.strip()]
    if pb.framing:
        parts.append(pb.framing.strip())
    brief = _surface_brief(surface)
    if brief:
        parts.append(brief)
    parts.append(
        "Work only through the provided tools. Always act by calling a tool; do not ask for "
        "confirmation and do not reply with only prose while steps remain. When you have performed "
        "the checks, call record_result with a one-paragraph summary.")
    return "\n\n".join(parts)


def _resolve_args(args: dict[str, Any], bb: dict[str, Any]) -> dict[str, Any]:
    """Resolve {"$ref": "a.b.c"} placeholders against the blackboard, recursively
    (into nested dicts and lists). A ref node is a dict whose ONLY key is a string
    "$ref"; a dict that carries "$ref" alongside other keys is treated structurally so
    its siblings are preserved. An unresolvable $ref raises a clear ValueError rather
    than leaking a literal {"$ref": ...} into an outgoing request body."""
    return {k: _resolve_value(v, bb) for k, v in args.items()}


def _resolve_value(v: Any, bb: dict[str, Any]) -> Any:
    if isinstance(v, dict):
        if list(v.keys()) == ["$ref"] and isinstance(v["$ref"], str):
            return _lookup_ref(v["$ref"], bb)
        return {k: _resolve_value(x, bb) for k, x in v.items()}
    if isinstance(v, list):
        return [_resolve_value(x, bb) for x in v]
    return v


def _lookup_ref(ref: str, bb: dict[str, Any]) -> Any:
    cur: Any = bb
    for seg in ref.split("."):
        if isinstance(cur, dict) and seg in cur:
            cur = cur[seg]
        elif isinstance(cur, (list, tuple)) and seg.lstrip("-").isdigit() \
                and -len(cur) <= int(seg) < len(cur):
            cur = cur[int(seg)]
        else:
            raise ValueError(f"unresolved $ref {ref!r}: no value at segment {seg!r}")
    return cur


class GenericHarness:
    def __init__(self, toolbox: Toolbox) -> None:
        self.toolbox = toolbox

    # ---- orchestration -------------------------------------------------- #
    async def run(self, playbook: Playbook, client: ScopedClient, *,
                  mode: str = "agent", scan_id: Optional[str] = None,
                  sink: Optional[EventSink] = None, role: Optional[str] = None,
                  llm_client: Any = None, max_steps: int = 10,
                  budget: Any = None, surface: Any = None) -> HarnessResult:
        # Fail fast with a clear ValueError on typo'd tool names in pb.tools or
        # direct_sequence BEFORE any target side effects or LLM calls (MED-03).
        from .loader import validate_playbook_tools
        validate_playbook_tools(playbook, self.toolbox)

        bb: dict[str, Any] = {}
        ctx = ToolContext(client=client, blackboard=bb, sink=sink, scan_id=scan_id,
                          actor=f"agent:{playbook.squad}", budget=budget, surface=surface)
        if surface is not None:
            # Let playbooks/tools target the specific recon surface (see Appendix C).
            try:
                ctx.blackboard["surface"] = surface.model_dump(mode="json")
                ctx.blackboard["surface_value"] = getattr(surface, "value", None)
            except Exception:  # noqa: BLE001 — a non-model surface is non-fatal
                pass
        ctx.budget_state = _RunBudget(t0=time.monotonic(), start_exchanges=len(client.log))
        if mode == "direct":
            return await self._run_direct(playbook, ctx)
        return await self._run_agent(playbook, ctx, role=role, llm_client=llm_client, max_steps=max_steps)

    # ---- deterministic path (no LLM) ------------------------------------ #
    async def _run_direct(self, pb: Playbook, ctx: ToolContext) -> HarnessResult:
        res = HarnessResult(playbook_id=pb.id, mode="direct", blackboard=ctx.blackboard,
                            exchanges=ctx.client.log)
        for step in pb.direct_sequence:
            # Stop before the next step once a budget dimension is exhausted — but return
            # normally so verify() still runs on the exchanges recorded so far (HIGH-05).
            if reason := _budget_check(ctx):
                ctx.budget_state.stopped_reason = reason
                res.steps.append(f"budget_exceeded: {reason}")
                await ctx.emit("status", {"phase": "budget_exceeded", "playbook_id": pb.id, "reason": reason})
                break
            # Each step is isolated: a normal tool error (bad arg, timeout, malformed
            # response) is recorded and the sequence continues so verify() STILL runs on
            # whatever did record. A scope/proxy failure is different — it means attack
            # traffic could leave scope, so it aborts the whole scan, fail-closed (HIGH-04).
            log_before = len(ctx.client.log)
            try:
                tool = self.toolbox.get(step.tool)
                args = _resolve_args(step.args, ctx.blackboard)
                out = await tool.func(ctx, args)
                res.steps.append(f"{step.tool}({args}) -> {out}")
                await ctx.emit("probe", {"tool": step.tool, "args": args,
                                         "requests": _charge_http(ctx, log_before, out)})
            except (ScopeProxyRequiredError, OffScopeURLError):
                raise
            except Exception as e:  # noqa: BLE001 — isolate the step; keep the run alive
                res.steps.append(f"{step.tool} raised {type(e).__name__}: {e}")
                await ctx.emit("probe", {"tool": step.tool, "args": step.args, "error": str(e),
                                         "requests": _charge_http(ctx, log_before)})
                continue
        # NEUTRAL narrative — must NOT assert the pass_condition (a success CLAIM): the
        # oracle, not this line, decides the verdict, and a potential/inconclusive finding
        # that carried the pass_condition as "notes" was falsely claiming the exploit worked.
        res.narrative = f"Executed {pb.id} deterministically ({len(pb.direct_sequence)} step(s)); oracle decides the verdict."
        return res

    # ---- agentic path (LLM ReAct loop) ---------------------------------- #
    async def _run_agent(self, pb: Playbook, ctx: ToolContext, *, role: Optional[str],
                         llm_client: Any, max_steps: int) -> HarnessResult:
        res = HarnessResult(playbook_id=pb.id, mode="agent", blackboard=ctx.blackboard,
                            exchanges=ctx.client.log)
        chosen_role = role or role_for_squad(pb.squad)
        llm = llm_client or make_client(chosen_role)
        await ctx.emit("status", {"squad": pb.squad, "role": chosen_role})
        res.steps.append(f"model-role: {pb.squad} -> {chosen_role}")
        specs = self.toolbox.specs(pb.tools) + [_RECORD_TOOL]
        allowed = set(pb.tools)  # the agent may ONLY call tools this playbook exposes
        tool_calls_made = 0
        max_steps = max(1, int(max_steps))
        # A hard ceiling on real tool executions independent of the turn count, so a model
        # that fans out many parallel calls per turn can't run unbounded side effects.
        max_tool_calls = max(8, max_steps * 4)
        total_tool_calls = 0

        async def exec_tool(name: str, args: dict[str, Any], *,
                            arg_error: Optional[str] = None) -> dict[str, Any]:
            nonlocal tool_calls_made
            # Malformed tool arguments from the provider: do NOT execute (and do NOT count
            # it as a real probe) — hand the error back so the model can retry (HIGH-03).
            if arg_error:
                res.steps.append(f"{name}: malformed args ({arg_error})")
                await ctx.emit("probe", {"tool": name, "error": f"malformed args: {arg_error}"})
                return {"error": f"malformed tool arguments: {arg_error}"}
            if name == "record_result":
                if tool_calls_made == 0:
                    return {"error": "perform the checks with the other tools before recording a result"}
                narrative = args.get("narrative")
                if not isinstance(narrative, str) or not narrative.strip():
                    return {"error": "record_result requires a non-empty string 'narrative'"}
                ctx.blackboard["narrative"] = narrative
                res.steps.append("recorded result")
                # Emit the agent's conclusion as a thought, NOT a finding: the oracle
                # has not run yet, so this is a claim, not proof. The single real finding
                # event is published post-oracle by the emitter. (Keeps FINDING pills honest.)
                await ctx.emit("thought", f"concluded: {narrative}")
                return {"ok": True}
            # Scope guard: refuse any tool the playbook did not expose (a hallucinated or
            # cross-squad tool). This stops one playbook's oracle from reading blackboard
            # state another tool wrote — e.g. a stray try_login polluting the auth-success
            # oracle inside a SQLi playbook and fabricating a confirmed finding.
            if name not in allowed:
                res.steps.append(f"refused out-of-scope tool {name!r}")
                return {"error": f"tool {name!r} is not available for this playbook"}
            try:
                tool = self.toolbox.get(name)
            except KeyError:
                res.steps.append(f"unknown tool {name!r}")
                return {"error": f"unknown tool {name!r}"}
            # Refuse to execute a real tool once a budget dimension is spent (HIGH-05): do
            # NOT count it as a probe; hand the reason back so the loop can stop cleanly.
            if reason := _budget_check(ctx):
                ctx.budget_state.stopped_reason = reason
                res.steps.append(f"budget_exceeded before {name}: {reason}")
                return {"error": f"budget exceeded: {reason}", "budget_exceeded": True}
            tool_calls_made += 1
            log_before = len(ctx.client.log)
            # Fail-closed policy, split by cause — both are raised by ScopedClient BEFORE any
            # network egress (see httpc._assert_in_scope / _check_proxy_policy), so neither one
            # leaked traffic:
            #   * ScopeProxyRequiredError — the scope proxy is not configured, so traffic cannot
            #     be guaranteed to route safely. Abort the whole scan, fail closed (HIGH-04).
            #   * OffScopeURLError — the scope guard DID its job and refused an off-scope URL the
            #     model proposed (e.g. a loopback/exfil sink like 127.0.0.1:8000). Nothing left
            #     scope, so this is reactable noise, not a breach: hand it back so the model stays
            #     on target and the run still reaches an honest oracle verdict (control held)
            #     instead of a spurious run_error. The guard keeps blocking every such attempt.
            try:
                out = await tool.func(ctx, args)
            except ScopeProxyRequiredError:
                _charge_http(ctx, log_before)  # still charge requests already fired
                raise
            except OffScopeURLError as e:
                res.steps.append(f"{name} refused off-scope URL (scope guard held)")
                await ctx.emit("probe", {"tool": name, "args": args, "error": str(e),
                                         "requests": _charge_http(ctx, log_before)})
                return {"error": f"out of scope: {e} Stay on the target origin — do not call "
                                 f"external or loopback URLs."}
            except Exception as e:  # noqa: BLE001
                res.steps.append(f"{name} raised {type(e).__name__}")
                await ctx.emit("probe", {"tool": name, "args": args, "error": str(e),
                                         "requests": _charge_http(ctx, log_before)})
                return {"error": f"{type(e).__name__}: {e}"}
            res.steps.append(f"{name}({args}) -> {out}")
            await ctx.emit("probe", {"tool": name, "args": args, "result": out,
                                     "requests": _charge_http(ctx, log_before, out)})
            return out

        def _dump(out: dict[str, Any]) -> str:
            # Tool results feed back to the provider; a huge or non-serialisable payload
            # would 400 the next call. Cap and coerce defensively.
            try:
                return json.dumps(out, default=str)[:16000]
            except Exception:  # noqa: BLE001
                return json.dumps({"error": "unserializable tool result"})

        async def account_turn(t: Any) -> None:
            # Charge this turn's tokens to the run budget (per-turn delta, never cumulative —
            # the Go meter adds deltas) and surface usage telemetry for headless metering.
            st = ctx.budget_state
            if st is None:
                return
            u = getattr(t, "usage", None) or {}
            t_this = u.get("total_tokens")
            if not t_this:
                t_this = max(1, (len(str(getattr(t, "text", "") or "")) + 200) // 4)
            t_this = int(t_this)
            st.tokens_used += t_this
            await ctx.emit("status", {"phase": "llm_usage", "playbook_id": pb.id,
                                      "usage": {"total_tokens": t_this,
                                                "input_tokens": u.get("input_tokens", 0),
                                                "output_tokens": u.get("output_tokens", 0)},
                                      "run_tokens_total": st.tokens_used})

        await asyncio.to_thread(llm.start, _system_prompt(pb, ctx.surface), specs)
        turn = await asyncio.to_thread(llm.send_user, "Begin now by calling a tool. Do not reply with prose.")
        nudges = 0
        termination = "max_steps"
        for _ in range(max_steps):
            await account_turn(turn)
            # Stop the loop once a budget dimension is spent; verify() still runs on what
            # was recorded before the trip (HIGH-05 — budget never discards proof).
            if reason := _budget_check(ctx):
                ctx.budget_state.stopped_reason = reason
                termination = f"budget_exceeded:{reason}"
                await ctx.emit("status", {"phase": "budget_exceeded", "playbook_id": pb.id, "reason": reason})
                break
            if turn.text:
                res.steps.append(f"LLM: {turn.text.strip()[:200]}")
                await ctx.emit("thought", turn.text.strip()[:500])
            # Truncation guard: if the turn was cut off at the token limit, EVERY tool_call
            # id must still receive a ToolResult (both providers 400 on an unanswered id),
            # but nothing is executed — the model is asked to retry shorter.
            truncated = turn.stop_reason in ("length", "max_tokens")
            if turn.wants_tools:
                results, concluded = [], False
                for call in turn.tool_calls:
                    if truncated:
                        results.append(ToolResult(id=call.id, content=json.dumps(
                            {"error": "previous response was truncated at the token limit; the "
                                      "tool was NOT executed — retry with shorter arguments"})))
                        continue
                    if concluded:
                        # Still answer the id (API requires it), but execute nothing after
                        # the run concluded, and never overwrite the recorded narrative.
                        results.append(ToolResult(id=call.id, content=json.dumps(
                            {"error": "run already concluded; tool ignored"})))
                        continue
                    if total_tool_calls >= max_tool_calls:
                        results.append(ToolResult(id=call.id, content=json.dumps(
                            {"error": "tool-call budget exhausted for this run"})))
                        continue
                    total_tool_calls += 1
                    out = await exec_tool(call.name, call.input, arg_error=call.arg_error)
                    results.append(ToolResult(id=call.id, content=_dump(out)))
                    if call.name == "record_result" and out.get("ok"):
                        concluded = True
                if concluded:
                    termination = "concluded"
                    break
                # A tool trip the budget mid-batch: answer the ids the API requires, then stop
                # without another LLM call (don't spend tokens past the cap).
                if ctx.budget_state is not None and ctx.budget_state.stopped_reason:
                    termination = f"budget_exceeded:{ctx.budget_state.stopped_reason}"
                    await asyncio.to_thread(llm.send_tool_results, results)
                    await ctx.emit("status", {"phase": "budget_exceeded", "playbook_id": pb.id,
                                              "reason": ctx.budget_state.stopped_reason})
                    break
                if total_tool_calls >= max_tool_calls:
                    termination = "tool_budget_exhausted"
                    await asyncio.to_thread(llm.send_tool_results, results)
                    break
                nudges = 0  # a productive tool turn resets the prose-nudge budget
                turn = await asyncio.to_thread(llm.send_tool_results, results)
            else:
                if ctx.blackboard.get("narrative"):
                    termination = "concluded"
                    break
                nudges += 1
                if nudges > 3:
                    termination = "prose_nudges_exhausted"
                    break
                turn = await asyncio.to_thread(
                    llm.send_user, "Proceed by calling a tool now; when finished call record_result.")

        res.narrative = ctx.blackboard.get("narrative") or (turn.text or "")
        res.steps.append(f"terminated: {termination} (tool_calls={total_tool_calls})")
        await ctx.emit("status", {"phase": "agent_done", "termination": termination,
                                  "tool_calls": total_tool_calls})
        return res

    # ---- verification --------------------------------------------------- #
    def verify(self, playbook: Playbook, result: HarnessResult) -> OracleOutcome:
        ctx = OracleContext(blackboard=result.blackboard, exchanges=result.exchanges,
                            playbook_id=playbook.id)
        return run_oracle(playbook.verification_oracle.type, ctx)

    def verify_all(self, playbook: Playbook, result: HarnessResult) -> list[OracleOutcome]:
        """Open-ended verification: run the generic oracle battery over the recorded run and
        return one reportable outcome per oracle. Used when playbook.open_ended is set (the
        agent-loop path produced many probes; each generic oracle proves its own class)."""
        from .battery import verify_all as _battery
        ctx = OracleContext(blackboard=result.blackboard, exchanges=result.exchanges,
                            playbook_id=playbook.id)
        return _battery(ctx, playbook.verification_oracles)


def build_default_harness() -> GenericHarness:
    """A harness wired with the default toolbox (all registered squad tools) and the
    oracle registry (populated by importing .oracles)."""
    from ..squads import build_default_toolbox  # noqa: WPS433 (late import avoids cycles)
    from . import oracles  # noqa: F401  (registers the oracles)
    return GenericHarness(build_default_toolbox())
