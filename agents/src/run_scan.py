"""Vertical-slice / harness orchestrator (single-threaded).

    target in -> recon -> GENERIC HARNESS(playbook) -> oracle -> finding -> render

As of Phase 2 the attack runs through the generic harness: the BOLA slice is just a
playbook poured through it. Adding an attack later means a new playbook + tools + oracle,
not a new orchestrator.

    uv run python -m src.run_scan                 # auto: agent if an LLM key is set, else direct
    uv run python -m src.run_scan --mode direct
    uv run python -m src.run_scan --mode agent --playbook bola-cross-tenant
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
from pathlib import Path
from typing import Optional

from rts_contracts import Budget, Surface

from . import db, recon
from .config import load_config
from .harness import (
    RedisEventSink,
    build_default_harness,
    emit_finding,
    emit_findings,
    get_playbook,
)
from .harness.events import make_event
from .httpc import ScopedClient
from .llm import LLMError, LLMUnavailable
from .render import console_summary, write_html

_REPORTS = Path(__file__).resolve().parents[1] / "reports"
_DEFAULT_LIMITS = Budget(max_seconds=90, max_tokens=16000, max_requests=32)


def _query_param_names(raw: str) -> list[str]:
    """Extract query-parameter NAMES from a 'path?a=..&b=..' string. The scanner records a
    discovered parameter in the node value even when it is not lifted into attrs.query_params
    (e.g. '/download?file=readme.md', '/?maptitle=map'); recovering it here lets the attack
    tools inject into the REAL parameter instead of a Juice-Shop default."""
    if not raw or "?" not in raw:
        return []
    names: list[str] = []
    for pair in raw.split("?", 1)[1].split("&"):
        k = pair.split("=", 1)[0].strip()
        if k and k not in names:
            names.append(k)
    return names


def _surface_from_node(entry: dict) -> Surface:
    """Build an enriched Surface from a graph node row {kind, value, attrs} so attach-mode
    (--scan-id) can forward the scanner's DISCOVERED route into the harness."""
    a = entry.get("attrs") or {}
    kind = entry.get("kind") or "Endpoint"
    if kind not in ("Host", "Endpoint", "CodeFile", "CodeSink", "AuthIdentity", "Secret", "AIEndpoint"):
        kind = "Endpoint"
    value = entry.get("value") or ""
    raw_pathq = a.get("path") or value.split(" ", 1)[-1]
    clean_path = raw_pathq.split("?", 1)[0]  # tools append '?<param>=<payload>' themselves
    qparams = [str(q) for q in (a.get("query_params") or [])]
    if not qparams:
        # recon stores the discovered param in the node value / path — recover it so the
        # attack tools aim at the target's real parameter, not a hardcoded default.
        qparams = _query_param_names(value) or _query_param_names(raw_pathq)
    return Surface(
        kind=kind, value=entry.get("value"),
        tags=[str(t) for t in (a.get("tags") or [])],
        method=a.get("method"), path=clean_path,
        query_params=qparams,
        fields=[str(f) for f in (a.get("fields") or [])],
        identity_field=a.get("identity_field"), password_field=a.get("password_field"),
        source=a.get("source"),  # extra attr (Surface allows extra) — used only for ranking
    )


def _surface_from_recon(s: "recon.Surface") -> Surface:
    """Build a Surface from the agents' minimal recon dataclass (fresh-recon path)."""
    tags = list(getattr(s, "tags", None) or [])
    if getattr(s, "idor_candidate", False) and "object_id_in_path" not in tags:
        tags.append("object_id_in_path")
    if getattr(s, "auth_required", False) and "jwt" not in tags:
        tags.append("jwt")
    return Surface(kind="Endpoint", value=f"{s.method} {s.path}", tags=tags,
                   method=s.method, path=s.path)


def _surface_matches(s: Surface, trigger: str) -> bool:
    """Match a normalised Surface against a playbook's surface-match trigger. Tag-first:
    recon (scanner or slice) already tags each endpoint, so a correctly-tagged surface matches
    directly; the per-trigger fallbacks catch loosely-tagged or probe-only surfaces."""
    tags = [str(t).lower() for t in (s.tags or [])]
    if trigger in tags:
        return True
    path_only = (s.path or s.value or "").split("?", 1)[0].lower()
    low = (s.value or s.path or "").lower()
    if trigger == "object_id_in_path":
        return bool(re.search(r"\{[^/}]+\}|/:\w+|/\d+(?:/|$)", path_only))
    if trigger == "login_form":
        return any(k in low for k in ("login", "signin", "authenticate")) or bool(s.password_field)
    if trigger == "query_param":
        return "?" in low or bool(s.query_params) or "search" in low
    if trigger == "jwt":
        return "jwt" in tags
    if trigger == "file_param":
        return any(k in low for k in ("file", "ftp", "download")) or \
            any("file" in q.lower() or "path" in q.lower() for q in (s.query_params or []))
    if trigger == "graphql":
        return "graphql" in path_only
    if trigger == "client_bundle":
        return bool(re.search(r"\.m?js$", path_only)) or str(s.kind).lower() == "client_bundle" \
            or low.endswith((".js", ".mjs"))
    if trigger == "ai_endpoint":
        # Segment-aware match: '/domain' or '/chain' must NOT match bare 'ai' substring.
        return bool(re.search(r"(^|/)(ai|chat|complete|llm|assistant|agent|copilot)(/|$)", path_only))
    if trigger == "host":
        return str(s.kind) == "Host" or path_only in ("/", "")
    return False


# Recon sources, most authoritative first — used to rank candidate surfaces for a trigger.
_SOURCE_RANK = {"openapi": 4, "form": 3, "bundle": 2, "dom": 1}


def _surface_score(s: Surface, trigger: str) -> tuple:
    """Rank candidates so the attack targets the most specific discovered surface: prefer an
    enriched surface (real fields/params/method) from an authoritative source, and for
    object-id triggers prefer a templated route over a bare one."""
    enriched = bool(s.fields or s.query_params or s.password_field or
                    (s.method and s.method.upper() in ("POST", "PUT", "PATCH")))
    src_rank = _SOURCE_RANK.get(str(getattr(s, "source", "") or "").lower(), 0)
    templated = 1 if (trigger == "object_id_in_path" and re.search(r"\{[^/}]+\}|/:\w+", s.path or "")) else 0
    return (int(enriched), src_rank, templated, len(s.fields or []), len(s.query_params or []))


def _pick_surface(surfaces: list[Surface], trigger: str) -> Optional[Surface]:
    cands = [s for s in surfaces if _surface_matches(s, trigger)]
    if not cands:
        return None
    return max(cands, key=lambda s: _surface_score(s, trigger))


def _compact_routes(surfaces: list[Surface], limit: int = 30) -> list[str]:
    """A deduped, bounded list of the target's discovered Endpoint routes ('METHOD /path [tags]')
    — forwarded to the agent so it can pivot to the right endpoint on an unfamiliar target even
    when no single surface matched this playbook's trigger."""
    seen: set[str] = set()
    out: list[str] = []
    for s in surfaces:
        if str(s.kind) != "Endpoint":
            continue
        path = s.path or s.value
        if not path:
            continue
        key = path.split("?", 1)[0]
        if key in seen:
            continue
        seen.add(key)
        m = (str(s.method) + " ") if s.method else ""
        # Surface the discovered parameter(s) so the agent can inject into the REAL param
        # (e.g. 'GET /download?file= [file_param]') rather than guessing.
        q = ("?" + "&".join(f"{p}=" for p in s.query_params)) if (s.query_params and "?" not in path) else ""
        tg = (" [" + ",".join(str(t) for t in s.tags[:4]) + "]") if s.tags else ""
        out.append(f"{m}{path}{q}{tg}")
        if len(out) >= limit:
            break
    return out


def _with_route_map(surface: Optional[Surface], route_map: list[str], base: str) -> Optional[Surface]:
    """Attach the discovered route map to the forwarded surface. When no surface matched the
    trigger, forward a Host surface carrying the map so the agent still sees the whole target."""
    if not route_map:
        return surface
    if surface is None:
        return Surface(kind="Host", value=base, tags=["host"], path="/", surface_map=route_map)
    data = surface.model_dump()
    data["surface_map"] = route_map
    return Surface(**data)


def _norm_base(u: str) -> str:
    """Normalise a target to a scheme-qualified origin with no trailing slash."""
    u = (u or "").strip()
    return (u if "://" in u else f"http://{u}").rstrip("/")


async def run(mode: str, playbook_id: str, scan_id: Optional[str] = None,
              target: Optional[str] = None, *, budget: Budget | None = None) -> int:
    import uuid

    from .harness import validate_playbook_tools

    cfg = load_config()
    budget = budget if budget is not None else _DEFAULT_LIMITS
    requested_mode = mode  # operator's original mode choice (auto/agent/direct) — MED-01
    if mode == "auto":
        mode = "agent" if cfg.has_llm else "direct"

    # Fail-closed: every attack request must cross the Go scope proxy unless an operator
    # explicitly opts into direct egress for a target they own (RTS_ALLOW_DIRECT=1).
    allow_direct = os.getenv("RTS_ALLOW_DIRECT", "").strip().lower() in ("1", "true", "yes")
    if not cfg.scope_proxy_url and not allow_direct:
        print("[x] SCOPE_PROXY_URL is required — set SCOPE_PROXY_URL=http://localhost:8081 "
              "(or http://exploit-engine:8081 in compose), or RTS_ALLOW_DIRECT=1 to allow "
              "direct egress against a target you own.", file=sys.stderr)
        return 2

    # Resolved attack base: CLI --target wins; otherwise the DB scan's own target (looked up
    # below when --scan-id is given), falling back to the configured default. Never silently
    # attack cfg.target_base while writing under a different scan's id (CRIT-04).
    base = _norm_base(target) if target else cfg.target_base
    route = (f"proxy={cfg.scope_proxy_url}" if cfg.scope_proxy_url
             else "DIRECT (RTS_ALLOW_DIRECT=1; no scope proxy)")
    print(f"== slice ==  target={base}  playbook={playbook_id}  mode={mode}  "
          f"provider={cfg.provider}  {route}")

    # Setup (playbook lookup, validation, sink creation, DB connect) runs INSIDE the outer
    # try so setup failures exit with code 2 (crash/setup error — never confused with 1 =
    # clean "control held") and close any partially-created resources in finally.
    conn = None
    client: Optional[ScopedClient] = None
    fb_client: Optional[ScopedClient] = None  # fresh client for a direct-mode fallback
    sink = None
    created_here = False  # whether THIS run owns the shared scans.status lifecycle
    run_id = None  # playbook_runs row id for this attempt (HIGH-09 Part B)
    fallback_reason: Optional[str] = None  # LLM -> direct fallback reason (MED-01)
    try:
        if scan_id:
            uuid.UUID(str(scan_id))  # reject malformed scan_id cleanly (exit 2) before SQL cast
        pb = get_playbook(playbook_id)
        harness = build_default_harness()
        # Fail fast with a clear error on typo'd tool names in playbooks before target side effects.
        validate_playbook_tools(pb, harness.toolbox)
        sink = RedisEventSink(cfg.redis_url)  # best-effort telemetry to events:scan:{id}
        conn = await db.connect(cfg.postgres_url)

        cur_status = None
        if scan_id:
            # Reuse an existing (e.g. scanner-populated) scan so findings attach to its
            # graph and kill-chains can stitch source -> route -> finding. Skip agent recon.
            # Verify it exists first so we fail clearly instead of silently updating 0 rows
            # and then hitting a findings foreign-key error mid-run. Default the attack base
            # to the scan's OWN target so findings land on the host we actually probed.
            row = await conn.fetchrow("SELECT target, status FROM scans WHERE id=$1", scan_id)
            if row is None:
                print(f"[x] scan {scan_id} does not exist — nothing to attach to")
                return 2
            cur_status = row["status"]
            if target and _norm_base(row["target"]) != base:
                print(f"[!] --target {base} differs from scan {scan_id} target {row['target']}; "
                      f"attacking {base} but writing findings under this scan", file=sys.stderr)
            elif not target:
                base = _norm_base(row["target"])

        # Build the scope client against the RESOLVED base (the DB target by default when
        # attaching to an existing scan).
        client = ScopedClient(base, proxy=cfg.scope_proxy_url or None)

        # The surface we forward into the harness: the target's DISCOVERED route for this
        # playbook's trigger, so tools attack the real endpoint/fields rather than a
        # hardcoded Juice-Shop path. A hint, never a gate — None just means "no match; let
        # the playbook's own sequence / the agent find it".
        trigger = pb.surface_match.trigger
        all_surfaces: list[Surface] = []
        picked_surface: Optional[Surface] = None
        if scan_id:
            print(f"scan {scan_id} reused (attaching to existing graph) target={base}")
            try:
                all_surfaces = [_surface_from_node(e) for e in await db.load_surfaces(conn, scan_id)]
                picked_surface = _pick_surface(all_surfaces, trigger)
                where = (picked_surface.path or picked_surface.value or "?") if picked_surface else "no match"
                print(f"graph: {len(all_surfaces)} surface(s); {trigger} -> {where}")
            except Exception as e:  # noqa: BLE001 — surface forwarding is a hint, never fatal
                print(f"note: could not load graph surfaces ({e}); proceeding with the playbook sequence")
        else:
            scan_id = await db.create_scan(conn, base)
            created_here = True
            print(f"scan {scan_id} created target={base}")
            all_surfaces = [_surface_from_recon(s) for s in await recon.run_recon(conn, scan_id, client)]
            cands = [s for s in all_surfaces if _surface_matches(s, trigger)]
            picked_surface = _pick_surface(all_surfaces, trigger)
            print(f"recon: {len(all_surfaces)} endpoints, {len(cands)} candidate surface(s) for {trigger}")
            if not cands:
                # Not fatal: the playbook's own direct_sequence knows the endpoints it
                # targets (e.g. the login route). Recon tagging is a hint, not a gate.
                print(f"note: recon advertised no {trigger} surface; proceeding with the playbook sequence")
        # Always forward the discovered route map (and a Host surface as carrier when nothing
        # matched this trigger) so the agent can pivot to the target's real endpoints.
        picked_surface = _with_route_map(picked_surface, _compact_routes(all_surfaces), base)

        # Attached runs on a shared --scan-id do not flip a terminal/other run's scan status
        # to attacking and do not mark it 'done'/'failed' per-playbook mid-sweep (orchestrator
        # or sweep script owns shared terminal status when multiple playbooks attach).
        if created_here or cur_status in ("created", "recon"):
            await db.set_scan_status(conn, scan_id, "attacking")
        # Record the attempt so the scoreboard can tell "ran, control held" from "never fired"
        # even when this playbook produces no finding (HIGH-09). Telemetry must never block the
        # attack, so a failure to record is swallowed.
        try:
            run_id = await db.start_playbook_run(conn, scan_id, pb.id, pb.squad, mode)
        except Exception:  # noqa: BLE001
            run_id = None
        if run_id:
            try:
                await sink.publish(make_event(
                    "status", f"agent:{pb.squad}",
                    {"phase": "run_started", "playbook_id": pb.id, "run_id": run_id, "mode": mode},
                    scan_id,
                ))
            except Exception:  # noqa: BLE001 — telemetry only
                pass
        try:
            result = await harness.run(pb, client, mode=mode, scan_id=scan_id, sink=sink,
                                       surface=picked_surface, budget=budget, run_id=run_id)
        except LLMUnavailable:
            # The harness raises LLMUnavailable during client setup only.
            print("[!] No model client available at setup. Falling back to deterministic mode.")
            fallback_reason = "provider_unavailable"
            # Use the RESOLVED base (scan's own target / --target), never cfg.target_base:
            # falling back to DEMO_TARGET_HOST here would attack a different host while
            # attributing its exchanges/findings to this scan.
            fb_client = ScopedClient(base, proxy=cfg.scope_proxy_url or None)
            result = await harness.run(pb, fb_client, mode="direct", scan_id=scan_id, sink=sink,
                                       surface=picked_surface, budget=budget, run_id=run_id)
        actual_mode = result.mode
        if fallback_reason is None and actual_mode != mode:
            fallback_reason = f"mode changed from {mode} to {actual_mode} during run"
        # Honest mode reporting (MED-01 Step 6): emit status event so live UI/console see
        # the actual mode and why it fell back (persisted in playbook_runs below too).
        if sink is not None:
            try:
                await sink.publish(make_event(
                    "status", f"agent:{pb.squad}",
                    {"phase": "mode_resolved", "playbook_id": pb.id, "mode": actual_mode,
                     "run_id": run_id,
                     "requested_mode": requested_mode, "fallback_reason": fallback_reason,
                     "detail": (f"{pb.id}: mode {actual_mode} (requested {requested_mode})"
                                + (f" — fallback: {fallback_reason}" if fallback_reason else ""))[:300]},
                    scan_id))
            except Exception:  # noqa: BLE001 — telemetry never blocks the run
                pass
        print(f"mode resolved: requested={requested_mode} actual={actual_mode}"
              + (f" (fallback: {fallback_reason})" if fallback_reason else ""))
        for s in result.steps:
            print(f"  - {s}")

        # Do not let an open-ended playbook with no direct_sequence masquerade as a clean
        # "CONTROL HELD" completion when run in direct mode or after an LLM fallback.
        if pb.open_ended and result.mode == "direct" and not pb.direct_sequence:
            msg = "open-ended playbook requires --mode agent (no direct_sequence executed)"
            if fallback_reason:
                msg += f"; fallback after {fallback_reason}"
            print(f"[x] {msg}", file=sys.stderr)
            if run_id is not None:
                try:
                    await db.finish_playbook_run(
                        conn, run_id, "error", detail=msg[:500], mode=actual_mode)
                except Exception:  # noqa: BLE001
                    pass
            if created_here:
                await db.set_scan_status(conn, scan_id, "failed")
            return 2

        if result.termination == "no_probe":
            # The client log can contain preliminary recon exchanges. They cannot
            # establish a playbook verdict when no playbook tool ran.
            finding, this_count, this_confirmed, run_verdict = None, 0, 0, "inconclusive"
        elif pb.open_ended:
            # Open-ended run: the generic oracle battery proves every class the probes reached;
            # one finding per passing oracle (emit_findings applies the same 0-FP gate + dedup).
            outcomes = harness.verify_all(pb, result)
            for _oc in outcomes:
                print(f"oracle {_oc.result.oracle} -> {_oc.result.verdict}: {_oc.result.detail}")
            emitted = await emit_findings(conn, scan_id, pb, result, outcomes, sink)
            finding = (next((f for f in emitted if f.confidence == "confirmed"), None)
                       or (emitted[0] if emitted else None))
            this_count = len(emitted)
            this_confirmed = sum(1 for f in emitted if f.confidence == "confirmed")
            run_verdict = ("pass" if any(o.result.verdict == "pass" for o in outcomes)
                           else "inconclusive" if any(o.result.verdict == "inconclusive" for o in outcomes)
                           else "fail")
            print(f"open-ended: {this_count} finding(s) ({this_confirmed} confirmed) from "
                  f"{len(outcomes)} reportable oracle(s)")
        else:
            outcome = harness.verify(pb, result)
            print(f"oracle {outcome.result.oracle} -> {outcome.result.verdict}: {outcome.result.detail}")
            finding = await emit_finding(conn, scan_id, pb, result, outcome, sink)
            this_count = 1 if finding is not None else 0
            this_confirmed = 1 if (finding is not None and finding.confidence == "confirmed") else 0
            run_verdict = outcome.result.verdict
        # Close the run with its real outcome (budget stop vs clean completion + oracle verdict
        # + finding link). The scoreboard reads this to show CONTROL HELD rather than DORMANT.
        completed = result.termination in ("completed", "concluded")
        budget_stopped = result.termination in ("budget_stopped", "tool_budget_exhausted", "max_steps")
        run_status = "completed" if completed else "budget_stopped" if budget_stopped else "error"
        if run_id is not None:
            try:
                await db.finish_playbook_run(
                    conn, run_id, run_status,
                    oracle_verdict=run_verdict if completed or run_verdict == "pass" else "inconclusive",
                    finding_id=(str(finding.id) if finding else None),
                    detail=json.dumps({"termination": result.termination,
                                       "requested_mode": requested_mode, "fallback": fallback_reason}),
                    mode=actual_mode)
            except Exception:  # noqa: BLE001 — telemetry only
                pass
        try:
            await sink.publish(make_event(
                "status", f"agent:{pb.squad}",
                {"phase": "run_finished", "playbook_id": pb.id, "run_id": run_id,
                 "termination": result.termination, "mode": actual_mode},
                scan_id,
            ))
        except Exception:  # noqa: BLE001 — telemetry only
            pass
        if created_here:
            await db.set_scan_status(conn, scan_id, "done")
        if finding is None:
            if result.termination == "no_probe":
                print("Agent stopped before running a probe. No verdict was evaluated.")
                return 2
            if not completed or run_verdict != "fail":
                print(f"no finding; outcome incomplete ({result.termination}, oracle={run_verdict})")
                return 2
            print("no findings" if pb.open_ended
                  else "no finding (oracle did not confirm or the control held)")
            return 1

        findings = await db.fetch_findings(conn, scan_id)
        print(console_summary(scan_id, base, findings))
        try:
            report = write_html(scan_id, base, findings, _REPORTS)
            print(f"\nHTML report: {report}")
        except Exception as re_err:  # noqa: BLE001 — findings are persisted; HTML is secondary
            print(f"[warn] HTML render failed (findings already persisted): {type(re_err).__name__}: {re_err}")

        # Judge exit test by THIS run's finding(s), not historical confirmed rows from earlier
        # playbooks attached to the same scan_id.
        is_confirmed = this_confirmed > 0
        print(f"\nEXIT TEST: {'PASS' if is_confirmed else 'SOFT-PASS (potential only)'} "
              f"— this run: {this_count} finding(s) ({this_confirmed} confirmed), "
              f"scan total: {len(findings)} finding(s)")
        return 0
    except Exception as e:  # noqa: BLE001
        # Any failure (bad args, unknown tool/oracle, provider error, DB error) exits 2
        # (distinct from 1 = clean "no finding / control held"). Only mark shared scan
        # 'failed' when this run owns its status (created it) and DB is connected.
        if isinstance(e, LLMError):
            print("[x] scan failed: provider request failed")
        else:
            print(f"[x] scan failed: {type(e).__name__}: {e}")
        if conn is not None and run_id is not None:
            try:
                await db.finish_playbook_run(
                    conn, run_id, "error",
                    detail=json.dumps({"termination": "provider_error" if isinstance(e, LLMError) else "run_error",
                                       "requested_mode": requested_mode, "error_type": type(e).__name__}))
            except Exception:  # noqa: BLE001 — failure recording must not mask the original error
                pass
        if conn is not None and scan_id and created_here:
            try:
                await db.set_scan_status(conn, scan_id, "failed")
            except Exception:  # noqa: BLE001
                pass
        if sink is not None and scan_id:
            try:
                await sink.publish(make_event(
                    "error", f"scan:{scan_id}", {"error": type(e).__name__, "run_id": run_id}, scan_id))
            except Exception:  # noqa: BLE001
                pass
        return 2
    finally:
        if client is not None:
            try:
                await client.aclose()
            except Exception:  # noqa: BLE001
                pass
        if fb_client is not None:
            try:
                await fb_client.aclose()
            except Exception:  # noqa: BLE001
                pass
        if sink is not None:
            try:
                await sink.aclose()  # best-effort: don't leak the Redis connection pool
            except Exception:  # noqa: BLE001
                pass
        if conn is not None:
            try:
                await conn.close()
            except Exception:  # noqa: BLE001
                pass


async def finalize_scan(scan_id: str) -> int:
    """Mark an operator-swept shared scan 'done' once all attached playbooks finish.

    Individual attached `run_scan` runs never set terminal scans.status themselves
    (MED-05 status ownership) — the sweep script/orchestrator calls this ONCE at the
    end of the sweep so scans never sit stuck at 'attacking' with finished_at NULL.
    """
    import uuid
    try:
        uuid.UUID(str(scan_id))
    except (ValueError, TypeError, AttributeError):
        print(f"[x] invalid scan id for --finalize: {scan_id!r}", file=sys.stderr)
        return 2
    cfg = load_config()
    conn = None
    try:
        conn = await db.connect(cfg.postgres_url)
        await db.set_scan_status(conn, str(scan_id), "done")
        return 0
    except Exception as e:  # noqa: BLE001
        print(f"[x] failed to finalize scan {scan_id}: {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    finally:
        if conn is not None:
            try:
                await conn.close()
            except Exception:  # noqa: BLE001
                pass


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["auto", "agent", "direct"], default="auto")
    ap.add_argument("--playbook", default="bola-cross-tenant")
    ap.add_argument("--scan-id", default=None, help="attach to an existing scan (skip agent recon)")
    ap.add_argument("--target", default=None,
                    help="override the attack target (defaults to the DB scan's target, "
                         "then DEMO_TARGET_HOST)")
    ap.add_argument("--finalize", default=None, metavar="SCAN_UUID",
                    help="set a shared sweep scan status='done' (finished_at=now()) and exit")
    ap.add_argument("--max-seconds", type=int, default=_DEFAULT_LIMITS.max_seconds)
    ap.add_argument("--max-tokens", type=int, default=_DEFAULT_LIMITS.max_tokens)
    ap.add_argument("--max-requests", type=int, default=_DEFAULT_LIMITS.max_requests)
    args = ap.parse_args()
    if args.finalize:
        sys.exit(asyncio.run(finalize_scan(args.finalize)))
    if min(args.max_seconds, args.max_tokens, args.max_requests) < 1:
        ap.error("run limits must be positive")
    budget = Budget(max_seconds=args.max_seconds, max_tokens=args.max_tokens, max_requests=args.max_requests)
    sys.exit(asyncio.run(run(args.mode, args.playbook, args.scan_id, args.target, budget=budget)))


if __name__ == "__main__":
    main()
