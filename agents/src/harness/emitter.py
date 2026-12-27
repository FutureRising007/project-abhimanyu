"""Finding emitter — turns a HarnessResult + OracleOutcome into a Finding, writes it
to Postgres (the /shared contract), and publishes a `finding` event.

Attack-agnostic: the confidence comes from the playbook's mapping of the oracle verdict,
the evidence exchange is chosen by the oracle, and the location is the oracle's. No
remediation is produced — discovery & proof only.
"""
from __future__ import annotations

import json
import uuid
from typing import Any, Optional

from rts_contracts import Evidence, Finding, Location

from .core import HarnessResult
from .events import EventSink, make_event
from .models import Playbook
from .oracles import OracleOutcome

# Evidence response window (chars). Oracles match the full body, so keep enough that a
# proving marker deep in the response survives into the stored proof.
_EVIDENCE_RESPONSE_LIMIT = 8000


def _valid_idx(idx: Any, n: int) -> bool:
    """A usable index into result.exchanges — a real int (never bool) in range."""
    return isinstance(idx, int) and not isinstance(idx, bool) and 0 <= idx < n


def _loc_nonempty(loc: Optional[Location]) -> bool:
    return bool(loc) and any(bool(v) for v in loc.model_dump().values())


def _safe_notes(narrative: Any) -> Optional[str]:
    """Narrative -> a stored string; never let a non-str narrative break serialization."""
    if not narrative:
        return None
    if isinstance(narrative, str):
        return narrative
    try:
        return json.dumps(narrative, default=str)[:4000]
    except Exception:  # noqa: BLE001
        return str(narrative)[:4000]


def build_finding(scan_id: str, pb: Playbook, result: HarnessResult,
                  outcome: OracleOutcome, *, type_override: Optional[str] = None) -> Optional[Finding]:
    confidence = pb.confidence_for(outcome.result.verdict)
    if confidence is None:
        return None  # the control held — no vulnerability finding

    # The evidence exchange is ONLY the one the oracle pointed at. The old
    # `elif result.exchanges: ex = result.exchanges[-1]` fallback attached an unrelated
    # last exchange to a finding whose oracle never located one — removed (HIGH-01).
    idx = outcome.evidence_index
    ex = result.exchanges[idx] if _valid_idx(idx, len(result.exchanges)) else None

    loc = outcome.location
    has_loc = _loc_nonempty(loc)

    # Sufficiency gate (HIGH-01): a finding must be located and evidenced for its class.
    #   confirmed -> MUST carry a real proof exchange AND a location.
    #   potential -> MUST be located (evidence may be bundle-level with no single exchange).
    if confidence == "confirmed":
        if ex is None or not has_loc:
            print(f"[emitter] WARN: dropping {pb.id} 'confirmed' finding lacking sufficient "
                  f"proof (evidence_exchange={ex is not None}, located={has_loc})")
            return None
    else:
        if not has_loc:
            print(f"[emitter] WARN: dropping {pb.id} 'potential' finding without a location")
            return None

    # Oracles check the FULL response text; a 2000-char evidence snippet could omit the very
    # marker that proved the finding. Store a generous window so the proof is present.
    evidence = Evidence(
        request=ex.as_request_text() if ex else None,
        response=ex.as_response_text(limit=_EVIDENCE_RESPONSE_LIMIT) if ex else None,
        notes=None if result.mode == "agent" else _safe_notes(result.narrative),
    )
    return Finding(
        id=str(uuid.uuid4()),
        scan_id=scan_id,
        type=type_override or pb.id,
        squad=pb.squad,
        confidence=confidence,
        location=loc or Location(),
        evidence=evidence,
        oracle_result=outcome.result,
        owasp_ref=pb.owasp_ref,
    )


async def emit_finding(conn, scan_id: str, pb: Playbook, result: HarnessResult,
                       outcome: OracleOutcome, sink: Optional[EventSink] = None,
                       *, type_override: Optional[str] = None) -> Optional[Finding]:
    f = build_finding(scan_id, pb, result, outcome, type_override=type_override)
    if f is None:
        return None
    from .. import db  # late import keeps the module importable without a DB
    # Step 1 (committed first): persist the Finding row itself so a proven finding is
    # never lost to a downstream graph or telemetry failure (MED-05 / HIGH-07 Step C).
    await db.add_finding(conn, f)
    # Step 2 (atomic bridge transaction): Finding node + edges + chain_id update commit
    # together or roll back together — a mid-bridge SQL error never leaves orphaned nodes
    # or half-linked edges behind, while the committed findings row stays intact.
    try:
        from .graphbridge import bridge_finding
        async with conn.transaction():
            fnode = await bridge_finding(conn, scan_id, f)
            if fnode:
                await db.set_finding_chain_node(conn, f.id, str(fnode))
    except Exception as e:  # noqa: BLE001 — don't fail a proven finding, but don't hide it
        print(f"[emitter] WARN: graph bridge failed for finding {f.id} ({f.type}): {e}")
    if sink is not None:
        try:
            await sink.publish(make_event("finding", f"agent:{pb.squad}",
                                          {"id": f.id, "type": f.type, "confidence": f.confidence}, scan_id))
        except Exception as e:  # noqa: BLE001 — finding already persisted; telemetry is best-effort
            print(f"[emitter] WARN: finding event publish failed for {f.id}: {e}")
    return f


# --------------------------------------------------------------------------- #
#  Track B — multi-finding emission. The open-ended agent runs the whole       #
#  oracle battery (harness/battery.verify_all) over ONE run and emits one       #
#  finding per passing oracle. `type` comes from the oracle (the vuln class),   #
#  not the playbook id, since one open-ended playbook proves many classes.      #
#  The per-finding sufficiency + 0-FP gate in build_finding is unchanged.       #
# --------------------------------------------------------------------------- #
_ORACLE_TO_TYPE = {
    "error-signature": "sqli-error-based",
    "reflection": "xss-reflected",
    "file-marker": "path-traversal",
    "multi-session-diff": "bola-cross-tenant",
    "forged-token-accept": "jwt-forgery",
    "auth-success": "auth-bypass",
    "introspection-dump": "graphql-introspection",
    "tenant-leak": "tenant-isolation",
    "baas-exposure": "baas-keyleak",
    "verbose-error": "info-disclosure-error",
    "exposed-config": "exposed-secret",
    "priv-function-access": "bfla",
    "mass-assignment": "mass-assignment",
    "excessive-exposure": "excessive-data-exposure",
    "no-rate-limit": "missing-rate-limit",
    "jwt-weak-secret": "jwt-weak-key",
    "blind-sqli": "sqli-blind",
    "value-tamper": "business-logic-tamper",
    "csrf-missing": "csrf",
    "upload-accepted": "unrestricted-upload",
    "ssti-eval": "ssti",
    "limit-overrun": "race-condition",
    "predictable-token": "predictable-reset-token",
    "padding-oracle": "padding-oracle",
    "ssrf-oob": "ssrf",
}


def oracle_finding_type(oracle: str) -> str:
    """Map an oracle id to the finding `type` (vuln class). Unknown ids pass through so a
    new oracle still yields a stable, labelled finding."""
    return _ORACLE_TO_TYPE.get(oracle, oracle)


def build_findings(scan_id: str, pb: Playbook, result: HarnessResult,
                   outcomes: list[OracleOutcome]) -> list[Finding]:
    """One finding per reportable oracle outcome, typed by the oracle. Deduped by
    (type, located-endpoint) so the same defect at the same place is not emitted twice."""
    out: list[Finding] = []
    seen: set[tuple[str, Optional[str]]] = set()
    for oc in outcomes:
        ftype = oracle_finding_type(oc.result.oracle)
        f = build_finding(scan_id, pb, result, oc, type_override=ftype)
        if f is None:
            continue
        loc = f.location
        key = (f.type, (loc.endpoint or loc.host) if loc else None)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


async def emit_findings(conn, scan_id: str, pb: Playbook, result: HarnessResult,
                        outcomes: list[OracleOutcome],
                        sink: Optional[EventSink] = None) -> list[Finding]:
    """Persist + publish one finding per reportable outcome (see build_findings for dedup)."""
    emitted: list[Finding] = []
    seen: set[tuple[str, Optional[str]]] = set()
    for oc in outcomes:
        ftype = oracle_finding_type(oc.result.oracle)
        # Pre-dedup against what we will emit so emit side-effects run once per distinct finding.
        peek = build_finding(scan_id, pb, result, oc, type_override=ftype)
        if peek is None:
            continue
        loc = peek.location
        key = (peek.type, (loc.endpoint or loc.host) if loc else None)
        if key in seen:
            continue
        seen.add(key)
        f = await emit_finding(conn, scan_id, pb, result, oc, sink, type_override=ftype)
        if f is not None:
            emitted.append(f)
    return emitted
