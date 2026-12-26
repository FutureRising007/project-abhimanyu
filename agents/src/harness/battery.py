"""Track B — the generic oracle battery.

`verify()` (core.py) runs ONE named oracle. The open-ended exploitation agent instead runs the
WHOLE battery of generic impact oracles over one recorded run and emits one finding per passing
oracle. This module is that fan-out — and nothing more: it imports the existing oracle registry,
adds no proof power, and preserves the invariant (confirmed ⟺ a passing non-LLM oracle on the
recorded wire). See docs/TRACK_B_OPEN_ENDED_EXPLOITATION.md §3b / §4.

Why dedup matters (§4 cross-attribution): two oracles can legitimately fire on the same place
(e.g. error-signature + reflection on one param). We keep one outcome per (oracle, location) so a
single defect is reported once — we do NOT merge across oracle *types*, because those are genuinely
distinct findings. Each oracle still only passes on its OWN probe evidence (it reads its own
blackboard slot), so an attack for X cannot satisfy oracle Y.
"""
from __future__ import annotations

from typing import Optional

from .oracles import ORACLES, OracleContext, OracleOutcome

# The generic impact oracles an open-ended run may confirm through. Detection-only /
# context-specific oracles can be included safely — each returns 'fail' (no finding) when its
# evidence slot is absent, so listing one never fabricates a finding.
DEFAULT_BATTERY: tuple[str, ...] = (
    "error-signature",      # SQLi / injection
    "reflection",           # reflected XSS / marker eval
    "file-marker",          # LFI / path traversal
    "multi-session-diff",   # BOLA / IDOR
    "forged-token-accept",  # JWT forgery
    "auth-success",         # auth bypass / default creds
    "introspection-dump",   # GraphQL introspection
    "tenant-leak",          # cross-tenant isolation
    "baas-exposure",        # exposed BaaS creds
)


def _loc_key(outcome: OracleOutcome) -> Optional[str]:
    loc = outcome.location
    if loc is None:
        return None
    return loc.endpoint or loc.host or None


def verify_all(ctx: OracleContext,
               oracle_ids: Optional[list[str]] = None) -> list[OracleOutcome]:
    """Run each named oracle over `ctx` and return every reportable outcome (verdict in
    {pass, inconclusive}), confirmed first, deduped by (oracle, location).

    `oracle_ids` defaults to DEFAULT_BATTERY; pass ["*"] for every registered oracle.
    An unknown id is skipped (not an error) so a stale playbook never crashes a run.
    """
    if oracle_ids == ["*"]:
        ids: list[str] = list(ORACLES)
    else:
        ids = list(oracle_ids) if oracle_ids else list(DEFAULT_BATTERY)

    out: list[OracleOutcome] = []
    seen: set[tuple[str, Optional[str]]] = set()
    for name in ids:
        fn = ORACLES.get(name)
        if fn is None:
            continue
        outcome = fn(ctx)
        if outcome.result.verdict not in ("pass", "inconclusive"):
            continue  # 'fail' => the control held / probe never ran => no finding
        key = (outcome.result.oracle, _loc_key(outcome))
        if key in seen:
            continue
        seen.add(key)
        out.append(outcome)

    # Confirmed (pass) before potential (inconclusive); stable within each group.
    out.sort(key=lambda o: 0 if o.result.verdict == "pass" else 1)
    return out
