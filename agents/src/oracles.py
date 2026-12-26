"""Verification oracles — independent, non-LLM confirmation methods.

An oracle is what earns the `confirmed` label; an LLM never self-reports confidence.
Oracles are pure functions over observed data so they are deterministic and unit-
testable. This is the seed of the Phase-2 reusable oracle library.
"""
from __future__ import annotations

from typing import Any

from rts_contracts import OracleResult


def _same_uid(a: Any, b: Any) -> bool:
    """Compare ids across JSON int/str representations (e.g. 27 == "27").

    None or empty/whitespace-only values never match anything.
    """
    if a is None or b is None:
        return False
    if a == b and not isinstance(a, bool) and not isinstance(b, bool):
        return True
    if isinstance(a, bool) or isinstance(b, bool):
        return False
    sa, sb = str(a).strip(), str(b).strip()
    return bool(sa) and bool(sb) and sa == sb


def bola_differential(
    *, actor_user_id: int | str | None, victim_user_id: int | str | None,
    victim_basket_id: int | str | None,
    cross_status: int, cross_body: dict[str, Any],
) -> OracleResult:
    """Multi-session differential oracle for BOLA / cross-tenant object access.

    PASS  : actor's token reads the requested victim basket (200 + returned id is the
            victim basket id + returned owner UserId is the victim, not the actor).
    FAIL  : access correctly denied (401/403) or the server returned actor's own resource.
    INCONCLUSIVE: 200 but ownership / returned object identity can't be established.
    """
    if cross_status in (401, 403):
        return OracleResult(oracle="multi-session-diff", verdict="fail",
                            detail=f"access denied (HTTP {cross_status}) — ownership control held")

    if cross_status != 200:
        return OracleResult(oracle="multi-session-diff", verdict="inconclusive",
                            detail=f"HTTP {cross_status}; cross-read did not return a readable object")

    data = (cross_body or {}).get("data", {}) if isinstance(cross_body, dict) else {}
    if not isinstance(data, dict):
        data = {}
    returned_owner = data.get("UserId")
    returned_id = data.get("id")

    # PASS requires POSITIVE proof of the victim's ownership read back from the actual
    # response body — owner UserId == the victim's id (not merely "!= actor", which let
    # owner=None / a third party through). This kills the fabricated-id tautology too:
    # ownership, not the requested id, is the proof.
    if returned_owner is None:
        return OracleResult(oracle="multi-session-diff", verdict="inconclusive",
                            detail="HTTP 200 but the response carried no owner id — cannot confirm whose object")
    if _same_uid(returned_owner, actor_user_id):
        return OracleResult(oracle="multi-session-diff", verdict="fail",
                            detail="returned the actor's own resource, not a cross-tenant object")
    # Fail closed on wrong-object responses too: a 200 with owner==victim for a DIFFERENT
    # object id is not proof that the requested victim basket was readable.
    if returned_id is not None and victim_basket_id is not None and not _same_uid(returned_id, victim_basket_id):
        return OracleResult(
            oracle="multi-session-diff", verdict="inconclusive",
            detail=(f"HTTP 200 but returned object id ({returned_id}) differs from the target victim "
                    f"basket id ({victim_basket_id}) — cannot confirm the requested object was read"))
    if victim_user_id is not None and _same_uid(returned_owner, victim_user_id):
        return OracleResult(oracle="multi-session-diff", verdict="pass",
                            detail=(f"actor (UserId={actor_user_id}) read an object owned by the victim "
                                    f"(UserId={returned_owner}, basket id={victim_basket_id}, "
                                    f"returned id={returned_id}) — cross-tenant read"))
    return OracleResult(oracle="multi-session-diff", verdict="inconclusive",
                        detail=(f"HTTP 200, owner UserId={returned_owner} is neither the actor nor the "
                                f"named victim ({victim_user_id}) — cannot confirm the targeted cross-tenant read"))
