"""Unit tests for the BOLA differential oracle (pure, no network)."""
from __future__ import annotations

from src.oracles import bola_differential


def test_pass_on_cross_tenant_read():
    o = bola_differential(
        actor_user_id=26, victim_user_id=27, victim_basket_id=7,
        cross_status=200, cross_body={"data": {"id": 7, "UserId": 27}},
    )
    assert o.verdict == "pass"
    assert o.oracle == "multi-session-diff"


def test_fail_when_access_denied():
    o = bola_differential(
        actor_user_id=26, victim_user_id=27, victim_basket_id=7,
        cross_status=401, cross_body={},
    )
    assert o.verdict == "fail"


def test_fail_when_returns_own_resource():
    # The server returned the actor's own basket (owner == actor) — not cross-tenant.
    o = bola_differential(
        actor_user_id=26, victim_user_id=27, victim_basket_id=7,
        cross_status=200, cross_body={"data": {"id": 7, "UserId": 26}},
    )
    assert o.verdict == "fail"


def test_inconclusive_when_ownership_unknown():
    # 200 but the body carried no owner id -> cannot confirm whose object -> NOT a pass.
    o = bola_differential(
        actor_user_id=26, victim_user_id=27, victim_basket_id=7,
        cross_status=200, cross_body={"data": {"id": 999}},
    )
    assert o.verdict == "inconclusive"


def test_inconclusive_when_owner_is_a_third_party():
    # 200, but the object's owner is neither the actor nor the NAMED victim. That is not
    # the targeted cross-tenant read we set out to prove -> inconclusive, not a false pass.
    o = bola_differential(
        actor_user_id=26, victim_user_id=27, victim_basket_id=7,
        cross_status=200, cross_body={"data": {"id": 7, "UserId": 99}},
    )
    assert o.verdict == "inconclusive"


def test_pass_needs_victim_ownership_not_just_non_actor():
    # Regression guard for the old tautology: a 200 with owner==victim is the proof;
    # owner==None (previously PASSED) must NOT confirm.
    assert bola_differential(actor_user_id=26, victim_user_id=27, victim_basket_id=7,
                             cross_status=200, cross_body={"data": {"id": 7, "UserId": 27}}).verdict == "pass"
    assert bola_differential(actor_user_id=26, victim_user_id=27, victim_basket_id=7,
                             cross_status=200, cross_body={"data": {"id": 7, "UserId": None}}).verdict == "inconclusive"
