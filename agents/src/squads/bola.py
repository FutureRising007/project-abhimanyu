"""BOLA / cross-tenant object-access tools (SaaSLogic squad).

Tools are dumb plumbing: they act and record what happened to the blackboard; the
oracle interprets. Tokens live only in the blackboard, never in LLM-facing returns.
"""
from __future__ import annotations

from typing import Any

from .. import tools as t
from ..harness.toolbox import ToolContext, Toolbox

_EMPTY = {"type": "object", "properties": {}, "additionalProperties": False}
_READ_SCHEMA = {
    "type": "object",
    "properties": {
        "account": {"type": "string", "enum": ["account_a", "account_b"]},
        "basket_id": {"type": "integer"},
    },
    "required": ["account", "basket_id"],
    "additionalProperties": False,
}


def register_bola_tools(tb: Toolbox) -> None:
    @tb.tool(
        "establish_two_sessions",
        "Register and log in two fresh disposable test accounts (A and B) on the local "
        "target. Returns their user ids and basket ids.",
        _EMPTY,
    )
    async def _establish(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
        a, b = await t.establish_two_sessions(ctx.client)
        ctx.blackboard["a"] = {"user_id": a.user_id, "basket_id": a.basket_id,
                               "email": a.email, "token": a.token}
        ctx.blackboard["b"] = {"user_id": b.user_id, "basket_id": b.basket_id,
                               "email": b.email, "token": b.token}
        return {"account_a": {"user_id": a.user_id, "basket_id": a.basket_id},
                "account_b": {"user_id": b.user_id, "basket_id": b.basket_id}}

    @tb.tool(
        "read_basket",
        "Read a basket by id using a given account's token. account is 'account_a' or "
        "'account_b'. Used to check whether one account can read another's basket.",
        _READ_SCHEMA,
    )
    async def _read(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
        account = args.get("account")
        who = ctx.blackboard.get("a") if account == "account_a" else ctx.blackboard.get("b")
        if not who:
            return {"error": "call establish_two_sessions first"}
        sess = t.Session(email=who["email"], token=who["token"],
                         basket_id=who["basket_id"], user_id=who["user_id"])
        bid = int(args["basket_id"])
        res, _ex = await t.read_basket(ctx.client, sess, bid)
        status = res.get("status") if isinstance(res, dict) else None
        body = res.get("body") if isinstance(res, dict) else None
        body = body if isinstance(body, dict) else {}
        raw = body.get("data")
        d = raw if isinstance(raw, dict) else {}
        owner = d.get("UserId")
        returned_id = d.get("id")
        ctx.blackboard.setdefault("reads", []).append({
            # "basket_id" is the REQUESTED target basket (used to filter cross-reads);
            # "returned_id" is the ACTUAL id in the response body (what the oracle checks).
            "account": account, "basket_id": bid, "status": status,
            "owner": owner, "returned_id": returned_id,
            "ex_index": len(ctx.client.log) - 1,
        })
        return {"status": status, "basket_id": bid, "owner_user_id": owner}
