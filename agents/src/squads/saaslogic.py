"""SaaSLogic squad tools: GraphQL introspection, multi-tenant isolation (planted-marker
cross-read), and BaaS key-leak detection.

Tools are deterministic plumbing recording to the blackboard; oracles decide verdicts.
HTTP to the target routes through the ScopedClient (proxy seam).

NOTE: the former `race_burst` tool and `double-spend` oracle were removed (HIGH-13 13e):
they were wired into zero playbooks and passed on a bare 2xx count without any
business-state differential — an evidence-weak path that could only ever mint a false
`confirmed`. Re-introduce race testing only with a real pre/post state delta.
"""
from __future__ import annotations

import re
from typing import Any

from .. import tools as t
from ..httpc import OffScopeURLError, ScopeProxyRequiredError
from ..harness.toolbox import ToolContext, Toolbox
from ._surface import tagged_target

# ---- GraphQL ---- #
# A real (bounded) introspection subset: query/mutation roots plus types WITH their
# field definitions, so the oracle can require genuine schema disclosure (not 1 bare type).
_INTROSPECTION = (
    "query IntrospectionQuery { __schema { "
    "queryType { name } mutationType { name } "
    "types { name kind fields { name args { name type { name kind ofType { name kind } } } } } "
    "} }"
)
_GQL_SCHEMA = {
    "type": "object",
    "properties": {"path": {"type": "string", "description": "GraphQL endpoint path"}},
    "additionalProperties": False,
}

# ---- BaaS bundle scan ---- #
_BUNDLE_SCHEMA = {
    "type": "object",
    "properties": {"path": {"type": "string", "description": "client JS bundle path to scan"}},
    "additionalProperties": False,
}
_BAAS_PATTERNS = [
    ("supabase", "url", re.compile(r"https://[a-z0-9]{8,}\.supabase\.co")),
    ("supabase", "anon-key", re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
    ("firebase", "api-key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("firebase", "db-url", re.compile(r"https://[a-z0-9\-]+\.firebaseio\.com")),
]

# ---- tenant isolation ---- #
_TENANT_SCHEMA = {
    "type": "object",
    "properties": {"product_id": {"type": "integer", "description": "product to plant as the marker"},
                   "quantity": {"type": "integer", "description": "1-5 (target may cap per product)"}},
    "additionalProperties": False,
}


def scan_bundle_text(text: str) -> dict[str, Any]:
    """Pure helper (unit-testable): find the first BaaS credential pair in bundle text."""
    provider = key_type = None
    url_hit = key_hit = None
    for prov, kind, rx in _BAAS_PATTERNS:
        m = rx.search(text)
        if not m:
            continue
        if kind in ("url", "db-url"):
            provider, url_hit = prov, m.group(0)
        else:
            provider, key_type, key_hit = prov, kind, m.group(0)
    found = bool(key_hit)  # a key is the credential; a bare URL alone is not enough
    return {"found": found, "provider": provider, "key_type": key_type,
            "endpoint": url_hit, "has_key": bool(key_hit)}


def _coerce_product_id(value: Any) -> Any:
    """Coerce product_id to int when possible (LLMs may pass "1" for 1)."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return value


def _same_id(x: Any, y: Any) -> bool:
    """Compare ids robustly across int/str JSON representations (1 == "1")."""
    if x is None or y is None or isinstance(x, bool) or isinstance(y, bool):
        return False
    try:
        return int(x) == int(y)
    except (TypeError, ValueError):
        return x == y


def register_saaslogic_tools(tb: Toolbox) -> None:
    @tb.tool(
        "graphql_introspect",
        "POST a GraphQL introspection query to the target (default path /graphql) and record "
        "whether the full schema is returned (introspection left enabled).",
        _GQL_SCHEMA,
    )
    async def _graphql(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
        path = tagged_target(ctx, args, tag="graphql", default="/graphql")
        try:
            r, _ = await ctx.client.post(path, json={"query": _INTROSPECTION})
        except (ScopeProxyRequiredError, OffScopeURLError):
            raise  # never swallow a scope/proxy failure as a clean negative (HIGH-04)
        except Exception as e:  # noqa: BLE001
            ctx.blackboard.setdefault("graphql_attempts", []).append(
                {"status": -1, "has_schema": False, "has_fields": False,
                 "type_count": 0, "error": str(e)})
            ctx.blackboard.setdefault("graphql", {"status": -1, "has_schema": False,
                                                  "has_fields": False, "type_count": 0})
            return {"status": -1, "has_schema": False}

        status = r.status_code
        has_schema = has_fields = False
        type_count = 0
        try:
            body = r.json()
        except Exception:  # noqa: BLE001
            body = None
        # A real schema dump requires HTTP 200, NO GraphQL errors, and types that carry
        # field definitions — not a single bare type name (HIGH-13 13b).
        if status == 200 and isinstance(body, dict) and not body.get("errors"):
            data = body.get("data")
            schema = data.get("__schema") if isinstance(data, dict) else None
            types = schema.get("types") if isinstance(schema, dict) else None
            if isinstance(types, list):
                type_count = len(types)
                has_fields = any(
                    isinstance(ty, dict) and isinstance(ty.get("fields"), list) and ty.get("fields")
                    for ty in types)
                has_schema = type_count >= 3 and has_fields

        attempt = {"status": status, "has_schema": has_schema, "has_fields": has_fields,
                   "type_count": type_count, "ex_index": len(ctx.client.log) - 1}
        ctx.blackboard.setdefault("graphql_attempts", []).append(attempt)

        # Best-so-far (HIGH-13 13c single-slot fix): never let a later blocked probe
        # overwrite a prior full introspection.
        def _rank(g: Any) -> int:
            if not isinstance(g, dict):
                return -1
            if g.get("has_schema") and g.get("has_fields"):
                return 2
            return 1 if g.get("type_count") else 0

        if _rank(attempt) >= _rank(ctx.blackboard.get("graphql")):
            ctx.blackboard["graphql"] = attempt
        return {"status": status, "has_schema": has_schema,
                "has_fields": has_fields, "type_count": type_count}

    @tb.tool(
        "scan_client_bundle",
        "Fetch a client-side JS bundle and scan it for leaked Backend-as-a-Service credentials "
        "(Supabase / Firebase). Detection-only: no live request is made with any key found.",
        _BUNDLE_SCHEMA,
    )
    async def _bundle(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
        path = tagged_target(ctx, args, tag="client_bundle", default="/main.js")
        try:
            r, _ = await ctx.client.get(path)
            text = r.text
            status = r.status_code
        except (ScopeProxyRequiredError, OffScopeURLError):
            raise  # fail closed on scope/proxy policy errors — never swallow into found=False
        except Exception as e:  # noqa: BLE001
            ctx.blackboard["baas"] = {"found": False, "error": str(e)}
            return {"found": False}
        hit = scan_bundle_text(text)
        hit.update({"status": status, "ex_index": len(ctx.client.log) - 1,
                    "live_cross_tenant": False})  # live RLS check stays OFF (safety)
        ctx.blackboard["baas"] = hit
        # never echo the key itself back to the LLM — only its shape
        return {"found": hit["found"], "provider": hit.get("provider"),
                "key_type": hit.get("key_type"), "status": status}

    @tb.tool(
        "plant_and_crossread",
        "Establish two disposable tenants, have tenant A plant a unique-quantity marker item in "
        "A's basket, then have tenant B read A's basket. Records whether the marker crossed over.",
        _TENANT_SCHEMA,
    )
    async def _plant(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
        product_id = _coerce_product_id(args.get("product_id", 1))
        try:
            qty = max(1, min(int(args.get("quantity", 2)), 5))  # targets may cap per-product qty
        except (TypeError, ValueError):
            qty = 2
        a = ctx.blackboard.get("a")
        b = ctx.blackboard.get("b")
        if not (a and b):
            sa, sb = await t.establish_two_sessions(ctx.client)
            ctx.blackboard["a"] = {"user_id": sa.user_id, "basket_id": sa.basket_id,
                                   "email": sa.email, "token": sa.token}
            ctx.blackboard["b"] = {"user_id": sb.user_id, "basket_id": sb.basket_id,
                                   "email": sb.email, "token": sb.token}
            a, b = ctx.blackboard["a"], ctx.blackboard["b"]
        sess_a = t.Session(email=a["email"], token=a["token"], basket_id=a["basket_id"], user_id=a["user_id"])
        sess_b = t.Session(email=b["email"], token=b["token"], basket_id=b["basket_id"], user_id=b["user_id"])
        # Plant a specific product into A's basket: its later appearance in B's read of
        # A's basket (bound to A's basket id / user id, with a 2xx plant) is proof the
        # data crossed the tenant boundary.
        plant, _ = await t.add_basket_item(ctx.client, sess_a, product_id, qty)
        res, _ = await t.read_basket(ctx.client, sess_b, a["basket_id"])
        plant_status = plant.get("status") if isinstance(plant, dict) else None
        status = res.get("status") if isinstance(res, dict) else None
        body = res.get("body") if isinstance(res, dict) else None
        body = body if isinstance(body, dict) else {}
        raw_data = body.get("data")
        d = raw_data if isinstance(raw_data, dict) else {}
        raw_products = d.get("Products")
        products = raw_products if isinstance(raw_products, list) else []

        # Bind the response to A's basket, NOT B's own basket: if the server ignored the
        # URL id and returned B's own basket (or B's user id), a product B already owned
        # would otherwise look like a cross-tenant leak.
        ret_basket_id = d.get("id")
        ret_user_id = d.get("UserId")
        # Every identity field the server DID include must point at A (and at least one
        # must be present): rejects both B's own basket id and a conflicting owner id.
        identity_ok = (
            (ret_basket_id is not None or ret_user_id is not None)
            and (ret_basket_id is None or _same_id(ret_basket_id, a.get("basket_id")))
            and (ret_user_id is None or _same_id(ret_user_id, a.get("user_id")))
        )

        plant_ok = (isinstance(plant_status, int) and not isinstance(plant_status, bool)
                    and 200 <= plant_status < 300)
        def _item_matches_marker(p: Any) -> bool:
            if not isinstance(p, dict) or not _same_id(p.get("id"), product_id):
                return False
            # When the server exposes the planted quantity (direct or Juice-Shop nested
            # BasketItem.quantity), require it to match too so a pre-existing item with the
            # same product_id and different quantity cannot false-positive.
            item_qty = p.get("quantity")
            if item_qty is None and isinstance(p.get("BasketItem"), dict):
                item_qty = p["BasketItem"].get("quantity")
            if item_qty is not None:
                return _same_id(item_qty, qty)
            return True

        has_marker = any(_item_matches_marker(p) for p in products)
        visible = bool(status == 200 and plant_ok and identity_ok and has_marker)
        ctx.blackboard["tenant"] = {
            "marker": product_id, "plant_status": plant_status, "visible": visible,
            "status": status, "actor_user": a["user_id"], "victim_user": b["user_id"],
            "returned_basket_id": ret_basket_id, "returned_user_id": ret_user_id,
            "ex_index": len(ctx.client.log) - 1,
        }
        return {"status": status, "plant_status": plant_status,
                "marker_product": product_id, "marker_crossed": visible}
