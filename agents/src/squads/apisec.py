"""API-logic squad: authenticated access-control & object-property attacks.

Deterministic probes for BFLA (§3.6), mass assignment (§3.7) and excessive data exposure
(§3.8). They lean on the §2.1 auth bootstrap: when `auth_bootstrap` has run first in the
playbook, the session credential rides every request via ScopedClient.default_headers, so
these probes act as a normal authenticated user without extra wiring. Tools record to the
blackboard; the non-LLM oracles decide the verdict. All HTTP routes through the ScopedClient.

See docs/IMPLEMENTATION_METHODS_GAP_CLOSURE.md §3.6–3.8.
"""
from __future__ import annotations

import asyncio
import json
import secrets
from typing import Any, Optional

from ..httpc import OffScopeURLError, ScopeProxyRequiredError
from ..harness.toolbox import ToolContext, Toolbox
from ._surface import object_target


def _json_field(body: str, field: str) -> Any:
    """Return the first value of `field` anywhere in a JSON body (scalar only), else None."""
    try:
        obj = json.loads(body or "")
    except Exception:  # noqa: BLE001
        return None
    fl = (field or "").lower()

    def walk(o: Any, d: int = 0) -> Any:
        if d > 6:
            return None
        if isinstance(o, dict):
            for k, v in o.items():
                if str(k).lower() == fl and not isinstance(v, (dict, list)):
                    return v
                r = walk(v, d + 1)
                if r is not None:
                    return r
        elif isinstance(o, list):
            for x in o:
                r = walk(x, d + 1)
                if r is not None:
                    return r
        return None
    return walk(obj)

_BFLA_SCHEMA = {
    "type": "object",
    "properties": {
        "admin_path": {"type": "string", "description": "privileged/admin function path to invoke"},
        "method": {"type": "string", "description": "HTTP method (default GET)"},
        "body": {"type": "object", "description": "optional JSON body for the privileged call"},
    },
    "additionalProperties": False,
}
_MASS_SCHEMA = {
    "type": "object",
    "properties": {
        "register_endpoint": {"type": "string"},
        "field": {"type": "string", "description": "privileged field to inject (default 'admin')"},
        "value": {"description": "value for the injected field (default true)"},
        "readback_endpoint": {"type": "string", "description": "readback template, e.g. /users/v1/{username}"},
    },
    "additionalProperties": False,
}
_EXPOSURE_SCHEMA = {
    "type": "object",
    "properties": {
        "endpoint": {"type": "string", "description": "user/collection endpoint to inspect"},
    },
    "additionalProperties": False,
}
_TAMPER_SCHEMA = {
    "type": "object",
    "properties": {
        "action_endpoint": {"type": "string", "description": "state-changing route (order/cart/checkout)"},
        "field": {"type": "string", "description": "client-supplied value the server should own (default 'price')"},
        "legit_value": {"description": "the legitimate/catalogue value (for the differential)"},
        "tampered_value": {"description": "the attacker value to inject (default 0.01)"},
        "body": {"type": "object", "description": "base request body the field is injected into"},
        "readback": {"type": "string", "description": "GET path to read resulting state (optional; else the POST response is used)"},
    },
    "additionalProperties": False,
}
_CSRF_SCHEMA = {
    "type": "object",
    "properties": {
        "mutation_endpoint": {"type": "string", "description": "cookie-authenticated state-changing route"},
        "body": {"type": "object", "description": "mutation body (a unique marker value proves the change)"},
        "readback": {"type": "string", "description": "GET path to confirm the state change (optional)"},
    },
    "additionalProperties": False,
}
_RACE_SCHEMA = {
    "type": "object",
    "properties": {
        "action_endpoint": {"type": "string", "description": "a once-only / rate-limited action route"},
        "body": {"type": "object", "description": "request body for the action"},
        "n": {"type": "integer", "minimum": 2, "maximum": 30, "description": "concurrent requests (default 20)"},
        "success_marker": {"type": "string", "description": "substring marking a successful action (optional)"},
        "allowed_max": {"type": "integer", "description": "the maximum allowed successes (default 1)"},
        "readback": {"type": "string", "description": "GET path to read a counter after the burst (optional)"},
        "counter_field": {"type": "string", "description": "JSON field holding the counter (optional)"},
    },
    "additionalProperties": False,
}


def register_apisec_tools(tb: Toolbox) -> None:
    @tb.tool(
        "bfla_probe",
        "Invoke a privileged/admin function once with the bootstrapped low-privilege session and "
        "once unauthenticated, recording both responses so the oracle can prove broken "
        "function-level authorization (a normal user reaching an admin-only function).",
        _BFLA_SCHEMA,
    )
    async def _bfla_probe(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
        admin_path = args.get("admin_path") or object_target(ctx, args, default_path="/users/v1/_debug")
        method = (args.get("method") or "GET").upper()
        body = args.get("body")
        # Unauthenticated baseline: blank out any bootstrapped default credential for this call.
        noauth = {"Authorization": "", "Cookie": ""}
        try:
            ur, _ = await ctx.client.request(method, admin_path, headers=noauth, json=body)
            unauth = {"status": ur.status_code}
        except (ScopeProxyRequiredError, OffScopeURLError):
            raise
        except Exception as e:  # noqa: BLE001
            unauth = {"status": -1, "error": str(e)}
        # Low-privilege call: the bootstrapped session default headers apply automatically.
        try:
            lr, _ = await ctx.client.request(method, admin_path, json=body)
        except (ScopeProxyRequiredError, OffScopeURLError):
            raise
        except Exception as e:  # noqa: BLE001
            ctx.blackboard["bfla"] = {"lowpriv": {"status": -1, "error": str(e),
                                                  "path": f"{method} {admin_path}"}, "unauth": unauth}
            return {"error": str(e)}
        ctx.blackboard["bfla"] = {
            "lowpriv": {"status": lr.status_code, "body": lr.text, "path": f"{method} {admin_path}",
                        "ex_index": len(ctx.client.log) - 1},
            "unauth": unauth,
        }
        return {"lowpriv_status": lr.status_code, "unauth_status": unauth.get("status")}

    @tb.tool(
        "mass_assign_probe",
        "Create one account with an extra privileged field set (e.g. admin=true) and one control "
        "account without it, then read both back, so the oracle can prove the client-supplied field "
        "took effect on the server (mass assignment / BOPLA write-side).",
        _MASS_SCHEMA,
    )
    async def _mass_assign_probe(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
        reg = args.get("register_endpoint") or "/users/v1/register"
        field = args.get("field") or "admin"
        value = args.get("value", True)
        readback = args.get("readback_endpoint")
        u_inj = "rts_" + secrets.token_hex(5)
        u_ctl = "rts_" + secrets.token_hex(5)
        pw = "Rts!Pass123"
        inj_body = {"username": u_inj, "password": pw, "email": f"{u_inj}@rts.local", field: value}
        ctl_body = {"username": u_ctl, "password": pw, "email": f"{u_ctl}@rts.local"}
        try:
            ir, _ = await ctx.client.post(reg, json=inj_body)
            accepted = ir.status_code in (200, 201)
            await ctx.client.post(reg, json=ctl_body)
        except (ScopeProxyRequiredError, OffScopeURLError):
            raise
        except Exception as e:  # noqa: BLE001
            ctx.blackboard["massassign"] = {"field": field, "error": str(e)}
            return {"error": str(e)}

        def _rb(u: str) -> str:
            if readback and "{username}" in readback:
                return readback.replace("{username}", u)
            return readback or f"/users/v1/{u}"

        inj_readback, ctl_readback, ex_index = "", "", None
        try:
            r1, _ = await ctx.client.get(_rb(u_inj))
            inj_readback, ex_index = r1.text, len(ctx.client.log) - 1
            r2, _ = await ctx.client.get(_rb(u_ctl))
            ctl_readback = r2.text
        except (ScopeProxyRequiredError, OffScopeURLError):
            raise
        except Exception:  # noqa: BLE001 — readback best-effort; oracle handles missing data
            pass
        ctx.blackboard["massassign"] = {
            "field": field, "injected_value": value, "injected_readback": inj_readback,
            "control_readback": ctl_readback, "accepted": accepted, "status": ir.status_code,
            "endpoint": f"POST {reg}", "ex_index": ex_index,
        }
        return {"accepted": accepted}

    @tb.tool(
        "data_exposure_probe",
        "Fetch a user/collection endpoint with the bootstrapped session and record the response so "
        "the oracle can detect credential-class fields (passwords, hashes, tokens) returned to the "
        "client — excessive data exposure.",
        _EXPOSURE_SCHEMA,
    )
    async def _data_exposure_probe(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
        endpoint = args.get("endpoint") or object_target(ctx, args, default_path="/users/v1/_debug")
        try:
            r, _ = await ctx.client.get(endpoint)
        except (ScopeProxyRequiredError, OffScopeURLError):
            raise
        except Exception as e:  # noqa: BLE001
            ctx.blackboard["data_exposure"] = {"body": "", "status": -1, "error": str(e),
                                               "endpoint": f"GET {endpoint}"}
            return {"error": str(e)}
        ctx.blackboard["data_exposure"] = {"body": r.text, "status": r.status_code,
                                           "endpoint": f"GET {endpoint}", "ex_index": len(ctx.client.log) - 1}
        return {"status": r.status_code, "length": len(r.text)}

    @tb.tool(
        "tamper_probe",
        "Parameter-tampering probe: submit a state-changing action with a client-supplied value the "
        "server should own (e.g. price=0.01, quantity=-1), then read the resulting state so the oracle "
        "can prove the server acted on the tampered value rather than its own figure.",
        _TAMPER_SCHEMA,
    )
    async def _tamper_probe(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
        endpoint = args.get("action_endpoint") or object_target(ctx, args, default_path="/api/order")
        field = args.get("field") or "price"
        legit = args.get("legit_value")
        tampered = args.get("tampered_value", 0.01)
        readback = args.get("readback")
        attack_body = dict(args.get("body") or {})
        attack_body[field] = tampered
        try:
            ar, _ = await ctx.client.post(endpoint, json=attack_body)
            accepted = ar.status_code in (200, 201)
        except (ScopeProxyRequiredError, OffScopeURLError):
            raise
        except Exception as e:  # noqa: BLE001
            ctx.blackboard["tamper"] = {"field": field, "legit_value": legit,
                                        "tampered_value": tampered, "readback_value": None,
                                        "error": str(e)}
            return {"error": str(e)}
        ex_index = len(ctx.client.log) - 1
        if readback and str(readback).startswith("/"):
            try:
                rr, _ = await ctx.client.get(readback)
                readback_body, ex_index = rr.text, len(ctx.client.log) - 1
            except (ScopeProxyRequiredError, OffScopeURLError):
                raise
            except Exception:  # noqa: BLE001
                readback_body = ar.text
        else:
            readback_body = ar.text  # the action response echoes resulting state
        ctx.blackboard["tamper"] = {
            "field": field, "legit_value": legit, "tampered_value": tampered,
            "readback_value": _json_field(readback_body, field), "accepted": accepted,
            "status": ar.status_code, "endpoint": f"POST {endpoint}", "ex_index": ex_index,
        }
        return {"accepted": accepted, "status": ar.status_code}

    @tb.tool(
        "csrf_probe",
        "CSRF probe (cookie sessions only): replay a state-changing request with the session cookie "
        "but no anti-CSRF token and a cross-origin Origin/Referer, then read back the state, so the "
        "oracle can prove a cookie-authenticated mutation succeeds without CSRF protection.",
        _CSRF_SCHEMA,
    )
    async def _csrf_probe(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
        session = ctx.blackboard.get("session") or {}
        how = session.get("how") or ""
        endpoint = args.get("mutation_endpoint") or object_target(ctx, args, default_path="/api/profile")
        body = dict(args.get("body") or {"rts_csrf_marker": "changed-" + secrets.token_hex(4)})
        readback = args.get("readback")
        marker = next((v for v in body.values() if isinstance(v, str)), None)
        hdr = {"Origin": "https://evil.rts.invalid", "Referer": "https://evil.rts.invalid/"}
        try:
            mr, _ = await ctx.client.post(endpoint, json=body, headers=hdr)
            mstatus = mr.status_code
        except (ScopeProxyRequiredError, OffScopeURLError):
            raise
        except Exception as e:  # noqa: BLE001
            ctx.blackboard["csrf"] = {"how": how, "mutation_status": -1, "error": str(e)}
            return {"error": str(e)}
        ex_index = len(ctx.client.log) - 1
        if readback and str(readback).startswith("/"):
            try:
                rr, _ = await ctx.client.get(readback)
                changed = bool(marker) and marker in (rr.text or "")
                ex_index = len(ctx.client.log) - 1
            except (ScopeProxyRequiredError, OffScopeURLError):
                raise
            except Exception:  # noqa: BLE001
                changed = False
        else:
            changed = bool(marker) and marker in (mr.text or "")
        ctx.blackboard["csrf"] = {
            "how": how, "mutation_status": mstatus, "readback_changed": changed,
            "csrf_token_present": False, "endpoint": f"POST {endpoint}", "ex_index": ex_index,
        }
        return {"mutation_status": mstatus, "readback_changed": changed, "cookie_session": how == "cookie"}

    @tb.tool(
        "race_probe",
        "Race-condition probe: fire N concurrent identical requests at a once-only/rate-limited action "
        "and count successful outcomes (optionally reading a counter before/after), so the oracle can "
        "prove a limit overrun (an action that must succeed at most once succeeds >=2 times).",
        _RACE_SCHEMA,
    )
    async def _race_probe(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
        endpoint = args.get("action_endpoint") or object_target(ctx, args, default_path="/api/redeem")
        body = args.get("body") or {}
        try:
            n = max(2, min(int(args.get("n", 20)), 30))
        except (TypeError, ValueError):
            n = 20
        marker = args.get("success_marker")
        allowed_max = args.get("allowed_max", 1)
        readback = args.get("readback")
        counter_field = args.get("counter_field")

        async def _read_counter() -> Optional[Any]:
            if not (readback and str(readback).startswith("/") and counter_field):
                return None
            try:
                rr, _ = await ctx.client.get(readback)
                return _json_field(rr.text, counter_field)
            except (ScopeProxyRequiredError, OffScopeURLError):
                raise
            except Exception:  # noqa: BLE001
                return None

        counter_before = await _read_counter()

        async def _one() -> bool:
            try:
                r, _ = await ctx.client.post(endpoint, json=body)
                ok = r.status_code in (200, 201)
                if ok and marker:
                    ok = marker in (r.text or "")
                return ok
            except (ScopeProxyRequiredError, OffScopeURLError):
                raise  # a scope/proxy error must abort the whole burst (fail closed)
            except Exception:  # noqa: BLE001
                return False

        results = await asyncio.gather(*[_one() for _ in range(n)])
        successes = sum(1 for ok in results if ok)
        ex_index = len(ctx.client.log) - 1
        counter_after = await _read_counter()
        if counter_after is not None:
            ex_index = len(ctx.client.log) - 1
        ctx.blackboard["race"] = {
            "fired": n, "successes": successes, "allowed_max": allowed_max,
            "counter_before": counter_before, "counter_after": counter_after,
            "endpoint": f"POST {endpoint}", "ex_index": ex_index,
        }
        return {"fired": n, "successes": successes}
