"""Auth-bootstrap squad: establish a normal authenticated session on ANY target.

Target-agnostic precondition for authed attacks (BFLA, mass-assignment, excessive-data-
exposure, authed injection, real-token JWT). Deterministic plumbing: it registers a
disposable account if a register route exists, logs in, captures the issued token/cookie
and installs it as a ScopedClient default header so every later request on the run is
authenticated — without editing each attack tool. Records the session on the blackboard
for oracles that must know a real session was held. Emits NO finding itself (a working
login is not a vuln). All HTTP routes through the ScopedClient (proxy seam).

See docs/IMPLEMENTATION_METHODS_GAP_CLOSURE.md §2.1.
"""
from __future__ import annotations

import json
import re
import secrets
from typing import Any, Optional

from ..httpc import OffScopeURLError, ScopeProxyRequiredError
from ..harness.toolbox import ToolContext, Toolbox
from ._surface import login_target

# JSON keys that commonly carry a session credential, and a JWT shape for bare-token bodies.
_TOKEN_KEYS = {"auth_token", "token", "access_token", "jwt", "id_token",
               "accesstoken", "sessiontoken", "session_token", "bearer"}
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{2,}")
# Cookie names that indicate an authenticated session (not a tracking/consent cookie).
_SESSION_COOKIE_HINTS = ("session", "token", "auth", "jwt", "sid")
_MAX_WALK_DEPTH = 6


def _walk_for_token(obj: Any, depth: int = 0) -> Optional[str]:
    """Find the first credential-looking string value in a parsed JSON body. Pure, bounded."""
    if depth > _MAX_WALK_DEPTH or not isinstance(obj, (dict, list)):
        return None
    items = obj.items() if isinstance(obj, dict) else enumerate(obj)
    for k, v in items:
        if isinstance(v, str) and len(v) >= 8 and (
            (isinstance(k, str) and k.lower() in _TOKEN_KEYS) or _JWT_RE.search(v)
        ):
            return v
        found = _walk_for_token(v, depth + 1)
        if found:
            return found
    return None


def extract_credential(body: str, headers: dict[str, str]) -> tuple[Optional[str], str]:
    """Return (credential, how) where how is 'bearer', 'cookie' or '' (none). No I/O.

    Precedence: a token in the JSON body (or a bare JWT in the raw body) -> bearer; else a
    session-looking Set-Cookie -> cookie. `headers` keys must be lower-cased by the caller.
    """
    try:
        obj = json.loads(body)
    except Exception:  # noqa: BLE001 — non-JSON body is fine; fall through to JWT/cookie
        obj = None
    tok = _walk_for_token(obj) if obj is not None else None
    if not tok:
        m = _JWT_RE.search(body or "")
        tok = m.group(0) if m else None
    if tok:
        return tok, "bearer"
    sc = headers.get("set-cookie", "") or ""
    if sc and any(h in sc.lower() for h in _SESSION_COOKIE_HINTS):
        return sc.split(";", 1)[0].strip(), "cookie"  # name=value, drop attributes
    return None, ""


def _credential_body(ident: str, pwf: str, user: str, pw: str, *, email: bool) -> dict[str, Any]:
    """Build a login/register body robust to common field-name shapes.

    Sets the discovered/identity field plus the common `username`/`password` (and, for
    register, `email`) keys, so the bootstrap works on VAmPI-shaped (username/password/
    email) and email-shaped (email/password) APIs alike. Extra keys are ignored by servers
    that don't use them.
    """
    body: dict[str, Any] = {ident: user, pwf: pw}
    body.setdefault("username", user)
    body.setdefault("password", pw)
    if email:
        body.setdefault("email", f"{user}@rts.local")
    return body


_SCHEMA = {
    "type": "object",
    "properties": {
        "register_endpoint": {"type": "string", "description": "account-creation route (optional; "
                              "derived from the login route's /register sibling when omitted)"},
        "login_endpoint": {"type": "string", "description": "login route (optional; defaults to the "
                           "discovered login surface)"},
        "username": {"type": "string"},
        "password": {"type": "string"},
    },
    "additionalProperties": False,
}


def register_authn_tools(tb: Toolbox) -> None:
    @tb.tool(
        "auth_bootstrap",
        "Establish a normal authenticated session on the discovered auth surface: register a "
        "fresh disposable account if a register route exists, then log in; capture the issued "
        "token/cookie and attach it to every subsequent request on this run. Records the session "
        "on the blackboard. Emits no finding (a working login is not a vulnerability).",
        _SCHEMA,
    )
    async def _bootstrap(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
        # Resolve the login route/fields from the discovered surface (login_target reads
        # args['endpoint']); map our login_endpoint arg onto that key.
        login_args = dict(args)
        if args.get("login_endpoint"):
            login_args["endpoint"] = args["login_endpoint"]
        login_path, ident, pwf = login_target(ctx, login_args, default_path="/users/v1/login")

        reg_path = args.get("register_endpoint")
        if not reg_path and login_path.endswith("/login"):
            reg_path = login_path[: -len("/login")] + "/register"

        user = args.get("username") or ("rts_" + secrets.token_hex(6))
        pw = args.get("password") or "Rts!Pass123"
        attempts = ctx.blackboard.setdefault("auth_bootstrap", [])

        # 1) Best-effort register (a 4xx just means the route is absent or the account exists;
        #    a scope/proxy policy error is fatal and must propagate — never swallowed).
        if reg_path:
            try:
                rr, _ = await ctx.client.post(
                    reg_path, json=_credential_body(ident, pwf, user, pw, email=True))
                attempts.append({"step": "register", "path": reg_path, "status": rr.status_code,
                                 "ex_index": len(ctx.client.log) - 1})
            except (ScopeProxyRequiredError, OffScopeURLError):
                raise
            except Exception as e:  # noqa: BLE001 — register is best-effort; login still tried
                attempts.append({"step": "register", "path": reg_path, "error": str(e)})

        # 2) Log in (the step that must succeed to mint a session).
        try:
            lr, _ = await ctx.client.post(
                login_path, json=_credential_body(ident, pwf, user, pw, email=False))
        except (ScopeProxyRequiredError, OffScopeURLError):
            raise
        except Exception as e:  # noqa: BLE001 — transport failure -> no session, fail closed
            ctx.blackboard["session"] = {"established": False, "error": str(e)}
            return {"established": False}

        tok, how = extract_credential(lr.text, {k.lower(): v for k, v in lr.headers.items()})
        attempts.append({"step": "login", "path": login_path, "status": lr.status_code,
                         "established": bool(tok), "how": how, "ex_index": len(ctx.client.log) - 1})
        if not tok:
            ctx.blackboard["session"] = {"established": False, "login_status": lr.status_code}
            return {"established": False, "login_status": lr.status_code}

        if how == "bearer":
            ctx.client.default_headers["Authorization"] = f"Bearer {tok}"
        else:  # cookie
            ctx.client.default_headers["Cookie"] = tok
        ctx.blackboard["session"] = {"established": True, "how": how, "username": user,
                                     "login_path": login_path, "credential_kind": how}
        # Never echo the credential value — only its shape/placement.
        return {"established": True, "how": how, "username": user}
