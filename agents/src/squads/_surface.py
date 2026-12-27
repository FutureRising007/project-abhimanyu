"""Read the DISCOVERED target surface inside a squad tool.

The harness stashes the matched recon surface on both ``ctx.surface`` (a pydantic Surface)
and ``ctx.blackboard["surface"]`` (its dict form). These helpers let every attack tool aim
at the target's REAL route / field names, with the old Juice-Shop literal demoted to a
fallback used only when recon found nothing. Precedence everywhere: explicit tool ``args`` →
discovered surface → literal default.
"""
from __future__ import annotations

from typing import Any

# Field-name hints for the identity (username/email) input of a login or signup form.
_IDENTITY_HINTS = ("email", "e-mail", "mail", "username", "user", "login", "userid",
                   "user_id", "identifier", "account")


def surface_dict(ctx: Any) -> dict:
    """The discovered surface as a plain dict, or {} when none was forwarded."""
    bb = getattr(ctx, "blackboard", None)
    if isinstance(bb, dict) and isinstance(bb.get("surface"), dict):
        return bb["surface"]
    s = getattr(ctx, "surface", None)
    if s is None:
        return {}
    if isinstance(s, dict):
        return s
    try:
        return s.model_dump(mode="json")
    except Exception:  # noqa: BLE001 — a non-model surface is non-fatal
        return {}


def _tags(d: dict) -> list[str]:
    return [str(t).lower() for t in (d.get("tags") or [])]


def login_target(ctx: Any, args: dict | None = None, *,
                 default_path: str = "/rest/user/login",
                 default_identity: str = "email",
                 default_password: str = "password") -> tuple[str, str, str]:
    """Resolve (login_path, identity_field, password_field) for an auth attack.

    Uses an explicit args['endpoint'] if given, else the discovered login/signup surface
    (path + learned identity/password field names), else the Juice-Shop defaults."""
    args = args or {}
    d = surface_dict(ctx)
    path = args.get("endpoint") or default_path
    ident = default_identity
    pw = default_password
    if ("login_form" in _tags(d)) and d.get("path"):
        if not args.get("endpoint"):
            path = d["path"]
        fields = [str(f) for f in (d.get("fields") or [])]
        if d.get("identity_field"):
            ident = str(d["identity_field"])
        elif fields:
            ident = next((f for f in fields if any(h in f.lower() for h in _IDENTITY_HINTS)), fields[0])
        if d.get("password_field"):
            pw = str(d["password_field"])
        elif fields:
            pw = next((f for f in fields if "pass" in f.lower()), default_password)
    return path, ident, pw


def query_target(ctx: Any, args: dict | None = None, *,
                 default_path: str = "/rest/products/search",
                 default_param: str = "q") -> tuple[str, str]:
    """Resolve (query_path, param_name) for a reflected-input / error-based probe."""
    args = args or {}
    d = surface_dict(ctx)
    path = args.get("endpoint") or default_path
    param = args.get("param") or default_param
    if ("query_param" in _tags(d)) and d.get("path"):
        raw = str(d["path"])
        if not args.get("endpoint"):
            path = raw.split("?", 1)[0]
        if not args.get("param"):
            if "?" in raw and "=" in raw.split("?", 1)[1]:
                param = raw.split("?", 1)[1].split("=", 1)[0] or default_param
            elif d.get("query_params"):
                param = str(d["query_params"][0])
    return path, param


# Field-name hints for a file/path parameter of a file-serving route.
_FILE_HINTS = ("file", "path", "filename", "doc", "document", "page", "template",
               "download", "load", "read", "resource", "name")


def file_target(ctx: Any, args: dict | None = None, *,
                default_path: str = "/ftp", default_param: str | None = None) -> tuple[str, str | None]:
    """Resolve (base_path, param_name) for a file-read / LFI probe from a discovered file_param
    (or file-ish query_param) surface. ``param_name`` is None when the route carries the file in
    the path itself. Precedence: explicit args → discovered surface → literal default."""
    args = args or {}
    d = surface_dict(ctx)
    path = args.get("endpoint")
    param = args.get("param")
    tags = _tags(d)
    if (("file_param" in tags) or ("query_param" in tags)) and d.get("path"):
        qps = [str(q) for q in (d.get("query_params") or [])]
        if not path:
            path = str(d["path"]).split("?", 1)[0]
        if not param:
            param = next((q for q in qps if any(h in q.lower() for h in _FILE_HINTS)),
                         qps[0] if qps else None)
    return (path or default_path), (param if param is not None else default_param)


def tagged_target(ctx: Any, args: dict | None = None, *, tag: str,
                  arg_key: str = "path", default: str) -> str:
    """Resolve a route whose surface carries ``tag`` (e.g. 'graphql', 'client_bundle'):
    explicit args[arg_key] → the tagged discovered surface's path → the literal default."""
    args = args or {}
    if args.get(arg_key):
        return str(args[arg_key])
    d = surface_dict(ctx)
    if tag in _tags(d) and d.get("path"):
        return str(d["path"])
    return default


def object_target(ctx: Any, args: dict | None = None, *,
                  default_path: str) -> str:
    """Resolve the object-id route for a BOLA/IDOR probe (template kept as-is; the caller
    substitutes the id). Prefers an explicit args['endpoint'], then an object_id surface."""
    args = args or {}
    d = surface_dict(ctx)
    if args.get("endpoint"):
        return str(args["endpoint"])
    if ("object_id_in_path" in _tags(d)) and d.get("path"):
        return str(d["path"])
    return default_path
