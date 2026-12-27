"""Schema-aware recon: discover + parse an OpenAPI / Swagger spec.

A huge share of real APIs and SaaS apps publish their whole route map in a standard
place. Parsing it turns a bare host into a full surface map (routes, methods, params,
auth, request-body field names) with zero guessing — the single biggest generalization
win over the Juice-Shop-flavoured seed probes. Handles OpenAPI 3.x and Swagger 2.0,
JSON or YAML. Pure parsing (``parse_spec``) is unit-testable with no network.
"""
from __future__ import annotations

import json
from typing import Any, Optional

# Where specs live, most-common first. Fetched THROUGH the scope proxy via the scanner.
SPEC_PATHS = [
    "/openapi.json", "/swagger.json", "/v3/api-docs", "/api-docs",
    "/openapi.yaml", "/openapi", "/swagger/v1/swagger.json", "/api/swagger.json",
    "/v2/api-docs", "/api-docs/swagger.json", "/docs/openapi.json",
]

_AUTH_HINT = ("login", "signin", "sign-in", "authenticate", "auth/token", "oauth", "token", "session")


def _load(text: str) -> Optional[dict]:
    """Parse a spec body as JSON, falling back to YAML (optional dependency)."""
    text = (text or "").strip()
    if not text:
        return None
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except (json.JSONDecodeError, ValueError):
        pass
    try:
        import yaml  # optional; present in the scanner image
        obj = yaml.safe_load(text)
        return obj if isinstance(obj, dict) else None
    except Exception:  # noqa: BLE001 — not a spec we can read
        return None


def _is_spec(obj: dict) -> bool:
    return isinstance(obj, dict) and ("openapi" in obj or "swagger" in obj) and isinstance(obj.get("paths"), dict)


def _resolve_ref(ref: str, root: dict, _depth: int = 0) -> dict:
    """Resolve a local '#/a/b/c' $ref against the root document (shallow, cycle-guarded)."""
    if _depth > 6 or not isinstance(ref, str) or not ref.startswith("#/"):
        return {}
    cur: Any = root
    for seg in ref[2:].split("/"):
        seg = seg.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and seg in cur:
            cur = cur[seg]
        else:
            return {}
    return cur if isinstance(cur, dict) else {}


def _schema_fields(schema: dict, root: dict, _depth: int = 0) -> list[str]:
    """Collect top-level JSON field names from a request-body schema (one $ref hop)."""
    if not isinstance(schema, dict) or _depth > 6:
        return []
    if "$ref" in schema:
        return _schema_fields(_resolve_ref(schema["$ref"], root, _depth + 1), root, _depth + 1)
    props = schema.get("properties")
    if isinstance(props, dict):
        return [str(k) for k in props.keys()]
    # allOf/oneOf/anyOf — merge child property names.
    out: list[str] = []
    for comb in ("allOf", "oneOf", "anyOf"):
        for sub in schema.get(comb, []) or []:
            for f in _schema_fields(sub, root, _depth + 1):
                if f not in out:
                    out.append(f)
    return out


def _body_fields(operation: dict, root: dict, swagger2: bool) -> list[str]:
    fields: list[str] = []
    if swagger2:
        for p in operation.get("parameters", []) or []:
            if isinstance(p, dict) and p.get("in") == "body":
                for f in _schema_fields(p.get("schema", {}), root):
                    if f not in fields:
                        fields.append(f)
    else:
        content = (operation.get("requestBody", {}) or {}).get("content", {}) or {}
        for ct in ("application/json", "application/x-www-form-urlencoded", "*/*"):
            media = content.get(ct)
            if isinstance(media, dict):
                for f in _schema_fields(media.get("schema", {}), root):
                    if f not in fields:
                        fields.append(f)
                break
    return fields


def _query_params(operation: dict) -> list[str]:
    out: list[str] = []
    for p in operation.get("parameters", []) or []:
        if isinstance(p, dict) and p.get("in") == "query":
            name = str(p.get("name") or "").strip()
            if name and name not in out:
                out.append(name)
    return out


def _base_prefix(spec: dict) -> str:
    """OpenAPI-3 servers[0].url path, or Swagger-2 basePath, as a leading-slash prefix."""
    servers = spec.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        from urllib.parse import urlsplit
        p = urlsplit(str(servers[0].get("url") or "")).path or ""
        return "/" + p.strip("/") if p.strip("/") else ""
    bp = str(spec.get("basePath") or "").strip("/")
    return "/" + bp if bp else ""


def parse_spec(spec: dict) -> list[dict]:
    """Flatten a spec into endpoint descriptors:
    {path, methods:[...], query_params:[...], fields:[...], auth:bool, source:'openapi'}.
    One descriptor per path (methods/fields unioned)."""
    if not _is_spec(spec):
        return []
    swagger2 = "swagger" in spec and "openapi" not in spec
    prefix = _base_prefix(spec)
    out: dict[str, dict] = {}
    for raw_path, item in (spec.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        path = prefix + raw_path if prefix and not raw_path.startswith(prefix) else raw_path
        if not path.startswith("/"):
            path = "/" + path
        desc = out.setdefault(path, {"path": path, "methods": [], "query_params": [],
                                     "fields": [], "auth": False, "source": "openapi"})
        # path-level parameters apply to every operation
        shared_params = item.get("parameters", []) if isinstance(item.get("parameters"), list) else []
        for method, op in item.items():
            m = method.upper()
            if m not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS") or not isinstance(op, dict):
                continue
            if m not in desc["methods"]:
                desc["methods"].append(m)
            merged = {**op, "parameters": (op.get("parameters", []) or []) + shared_params}
            for q in _query_params(merged):
                if q not in desc["query_params"]:
                    desc["query_params"].append(q)
            for f in _body_fields(op, spec, swagger2):
                if f not in desc["fields"]:
                    desc["fields"].append(f)
            if op.get("security") or any(h in path.lower() for h in _AUTH_HINT):
                desc["auth"] = True
    return list(out.values())


async def discover(scanner, origin_root: str) -> list[dict]:
    """Try each candidate spec path through the scope proxy; parse the first real spec found.
    Returns endpoint descriptors (possibly empty). Never raises — recon continues regardless."""
    for sp in SPEC_PATHS:
        try:
            res = await scanner.fetch_full(origin_root.rstrip("/") + sp)
        except Exception:  # noqa: BLE001 — scope/transport issue on one candidate; try the rest
            continue
        if not res:
            continue
        status, text, _hdrs = res
        if status < 200 or status >= 300:
            continue
        spec = _load(text)
        if spec and _is_spec(spec):
            eps = parse_spec(spec)
            if eps:
                print(f"[recon] OpenAPI/Swagger parsed at {sp}: {len(eps)} route(s)")
                return eps
    return []
