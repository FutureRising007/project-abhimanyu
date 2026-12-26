"""SupplyChain squad: dependency vuln scan, dependency confusion, subdomain takeover.

All three are detection-oriented. Dependency confusion is strictly detection-only: it
never queries a public registry and never registers a package. Subdomain takeover is
detected from a service's own takeover fingerprint — the service is never claimed.
"""
from __future__ import annotations

import json
import re
from typing import Any

from ..httpc import OffScopeURLError, ScopeProxyRequiredError
from ..harness.toolbox import ToolContext, Toolbox

# --------------------------------------------------------------------------- #
#  dependency vuln scan (pure)                                                 #
# --------------------------------------------------------------------------- #
# name -> first FIXED version; a declared version below it is flagged. "0" entries
# mean the package is treated as vulnerable at any version (illustrative corpus).
KNOWN_VULN: dict[str, str] = {
    "lodash": "4.17.21",       # prototype pollution (CVE-2021-23337)
    "minimist": "1.2.6",       # prototype pollution (CVE-2021-44906)
    "jsonwebtoken": "9.0.0",   # key confusion / alg issues
    "express-jwt": "6.0.0",    # authz bypass (CVE-2020-15084)
    "marsdb": "999",           # NoSQL injection (no fixed release)
    "sanitize-html": "2.3.1",
    "node-serialize": "999",   # RCE via deserialization
}


def _semver(v: str) -> tuple[int, int, int]:
    nums = re.findall(r"\d+", (v or "").split("-")[0])
    nums = (nums + ["0", "0", "0"])[:3]
    return tuple(int(n) for n in nums)  # type: ignore[return-value]


_NON_SEMVER = {"*", "latest", "x", ""}


def scan_deps_text(text: str, known: dict[str, str] | None = None) -> dict[str, Any]:
    known = known or KNOWN_VULN
    try:
        pkg = json.loads(text)
    except Exception:  # noqa: BLE001
        return {"scanned": 0, "vulnerable": [], "non_semver": [], "manifest_ok": False}
    if not isinstance(pkg, dict):  # json.loads("null"/"[]"/"3") must not raise AttributeError
        return {"scanned": 0, "vulnerable": [], "non_semver": [], "manifest_ok": False}
    deps: dict[str, str] = {}
    for key in ("dependencies", "devDependencies", "optionalDependencies"):
        d = pkg.get(key)
        if isinstance(d, dict):
            deps.update(d)
    vulnerable, non_semver = [], []
    for name, declared in deps.items():
        fixed = known.get(name)
        if not fixed:
            continue
        cleaned = re.sub(r"[\^~>=<\s]", "", str(declared))
        low = cleaned.lower()
        # Wildcards / tags / git / file / workspace specs carry no comparable version —
        # never treat them as "below the fixed version" (that falsely flagged "*"/"latest").
        if (low in _NON_SEMVER
                or low.startswith(("http", "git", "file:", "link:", "workspace:", "npm:"))
                or not re.search(r"\d", low)):
            non_semver.append(f"{name}@{declared}")
            continue
        if _semver(cleaned) < _semver(fixed):
            vulnerable.append(f"{name}@{declared}")
    return {"scanned": len(deps), "vulnerable": sorted(vulnerable),
            "non_semver": sorted(non_semver), "manifest_ok": True}


# --------------------------------------------------------------------------- #
#  dependency confusion (pure, detection-only)                                 #
# --------------------------------------------------------------------------- #
_PUBLIC_SCOPES = {
    "@types", "@babel", "@angular", "@typescript-eslint", "@vue", "@nestjs", "@octokit",
    "@aws-sdk", "@google-cloud", "@azure", "@testing-library", "@vitejs", "@playwright",
    "@eslint", "@rollup", "@mui", "@radix-ui", "@tailwindcss", "@tanstack", "@storybook",
    "@emotion", "@reduxjs", "@fortawesome", "@sentry", "@prisma", "@trpc", "@next",
    "@remix-run", "@svelte", "@swc", "@floating-ui", "@headlessui", "@hookform",
}


def scan_confusion_text(text: str) -> dict[str, Any]:
    """Flag scoped packages whose scope is not a well-known public one — the classic
    dependency-confusion / namespace-squat vector. This is a DETECTION-ONLY heuristic:
    no public registry is queried, so confusion is never proven from the name alone."""
    try:
        pkg = json.loads(text)
    except Exception:  # noqa: BLE001
        return {"candidates": [], "manifest_ok": False}
    if not isinstance(pkg, dict):
        return {"candidates": [], "manifest_ok": False}
    names: list[str] = []
    for key in ("dependencies", "devDependencies", "optionalDependencies"):
        d = pkg.get(key)
        if isinstance(d, dict):
            names.extend(d.keys())
    candidates = [n for n in names if n.startswith("@") and n.split("/")[0] not in _PUBLIC_SCOPES]
    return {"candidates": sorted(set(candidates)), "manifest_ok": True}


# --------------------------------------------------------------------------- #
#  subdomain takeover fingerprints (pure)                                      #
# --------------------------------------------------------------------------- #
_TAKEOVER_FINGERPRINTS = [
    ("github-pages", "There isn't a GitHub Pages site here"),
    ("aws-s3", "NoSuchBucket"),
    ("aws-s3", "The specified bucket does not exist"),
    ("heroku", "no-such-app.html"),
    ("heroku", "herokucdn.com/error-pages"),
    ("fastly", "Fastly error: unknown domain"),
    ("shopify", "Sorry, this shop is currently unavailable"),
    ("surge", "project not found"),
    ("bitbucket", "Repository not found"),
]


# Generic phrases that legitimate pages may contain in prose — only count them as a
# takeover signal on a 404/410 (an error page), never on a live 200 docs/blog page.
_WEAK_TAKEOVER_PHRASES = ("project not found", "repository not found")


def match_takeover_fingerprint(body: str) -> str | None:
    low = (body or "").lower()
    for service, sig in _TAKEOVER_FINGERPRINTS:
        if sig.lower() in low:
            return service
    return None


# --------------------------------------------------------------------------- #
#  schemas                                                                     #
# --------------------------------------------------------------------------- #
_PATH_SCHEMA = {
    "type": "object",
    "properties": {"path": {"type": "string", "description": "path to the manifest/lockfile"}},
    "additionalProperties": False,
}
_TAKEOVER_SCHEMA = {
    "type": "object",
    "properties": {"path": {"type": "string", "description": "path (or subdomain root) to fetch"}},
    "additionalProperties": False,
}


def register_supplychain_tools(tb: Toolbox) -> None:
    @tb.tool(
        "scan_dependencies",
        "Fetch a package manifest (package.json) and flag declared dependencies that fall in a "
        "known-vulnerable version range. Detection.",
        _PATH_SCHEMA,
    )
    async def _deps(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
        path = args.get("path", "/package.json")
        try:
            r, _ = await ctx.client.get(path)
        except (ScopeProxyRequiredError, OffScopeURLError):
            raise  # a scope/proxy failure is NOT a clean "0 deps" (HIGH-04)
        except Exception as e:  # noqa: BLE001
            ctx.blackboard["deps"] = {"scanned": 0, "vulnerable": [], "manifest_ok": False,
                                      "error": str(e)}
            return {"scanned": 0, "vulnerable": []}
        res = scan_deps_text(r.text)
        res["status"] = r.status_code
        if r.status_code != 200:
            res["manifest_ok"] = False  # a 404/error body is not a retrieved manifest
        res["ex_index"] = len(ctx.client.log) - 1
        ctx.blackboard["deps"] = res
        return {"scanned": res["scanned"], "vulnerable": res["vulnerable"], "status": res.get("status")}

    @tb.tool(
        "scan_dependency_confusion",
        "Fetch a package manifest and flag scoped/internal packages that could be hijacked via a "
        "public-registry namespace (dependency confusion). Detection-only: never queries a "
        "registry, never registers a package.",
        _PATH_SCHEMA,
    )
    async def _confusion(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
        path = args.get("path", "/package.json")
        try:
            r, _ = await ctx.client.get(path)
        except (ScopeProxyRequiredError, OffScopeURLError):
            raise
        except Exception as e:  # noqa: BLE001
            ctx.blackboard["confusion"] = {"candidates": [], "manifest_ok": False, "error": str(e)}
            return {"candidates": []}
        res = scan_confusion_text(r.text)
        res["status"] = r.status_code
        if r.status_code != 200:
            res["manifest_ok"] = False
        res["ex_index"] = len(ctx.client.log) - 1
        ctx.blackboard["confusion"] = res
        return {"candidates": res["candidates"]}

    @tb.tool(
        "check_subdomain_takeover",
        "Fetch a (sub)domain and check its response for a known takeover fingerprint "
        "(decommissioned GitHub Pages / S3 / Heroku / Fastly / Shopify, etc.). The service is "
        "never claimed.",
        _TAKEOVER_SCHEMA,
    )
    async def _takeover(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
        path = args.get("path", "/")
        try:
            r, _ = await ctx.client.get(path)
        except (ScopeProxyRequiredError, OffScopeURLError):
            raise
        except Exception as e:  # noqa: BLE001
            ctx.blackboard["takeover"] = {"dangling": False, "error": str(e)}
            return {"dangling": False}
        fp = match_takeover_fingerprint(r.text)
        status = r.status_code
        requested_url = ""
        req = getattr(r, "request", None)
        if req is not None:
            requested_url = str(getattr(req, "url", ""))
        # A fingerprint string alone is noise (a docs/blog page may quote "NoSuchBucket").
        # Require a plausible takeover status; weak generic phrases demand a 404/410.
        dangling = False
        if fp:
            low = (r.text or "").lower()
            is_weak = any(w in low for w in _WEAK_TAKEOVER_PHRASES)
            dangling = status in (404, 410) if is_weak else status in (200, 403, 404, 410)
        ctx.blackboard["takeover"] = {
            "dangling": dangling, "fingerprint": fp if dangling else None,
            "host": ctx.client.base_url, "path": path, "requested_url": requested_url,
            "status": status, "ex_index": len(ctx.client.log) - 1,
        }
        return {"dangling": dangling, "fingerprint": fp, "status": status}
