"""External recon tool detection + invocation (Path B: wrap ProjectDiscovery CLIs
when present, fall back to pure-Python otherwise).

Each tool is optional: on a box without it installed, `available` is False and the
pipeline uses its built-in fallback. In the Docker image these binaries ship, so
the same pipeline runs the real tools with no code change.
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
from dataclasses import dataclass


@dataclass(frozen=True)
class Tool:
    name: str          # binary name on PATH
    role: str          # subdomains | ports | http | crawl | nuclei

    @property
    def available(self) -> bool:
        return shutil.which(self.name) is not None

    def run(self, args: list[str], stdin: str | None = None, timeout: int = 120) -> str | None:
        """Synchronous runner — for LOCAL, non-target commands only. Target-touching crawls
        MUST use the async helpers below so they route through the Go scope proxy and never
        block the event loop (HIGH-11)."""
        if not self.available:
            return None
        try:
            proc = subprocess.run(
                [self.name, *args],
                input=stdin,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            return proc.stdout
        except (subprocess.SubprocessError, OSError):
            return None


async def _run_cli_async(argv: list[str], *, timeout: float = 45.0,
                         env: dict | None = None, stdin: str | None = None) -> str:
    """Run an external CLI off the event loop with a hard timeout and exit-code check.
    A missing binary yields "" (the pipeline falls back to pure-Python recon); a timeout
    kills AND reaps the child (never a zombie) and raises; a non-zero exit raises with a
    stderr snippet so a failed crawl is never silently treated as a clean empty result."""
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.PIPE if stdin is not None else None,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
    except (FileNotFoundError, OSError):
        return ""
    payload = stdin.encode() if stdin is not None else None
    try:
        out, err = await asyncio.wait_for(proc.communicate(input=payload), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        try:
            await proc.communicate()  # reap the child
        except Exception:  # noqa: BLE001
            pass
        raise TimeoutError(f"{argv[0]} timed out after {timeout}s")
    if proc.returncode != 0:
        raise RuntimeError(f"{argv[0]} exited {proc.returncode}: {err.decode(errors='ignore')[:300]}")
    return out.decode(errors="ignore")


def _proxy_env(proxy: str) -> dict:
    """Force BOTH proxy env vars to the scope proxy and clear NO_PROXY, so an external CLI's
    own HTTP client routes through the proxy and never honors an ambient corporate proxy.
    httpx in httpc.py uses trust_env=False, but external CLIs read the environment."""
    e = dict(os.environ)
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        e[k] = proxy
    e["NO_PROXY"] = ""
    e["no_proxy"] = ""
    return e


# The Phase-4 toolchain (EXECUTION_PLAN §51). Detected at runtime.
SUBFINDER = Tool("subfinder", "subdomains")
AMASS = Tool("amass", "subdomains")
NAABU = Tool("naabu", "ports")
HTTPX = Tool("httpx", "http")
KATANA = Tool("katana", "crawl")
NUCLEI = Tool("nuclei", "nuclei")

ALL = [SUBFINDER, AMASS, NAABU, HTTPX, KATANA, NUCLEI]


def toolchain_status() -> dict[str, bool]:
    """Which external tools are present (for the report / --dry-run)."""
    return {t.name: t.available for t in ALL}


async def subfinder_domains(domain: str, *, timeout: float = 45.0) -> list[str]:
    # subfinder is passive OSINT (DNS data sources), not direct target traffic, so it needs
    # no scope proxy; still run it off-loop with a timeout and exit-code check.
    exe = shutil.which(SUBFINDER.name)
    if not exe:
        return []
    try:
        out = await _run_cli_async([exe, "-silent", "-d", domain], timeout=timeout)
    except (RuntimeError, TimeoutError) as e:
        print(f"[recon] subfinder failed: {e}")
        return []
    return [ln.strip() for ln in out.splitlines() if ln.strip()]


async def katana_crawl(url: str, *, proxy: str | None = None, timeout: float = 150.0) -> list[dict]:
    """Crawl `url` with katana (JSONL) THROUGH the Go scope proxy and return one descriptor per
    endpoint katana ACTUALLY FETCHED: ``{"url", "method", "status", "body", "headers"}``.

    Because katana already performed the request, the recon pipeline builds Endpoint nodes
    straight from these — with NO second probe — so a crawled route survives a target that
    throttles or rate-limits the re-probe (a bandwidth-limited tunnel, a metered API). Entries
    katana only saw in a link but never fetched carry ``status=None``; the caller drops those.

    Fail-closed: with no proxy we do NOT run an unproxied crawl (Rule #3) — return [] and let the
    pure-Python fallback run. Raises on timeout/non-zero exit so the caller logs it and falls back
    (never silent).

    Tuned for coverage (validated against Google Crawl Maze: 8 -> ~26 expected leaves): a deep
    crawl that also parses JS, follows form actions, and pulls known files. `-crawl-duration`
    caps wall-time so a large site self-terminates WITH results before the subprocess timeout;
    a small target (an API, a few HTML pages) empties its queue in seconds, so no slowdown."""
    exe = shutil.which(KATANA.name)
    if not exe:
        return []
    if not proxy:
        print("[recon] katana skipped: SCOPE_PROXY_URL unset (fail-closed)")
        return []
    out = await _run_cli_async(
        [exe, "-silent", "-jsonl", "-u", url, "-proxy", proxy,
         "-depth", "8",              # Crawl-Maze leaves sit many levels down
         "-js-crawl",                # parse endpoints out of referenced JS
         "-known-files", "all",      # robots.txt + sitemap.xml (needs depth >= 3)
         "-automatic-form-fill",     # follow <form> actions (form/action test cases)
         "-crawl-duration", "100",   # wall-time cap in seconds (self-terminate with results)
         "-field-scope", "rdn",      # stay on the registered domain
         "-concurrency", "20", "-rate-limit", "120"],
        timeout=timeout, env=_proxy_env(proxy))
    endpoints: list[dict] = []
    for ln in out.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            obj = json.loads(ln)
        except json.JSONDecodeError:
            continue
        req = obj.get("request") or {}
        resp = obj.get("response") or {}
        ep = req.get("endpoint")
        if not ep:
            continue
        status = resp.get("status_code")
        # katana normalises header keys to snake_case; map to the hyphenated lower-case form
        # classify()/tech-detect expect ('www-authenticate', 'x-powered-by', 'server').
        raw_headers = resp.get("headers") or {}
        headers = {str(k).replace("_", "-").lower(): v for k, v in raw_headers.items()}
        endpoints.append({
            "url": ep,
            "method": (req.get("method") or "GET").upper(),
            "status": status if isinstance(status, int) else None,
            "body": resp.get("body") or "",
            "headers": headers,
        })
    return endpoints


async def httpx_probe(urls: list[str], *, proxy: str | None = None, timeout: float = 45.0) -> list[dict]:
    exe = shutil.which(HTTPX.name)
    if not exe or not urls:
        return []
    if not proxy:
        print("[recon] httpx skipped: SCOPE_PROXY_URL unset (fail-closed)")
        return []
    out = await _run_cli_async(
        [exe, "-silent", "-json", "-tech-detect", "-status-code", "-http-proxy", proxy],
        timeout=timeout, env=_proxy_env(proxy), stdin="\n".join(urls))
    rows = []
    for ln in out.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            rows.append(json.loads(ln))
        except json.JSONDecodeError:
            continue
    return rows
