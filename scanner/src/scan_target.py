"""Layer-1 scanner orchestrator (zero-LLM).

    target (+ optional repo) -> recon + white-box + secret scan -> typed graph

Populates the shared nodes/edges tables the Go control plane reads for
surface-match + kill-chains. All HTTP recon routes through the scope proxy when
SCOPE_PROXY_URL is set.

    uv run python -m src.scan_target --target http://localhost:3000
    uv run python -m src.scan_target --target http://localhost:3000 --repo ../path/to/src
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from .browser import dom_surface
from .graph_sink import GraphSink
from .recon import run_recon, toolchain_status
from .recon.pipeline import TargetUnreachableError
from .secrets import scan_tree as scan_secrets
from .whitebox import extract_tree, populate_code, populate_secrets


async def _connect(pg_url: str):
    try:
        import asyncpg
    except ImportError as e:
        print(f"[!] asyncpg not installed ({e})")
        return None
    try:
        return await asyncpg.connect(pg_url, command_timeout=30, timeout=10)
    except Exception as e:  # noqa: BLE001
        print(f"[!] Postgres unreachable: {e}")
        return None


async def _create_scan(conn, target: str, repo: str | None) -> str:
    row = await conn.fetchrow(
        "INSERT INTO scans (target, repo_url, status) VALUES ($1, NULLIF($2,''), 'recon') RETURNING id::text",
        target, repo or "")
    return row["id"]


async def run(target: str, repo: str | None, scan_id: str | None, pg_url: str | None,
              proxy: str | None) -> int:
    proxy = proxy if proxy is not None else (os.getenv("SCOPE_PROXY_URL") or None)

    # ---- validate inputs up front (clean exit 2, nothing persisted) — HIGH-12 ----
    tp = urlsplit(target)
    if tp.scheme not in ("http", "https") or not tp.netloc:
        print(f"[x] --target must be an http(s) URL, got {target!r}", file=sys.stderr)
        return 2
    if repo:
        if "://" in repo or repo.startswith(("http://", "https://")):
            print(f"[x] --repo must be a LOCAL directory, not a URL ({repo!r}). "
                  f"Clone it first and pass the local path.", file=sys.stderr)
            return 2
        if not Path(repo).is_dir():
            print(f"[x] --repo path does not exist or is not a directory: {repo}", file=sys.stderr)
            return 2

    tc = toolchain_status()
    print(f"== scanner ==  target={target}  repo={repo or '-'}  "
          f"proxy={proxy or 'DIRECT'}")
    print(f"toolchain: " + ", ".join(f"{k}={'yes' if v else 'no'}" for k, v in tc.items()))

    # Fail closed: if a DB was expected (not --no-db) but is unreachable, abort with a
    # non-zero code and print NO consumable "SCAN <id>" line. Otherwise the old code
    # exited 0 with a random in-memory UUID, which demo-run.sh fed to run_scan whose
    # FK inserts then failed — ending in the console silently showing the bundled demo
    # fixture as if it were a live scan. Honest failure beats a fake green.
    conn = None
    if pg_url:
        conn = await _connect(pg_url)
        if conn is None:
            print("[x] Postgres is required but unavailable — aborting. No scan was persisted.")
            print("    (Use --no-db only for offline/in-memory testing; a real run needs the DB.)")
            return 2

    # created_here gates failure status writes: we only mark a scan 'failed' if THIS run
    # created it — never clobber a pre-existing scan row's status on a recon failure.
    created_here = False
    try:
        if conn:
            if scan_id:
                try:
                    uuid.UUID(scan_id)
                except (ValueError, TypeError, AttributeError):
                    print(f"[x] invalid --scan-id (not a UUID): {scan_id!r}", file=sys.stderr)
                    return 2
                row = await conn.fetchrow("SELECT target, status FROM scans WHERE id=$1::uuid", scan_id)
                if row is None:
                    print(f"[x] scan {scan_id} does not exist", file=sys.stderr)
                    return 2
            else:
                scan_id = await _create_scan(conn, target, repo)
                created_here = True
        scan_id = scan_id or str(uuid.uuid4())
        sink = GraphSink(scan_id, conn)

        host = await run_recon(sink, target, proxy=proxy)
        print(f"recon: host tech={host.attrs.get('tech')}")

        if repo:
            # Run CPU/disk-heavy regex scans in worker threads so they don't block the
            # asyncio loop; populate the in-memory sink sequentially on the main loop.
            # extract_tree/scan_tree raise ValueError on a missing/non-dir root (caught below).
            items = await asyncio.to_thread(extract_tree, repo)
            populate_code(sink, items)
            hits = await asyncio.to_thread(scan_secrets, repo)
            populate_secrets(sink, hits)
            print(f"white-box: {len(items)} code items, {len(hits)} secret hits")

        dom = await dom_surface(target)
        print(f"browser: {dom['note']}")

        n, e = sink.counts()
        await sink.flush()
        if conn:
            # Record Layer-1 completion via a meta flag (no status enum migration): status
            # transitions stay owned by the attack lifecycle (attacking/done/failed).
            try:
                await conn.execute(
                    "UPDATE scans SET meta = COALESCE(meta,'{}'::jsonb) || $2::jsonb WHERE id=$1::uuid",
                    scan_id, json.dumps({"layer1_complete": True,
                                         "layer1_finished_at": datetime.now(timezone.utc).isoformat()}))
            except Exception as me:  # noqa: BLE001 — a meta write failure must not fail the scan
                print(f"[!] could not record layer1 completion meta: {me}", file=sys.stderr)
            print(f"\nSCAN {scan_id}")
            print(f"graph: {n} nodes, {e} edges, {len(sink.findings)} finding(s)  (persisted=yes)")
        else:
            # In-memory only: do NOT print a "SCAN <id>" line — nothing is persisted, so
            # no downstream step should attach to this id.
            print(f"\n[in-memory] graph: {n} nodes, {e} edges, {len(sink.findings)} finding(s) "
                  f"(persisted=no — scan NOT recorded)")
        print("surface tags: " + (", ".join(f"{k}={v}" for k, v in sorted(sink.tag_counts().items())) or "none"))
        return 0
    except Exception as e:  # noqa: BLE001 — ANY failure is a clean exit 2, never a traceback
        # Covers TargetUnreachableError, ScopeProxyRequiredError, a bad --repo (ValueError),
        # DB/flush errors, etc. Print to stderr, mark the scan failed ONLY if we created it,
        # and return 2 with NO "SCAN <id>" line so demo-run.sh aborts instead of showing a
        # clean-looking empty/fixture scan.
        print(f"[x] scanner failed: {type(e).__name__}: {e}", file=sys.stderr)
        if conn and scan_id and created_here:
            try:
                await conn.execute(
                    "UPDATE scans SET status='failed', finished_at=now() WHERE id=$1::uuid", scan_id)
            except Exception:  # noqa: BLE001
                pass
        return 2
    finally:
        if conn:
            await conn.close()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--repo", default=None)
    ap.add_argument("--scan-id", default=None)
    ap.add_argument("--postgres-url", default=os.getenv(
        "POSTGRES_URL", "postgres://rts:rts_postgres_dev_change_me@localhost:5433/redteam"))
    ap.add_argument("--no-db", action="store_true", help="skip Postgres, in-memory only")
    ap.add_argument("--proxy", default=None)
    args = ap.parse_args()
    pg = None if args.no_db else args.postgres_url
    raise SystemExit(asyncio.run(run(args.target, args.repo, args.scan_id, pg, args.proxy)))


if __name__ == "__main__":
    main()
