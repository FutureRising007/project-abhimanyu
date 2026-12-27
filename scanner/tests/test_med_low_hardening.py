"""Medium/Low scanner hardening tests (MED-05 idempotency, MED-06 patterns, MED-07 URLs)."""
from __future__ import annotations

import asyncio
import base64
import json
import math
import uuid

import httpx
import pytest

from src.graph_sink import GraphSink
from src.httpc import OffScopeURLError, ScopedScanner
from src.recon.pipeline import _same_origin_paths, run_recon
from src.secrets.scanner import scan_text
from src.whitebox.extract import extract, extract_file
from src.whitebox.populate import populate_secrets


def _b64u(obj: dict) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _jwt(payload: dict) -> str:
    return f"{_b64u({'alg': 'HS256', 'typ': 'JWT'})}.{_b64u(payload)}.{'s' * 16}"


def test_supabase_service_detected_all_alignments_and_spaces():
    # Compact across all 12 alignments + standard spaced json.dumps
    for k in range(12):
        tok = _jwt({"iss": "supabase", "ref": "x" * k, "role": "service_role"})
        hits = [h for h in scan_text(f"const K = '{tok}';\n") if h.pattern_id in ("jwt", "supabase-service")]
        assert len(hits) == 1 and hits[0].pattern_id == "supabase-service", (k, hits)
        assert hits[0].severity == "critical" and tok[-12:] not in hits[0].match_redacted

    spaced = json.dumps({"role": "service_role", "iss": "supabase"})
    seg = base64.urlsafe_b64encode(spaced.encode()).decode().rstrip("=")
    tok2 = f"{_b64u({'alg': 'HS256'})}.{seg}.{'t' * 16}"
    ids = [h.pattern_id for h in scan_text(tok2) if h.pattern_id in ("jwt", "supabase-service")]
    assert ids == ["supabase-service"]

    anon = _jwt({"role": "anon", "iss": "supabase"})
    ids_anon = [h.pattern_id for h in scan_text(anon) if h.pattern_id in ("jwt", "supabase-service")]
    assert ids_anon == ["jwt"]


def test_populate_secrets_keeps_distinct_same_line_and_skips_public_urls():
    line = "const a='AKIAIOSFODNN7EXAMPLE'; const b='AKIA1234567890ABCDEF';"
    hits = [h for h in scan_text(line, "cfg.js") if h.pattern_id == "aws-access-key-id"]
    assert len(hits) == 2
    cfg_hits = scan_text('const u="https://abcdefghij0123456789.supabase.co"; const k="file.p12";', "app.js")
    sink = GraphSink("s-med")
    populate_secrets(sink, hits + cfg_hits)
    secrets = [n for n in sink.nodes if n.kind == "Secret"]
    assert len(secrets) == 2  # two distinct same-line secrets NOT collapsed
    ftypes = [n.attrs["type"] for n in sink.nodes if n.kind == "Finding"]
    assert ftypes.count("exposed-secret") == 2  # no supabase-url / pkcs12 false findings
    tags = {t for n in sink.nodes if n.kind == "CodeFile" for t in (n.attrs.get("tags") or [])}
    assert "baas-supabase" in tags and "pkcs12-reference" in tags


def test_whitebox_regex_positives_and_negatives_and_method_capture():
    # yaml.load cases (incl. nested ')' inside f.read() before SafeLoader)
    assert not any(it.tags and "deserialization" in it.tags for it in extract("yaml.load(f.read(), Loader=yaml.SafeLoader)"))
    assert not any("deserialization" in it.tags for it in extract("yaml.load(data, Loader=SafeLoader)"))
    assert any("deserialization" in it.tags for it in extract("yaml.load(data)"))
    assert any("deserialization" in it.tags for it in extract("yaml.load(data, Loader=yaml.UnsafeLoader)"))

    # SQL cases
    for pos in (
        'cursor.execute("SELECT * FROM u WHERE id=" + uid)',
        'pool.query("SELECT * FROM u WHERE id=" + req.query.id)',
        'cursor.execute(f"SELECT * FROM u WHERE id={uid}")',
        'pool.query(`SELECT * FROM u WHERE id=${id}`)',
        'cursor.execute("SELECT * FROM u WHERE id=%s" % uid)',
    ):
        assert any("sqli" in it.tags for it in extract(pos)), pos
    for neg in (
        'cursor.execute("SELECT 1 + 1 FROM dual")',
        'cursor.execute("SELECT * FROM u WHERE id=%s", (uid,))',
        'cursor.execute("SELECT * FROM u WHERE id=$1", [uid])',
    ):
        assert not any("sqli" in it.tags for it in extract(neg)), neg

    # Multiline shell=True
    assert any("cmd_injection" in it.tags for it in extract("subprocess.run(\n    cmd,\n    shell=True\n)"))
    assert not any("cmd_injection" in it.tags for it in extract("subprocess.run(cmd, shell=False)"))

    # HTTP method captured and concrete line snippet
    r_items = [it for it in extract("app.get('/x', a)\napp.post('/x', b)\n", "r.js") if it.kind == "Endpoint"]
    assert {it.method for it in r_items} == {"GET", "POST"}
    assert all(it.line_text for it in r_items)


def test_sink_evidence_snippet_is_source_line_not_just_function_name():
    from src.whitebox.populate import populate_code
    sink = GraphSink("s-snip")
    populate_code(sink, extract("eval(user_input)\n", "a.py"))
    sink_f = next(f for f in sink.findings if f.ftype == "dangerous-code-sink")
    assert sink_f.evidence["snippet"] == "eval(user_input)"


def test_extract_file_size_cap(tmp_path):
    big = tmp_path / "bundle.js"
    big.write_text("eval(x)\n" * 250_000, encoding="utf-8")  # ~2.25 MB > 2 MB cap
    assert big.stat().st_size > 2_000_000
    assert extract_file(big) == []


class _Txn:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class _RecConn:
    def __init__(self):
        self.calls = []

    def transaction(self):
        return _Txn()

    async def execute(self, sql, *args):
        self.calls.append((sql, args))


def test_graph_sink_cross_instance_determinism_and_conflict_sql():
    sid = str(uuid.uuid4())
    c1, c2 = _RecConn(), _RecConn()
    for conn in (c1, c2):
        s = GraphSink(sid, conn)
        h = s.node("Host", "http://t")
        e = s.node("Endpoint", "/x")
        s.edge(h, e, "routes_to")
        s.finding("dangerous-code-sink", "WebExploit", "v:1", location={"file": "a", "line": 1})
        asyncio.run(s.flush())

    assert len(c1.calls) == len(c2.calls)
    for (sql1, a1), (sql2, a2) in zip(c1.calls, c2.calls):
        assert "ON CONFLICT (id) DO NOTHING" in sql1
        assert a1[0] == a2[0]  # identical PK generated across two separate sink instances
    # findings insert explicitly supplies id (column 1) and chain_id
    f_sql, f_args = c1.calls[-1]
    assert f_sql.strip().startswith("INSERT INTO findings (id,")
    assert isinstance(f_args[0], uuid.UUID) and isinstance(f_args[-2], uuid.UUID)

    # NaN rejected by allow_nan=False before hitting Postgres
    bad = GraphSink(sid, _RecConn())
    bad.node("Host", "http://x", metric=float("nan"))
    with pytest.raises(ValueError):
        asyncio.run(bad.flush())


def test_scanner_probe_off_origin_rejected_before_network():
    calls = []

    def handler(req):
        calls.append(str(req.url))
        return httpx.Response(200, text="ok")

    async def go():
        s = ScopedScanner("http://target.local:3000", allow_direct=True,
                          transport=httpx.MockTransport(handler))
        try:
            with pytest.raises(OffScopeURLError):
                await s.probe("http://evil.com/y")
            with pytest.raises(OffScopeURLError):
                await s.probe("http://target.local:3000@evil.com/x")
            with pytest.raises(OffScopeURLError):
                await s.probe("//evil.com/z")
            p = await s.probe("http://target.local:3000/ok")
            assert p is not None and p.status == 200
        finally:
            await s.aclose()

    asyncio.run(go())
    assert calls == ["http://target.local:3000/ok"]


def test_same_origin_html_entities_case_and_default_port():
    paths = _same_origin_paths(
        "http://Example.COM:80/",
        '<a href="/p?a=1&amp;b=2">a</a><a href="HTTP://example.com:80/q">q</a>',
    )
    assert "/p?a=1&b=2" in paths and "/q" in paths


def test_second_hop_does_not_double_prefix_target_path(monkeypatch):
    from src.recon import tools as recon_tools
    seen_paths = []

    async def _fake_katana(url, *, proxy=None, timeout=150.0):
        # katana returns a full URL whose path starts with the /app prefix. It is now turned
        # into an Endpoint node DIRECTLY (katana already fetched it) — never re-probed — so the
        # node path must be '/app/katana-page', not the old '/app/app/katana-page' wire bug.
        return [{"url": "http://host:3000/app/katana-page", "method": "GET",
                 "status": 200, "body": "", "headers": {}}]

    monkeypatch.setattr(recon_tools, "katana_crawl", _fake_katana)

    def handler(req: httpx.Request) -> httpx.Response:
        seen_paths.append(req.url.path)
        # Every 200 page links to '/app/deep' so the discovered second-hop set is non-empty.
        return httpx.Response(200, text='<a href="/app/deep">d</a><a href="/app/rel">r</a>')

    async def go():
        # Target itself has path prefix '/app' — exercise run_recon end-to-end, not just sop().
        target = "http://host:3000/app"
        scanner = ScopedScanner(target, allow_direct=True,
                                transport=httpx.MockTransport(handler))
        from src.recon.pipeline import _same_origin_paths as sop
        assert sop(target, '<a href="/app/deep">d</a>') == ["/app/deep"]
        g = GraphSink("s-prefix")
        await run_recon(g, target, scanner=scanner)
        ep_vals = {n.value for n in g.nodes if n.kind == "Endpoint"}
        # katana's route is recorded as a node verbatim (built from its crawl, NOT re-probed)…
        assert "/app/katana-page" in ep_vals
        assert "/app/katana-page" not in seen_paths   # proof it was never re-requested
        # …the second-hop link WAS probed on origin root…
        assert "/app/deep" in seen_paths
        # …and nothing anywhere double-prefixed the target's '/app' segment (MED-07).
        assert not any(p.startswith("/app/app") for p in seen_paths), [p for p in seen_paths if p.startswith("/app/app")]
        assert not any(v.startswith("/app/app") for v in ep_vals), [v for v in ep_vals if v.startswith("/app/app")]

    asyncio.run(go())


def test_get_post_same_route_stay_distinct_and_unify_with_recon_get():
    from src.whitebox.populate import populate_code

    sink = GraphSink("s-routes")
    host = sink.node("Host", "http://t:3000")
    recon_get = sink.node("Endpoint", "/x", method="GET", path="/x", route="/x", tags=["api"])
    sink.edge(host, recon_get, "routes_to")

    src = (
        "app.get('/x', (req, res) => {\n"     # line 1
        "  eval(req.query.a);\n"               # line 2 -> GET /x handler
        "app.post('/x', (req, res) => {\n"    # line 3
        "  eval(req.body.b);\n"                # line 4 -> POST /x handler
    )
    populate_code(sink, extract(src, "routes.js"))

    eps = [n for n in sink.nodes if n.kind == "Endpoint"]
    assert len(eps) == 2, [(e.value, e.attrs) for e in eps]  # GET /x and POST /x NOT collapsed
    by_method = {e.attrs.get("method"): e for e in eps}
    assert set(by_method) == {"GET", "POST"}
    assert by_method["GET"].id == recon_get.id, "whitebox GET /x must unify with recon GET /x"
    assert by_method["POST"].id != recon_get.id

    # Each handler's sink attributed ONLY to its own route's Endpoint node.
    reaches = [(e.src, e.dst) for e in sink.edges if e.relation == "reaches"]
    by_id = {n.id: n for n in sink.nodes}
    get_sinks = [d for s, d in reaches if s == by_method["GET"].id]
    post_sinks = [d for s, d in reaches if s == by_method["POST"].id]
    assert len(get_sinks) == 1 and len(post_sinks) == 1
    assert get_sinks != post_sinks
    assert by_id[get_sinks[0]].attrs["line"] == 2
    assert by_id[post_sinks[0]].attrs["line"] == 4

    # Host linked to both endpoints (recon via routes_to, whitebox-only POST via exposes)
    # without duplicate parallel edges to the same node pair.
    host_dsts = {e.dst for e in sink.edges if e.src == host.id}
    assert {by_method["GET"].id, by_method["POST"].id} <= host_dsts


def test_graph_sink_edge_dedup_and_finding_row_id_chain_node_alignment():
    sid = str(uuid.uuid4())
    c = _RecConn()
    s = GraphSink(sid, c)
    h = s.node("Host", "http://t")
    e = s.node("Endpoint", "/x")
    s.edge(h, e, "routes_to")
    s.edge(h, e, "routes_to")
    assert len([ed for ed in s.edges if ed.relation == "routes_to"]) == 1
    fn = s.finding("dangerous-code-sink", "WebExploit", "v:1", location={"file": "a", "line": 1})
    assert fn.attrs["finding_id"] == fn.id
    asyncio.run(s.flush())
    f_sql, f_args = c.calls[-1]
    assert "ON CONFLICT (id) DO NOTHING" in f_sql
    assert f_args[0] == uuid.UUID(fn.id)  # findings.id == Finding node id
    assert f_args[-2] == uuid.UUID(fn.id)  # chain_id == same Finding node id
