"""Regression guards for whitebox-extractor and secret-scanner false pos/neg fixes."""
from __future__ import annotations

from src.graph_sink import GraphSink
from src.secrets.scanner import _redact, scan_text
from src.whitebox.extract import extract
from src.whitebox.populate import populate_code


def _tags(items, kind):
    return {t for it in items if it.kind == kind for t in it.tags}


def test_jsonwebtoken_import_not_tagged_but_sign_call_is():
    assert extract("const jwt = require('jsonwebtoken');\n") == []
    items = extract("const t = jwt.sign(payload, secret);\n")
    assert any(it.kind == "AuthIdentity" and "jwt" in it.tags for it in items)


def test_sequelize_query_interpolation_flagged_sqli():
    items = extract("sequelize.query(`SELECT * FROM users WHERE id=${req.params.id}`)\n")
    assert "sqli" in _tags(items, "CodeSink")


def test_safe_yaml_load_not_flagged():
    assert extract("data = yaml.load(f, Loader=yaml.SafeLoader)\n") == []
    assert any(it.kind == "CodeSink" for it in extract("data = yaml.load(f)\n"))


def test_subprocess_shell_true_with_nested_call():
    items = extract("subprocess.run(build_cmd(opts), shell=True)\n")
    assert "cmd_injection" in _tags(items, "CodeSink")


def test_route_id_param_tagged_but_slug_not():
    assert any("object_id_in_path" in it.tags
               for it in extract("app.get('/users/:id', h)\n") if it.kind == "Endpoint")
    assert not any("object_id_in_path" in it.tags
                   for it in extract("app.get('/items/:grid', h)\n") if it.kind == "Endpoint")


def test_distinct_secrets_on_one_line_both_kept():
    line = "a='AKIAIOSFODNN7EXAMPLE' b='AKIA1234567890ABCDEF'\n"
    hits = [h for h in scan_text(line) if h.pattern_id == "aws-access-key-id"]
    assert len(hits) == 2


def test_redact_never_shows_tail():
    r = _redact("postgres://user:supersecretpassword@db.internal.host")
    assert "host" not in r and "…" in r


def test_handler_span_attributes_sink_to_owning_route_only():
    # The sink lives inside /run's handler (line 3, just after /run at line 2); it must be
    # attributed to /run and NEVER to /health — no all-to-all Cartesian (HIGH-08 Part C).
    items = extract(
        "app.get('/health', h)\n"       # line 1
        "app.post('/run', h2)\n"        # line 2
        "child_process.exec(userInput)\n",  # line 3 -> belongs to /run
        path="server.js")
    sink = GraphSink("scan1")
    populate_code(sink, items)
    reaches = [e for e in sink.edges if e.relation == "reaches"]
    assert len(reaches) == 1, reaches  # exactly one route owns the sink
    by_id = {n.id: n for n in sink.nodes}
    owner = by_id[reaches[0].src]
    # Canonical Endpoint identity is "<METHOD> <route>" (MED-06 Step 3), so GET /x and
    # POST /x never collapse into one file:path node.
    assert owner.value == "POST /run"            # /run owns it
    assert owner.attrs.get("method") == "POST" and owner.attrs.get("route") == "/run"
    assert all(by_id[e.src].attrs.get("route") != "/health" for e in reaches)  # /health does NOT


def test_sink_far_from_any_handler_is_not_attributed():
    # A module-level sink 200 lines below the only route is outside its handler span and a
    # single-route fallback still shouldn't invent a reach across a huge gap... but a
    # single-route file DOES attribute (one handler). Here two routes + a far sink -> no link.
    src = "app.get('/a', h)\n" + "x = 1\n" * 100 + "app.post('/b', h2)\n" + "y = 1\n" * 100 + "eval(z)\n"
    items = extract(src, path="multi.js")
    sink = GraphSink("scan1")
    populate_code(sink, items)
    reaches = [e for e in sink.edges if e.relation == "reaches"]
    assert reaches == []  # eval() is >80 lines past /b and there are 2 routes -> unattributed


def test_graph_sink_unions_tags_on_merge():
    sink = GraphSink("scan1")
    sink.node("Endpoint", "x:/a", tags=["api"])
    n = sink.node("Endpoint", "x:/a", tags=["graphql"])
    assert set(n.attrs["tags"]) == {"api", "graphql"}


class _FakeTxn:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class _FakeConn:
    def __init__(self):
        self.inserts = []

    def transaction(self):
        return _FakeTxn()

    async def execute(self, sql, *args):
        table = sql.split("INTO", 1)[1].split("(", 1)[0].strip()
        self.inserts.append(table)


def test_flush_is_atomic_and_idempotent():
    import asyncio
    import uuid
    conn = _FakeConn()
    sink = GraphSink(str(uuid.uuid4()), conn)
    a = sink.node("Host", "example.com")
    b = sink.node("Endpoint", "GET /x")
    sink.edge(a, b, "exposes")

    asyncio.run(sink.flush())
    first = list(conn.inserts)
    assert first.count("edges") == 1  # one edge written

    asyncio.run(sink.flush())  # second flush must be a no-op, not a duplicate write
    assert conn.inserts == first
