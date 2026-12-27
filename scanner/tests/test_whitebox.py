from __future__ import annotations

from src.graph_sink import GraphSink
from src.secrets.scanner import SecretHit
from src.whitebox import extract, populate_code, populate_secrets

EXPRESS = """
const app = require('express')();
app.get('/api/users/:id', (req, res) => { res.json(user); });
app.post('/login', (req, res) => {});
const child_process = require('child_process');
child_process.exec('ping ' + req.query.host);
el.innerHTML = req.query.name;
"""

PY = """
import os, jwt
@app.route('/basket/<int:id>')
def basket(id):
    os.system("rm " + name)
    cursor.execute(f"SELECT * FROM baskets WHERE id = {id}")
    token = jwt.sign({'id': id}, SECRET)
    eval(user_input)
"""


def test_extracts_routes_with_id_tag():
    items = extract(EXPRESS, "app.js")
    eps = [i for i in items if i.kind == "Endpoint"]
    routes = {i.value for i in eps}
    assert "/api/users/:id" in routes and "/login" in routes
    id_ep = next(i for i in eps if i.value == "/api/users/:id")
    assert "object_id_in_path" in id_ep.tags


def test_extracts_js_sinks():
    kinds = [(i.kind, tuple(i.tags)) for i in extract(EXPRESS, "app.js")]
    tagsets = [t for k, t in kinds if k == "CodeSink"]
    flat = {tag for ts in tagsets for tag in ts}
    assert "cmd_injection" in flat and "xss" in flat


def test_extracts_python_sinks_and_auth():
    items = extract(PY, "api.py")
    kinds = {i.kind for i in items}
    assert "Endpoint" in kinds and "CodeSink" in kinds and "AuthIdentity" in kinds
    sink_tags = {t for i in items if i.kind == "CodeSink" for t in i.tags}
    assert "cmd_injection" in sink_tags and "sqli" in sink_tags and "code_injection" in sink_tags
    flask_ep = next(i for i in items if i.kind == "Endpoint")
    assert "object_id_in_path" in flask_ep.tags


def test_populate_links_endpoint_to_sink_same_file():
    sink = GraphSink("scan1")
    populate_code(sink, extract(PY, "api.py"))
    kinds = {n.kind for n in sink.nodes}
    assert {"CodeFile", "Endpoint", "CodeSink", "AuthIdentity"} <= kinds
    # a route in the same file as a sink is marked reachable
    assert any(e.relation == "reaches" for e in sink.edges)
    assert any(e.relation == "defines" for e in sink.edges)


def test_static_detections_become_findings_not_deadends():
    sink = GraphSink("scan1")
    populate_code(sink, extract(PY, "api.py"))
    populate_secrets(sink, [SecretHit(
        pattern_id="aws-access-key", description="AWS access key", severity="high",
        file="config.py", line=3, match_redacted="AKIA…REDACTED")])
    ftypes = {n.attrs["type"] for n in sink.nodes if n.kind == "Finding"}
    assert "dangerous-code-sink" in ftypes  # the sinks are no longer dead-ends
    assert "exposed-secret" in ftypes
    finding_ids = {n.id for n in sink.nodes if n.kind == "Finding"}
    rels = {e.relation for e in sink.edges if e.dst in finding_ids}
    assert "enables" in rels and "evidences" in rels  # chains can reverse-BFS to them
    # Findings-table rows are queued, all potential, and anchored to a Finding node.
    assert sink.findings
    assert all(f.confidence == "potential" for f in sink.findings)
    assert all(f.node_id in finding_ids for f in sink.findings)


def test_scanner_finding_is_always_potential():
    sink = GraphSink("s")
    n = sink.finding("x", "WebExploit", "x:1", location={"file": "a", "line": 1})
    assert n.attrs["confidence"] == "potential"
    assert sink.findings[0].confidence == "potential"
    # Same (kind,value) requested twice -> one row, no double count.
    sink.finding("x", "WebExploit", "x:1", location={"file": "a", "line": 1})
    assert len(sink.findings) == 1
    # HIGH-07: the Finding node exposes finding_id == its own id == the findings-row id
    # (flush uses row_id = node_id), so the frontend can join chains -> findings deterministically.
    assert n.attrs["finding_id"] == n.id
    assert sink.findings[0].node_id == n.id


def test_java_deserialization_review_is_source_only():
    source = '''// new java.io.ObjectInputStream(ignored);
String example = "new java.io.ObjectInputStream(ignored)";
var input = new java.io.ObjectInputStream(stream);
'''
    sink = GraphSink("scan")
    populate_code(sink, extract(source, "Reader.java"))

    assert len(sink.findings) == 1
    finding = sink.findings[0]
    assert (finding.ftype, finding.confidence) == ("java-deserialization-review", "potential")
    assert finding.location == {"file": "Reader.java", "line": 3}
    assert {node.kind for node in sink.nodes} == {"CodeFile", "Finding"}
    assert all(not node.attrs.get("tags") for node in sink.nodes)


def test_browser_storage_review_does_not_capture_values_or_report_comments():
    source = '''// localStorage.setItem("refreshToken", "ignored");
const sample = 'localStorage.setItem("accessToken", "ignored")';
localStorage.setItem("theme", "dark");
localStorage.setItem("accessToken", "");
window.sessionStorage.setItem("access_token", "sensitive-fixture-value");
'''
    sink = GraphSink("scan")
    populate_code(sink, extract(source, "session.ts"))

    assert len(sink.findings) == 1
    finding = sink.findings[0]
    assert (finding.ftype, finding.confidence) == ("browser-storage-review", "potential")
    assert finding.location == {"file": "session.ts", "line": 5}
    assert "sessionStorage" in finding.evidence["snippet"]
    assert "sensitive-fixture-value" not in repr((sink.findings, sink.nodes))
    assert {node.kind for node in sink.nodes} == {"CodeFile", "Finding"}


def test_source_review_rules_do_not_match_unrelated_languages():
    assert not extract('localStorage.setItem("access_token", value)', "example.py")
    assert not extract("var input = new java.io.ObjectInputStream(stream);", "example.js")
