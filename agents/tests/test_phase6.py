"""Phase 6 synthesis: the finding->graph bridge endpoint normalizer and topology."""
from __future__ import annotations

from rts_contracts import Evidence, Finding, Location, OracleResult
from src.harness.graphbridge import bridge_finding, canonical_route, normalize_endpoint


def test_normalize_matches_concrete_to_template():
    # a concrete finding endpoint normalizes to the same key as the scanner's template
    assert normalize_endpoint("GET /rest/basket/8") == normalize_endpoint("GET /rest/basket/{id}")
    assert normalize_endpoint("GET /rest/basket/8") == "GET /rest/basket/:id"


def test_normalize_strips_query_and_trailing_slash():
    assert normalize_endpoint("GET /rest/products/search?q=evil") == "GET /rest/products/search"
    assert normalize_endpoint("GET /a/b/") == "GET /a/b"


def test_normalize_handles_method_and_pathonly():
    assert normalize_endpoint("POST /rest/user/login") == "POST /rest/user/login"
    assert normalize_endpoint("/ftp/package.json.bak%2500.md") == "/ftp/package.json.bak%2500.md"
    assert normalize_endpoint("") == ""


def test_normalize_multiple_id_segments():
    assert normalize_endpoint("GET /api/users/12/orders/99") == "GET /api/users/:id/orders/:id"


def test_canonical_route_methodless_matches_method_and_full_url():
    # scanner methodless endpoint vs method-specific oracle endpoint -> same path, wildcard method
    m1, p1 = canonical_route("/rest/basket/1", attrs={"status": 200})
    m2, p2 = canonical_route("GET /rest/basket/2")
    assert p1 == p2 == "/rest/basket/:id"
    assert m1 == "" and m2 == "GET"
    # full URL, {template} and :param all normalize to the same path
    assert canonical_route("http://juice-shop:3000/rest/basket/5")[1] == "/rest/basket/:id"
    assert canonical_route("/rest/basket/{id}")[1] == "/rest/basket/:id"
    # whitebox "file:/route" value reduces to the route
    assert canonical_route("routes/users.js:/users/:id")[1] == "/users/:id"


class _FakeConn:
    """Records node/edge inserts; serves preseeded Host/Endpoint rows."""
    def __init__(self, hosts=None, endpoints=None, target=None):
        self.hosts = hosts or []
        self.endpoints = endpoints or []
        self.target = target
        self.inserted_nodes: list[tuple] = []  # (kind, value, attrs_json)
        self.inserted_edges: list[tuple] = []  # (src, dst, relation)
        self._seq = 1000

    async def fetchrow(self, sql, *args):
        if "FROM scans" in sql:
            return {"target": self.target} if self.target else None
        if "INSERT INTO nodes" in sql:
            self._seq += 1
            self.inserted_nodes.append((args[1], args[2], args[3]))
            return {"id": f"node-{self._seq}"}
        if "INSERT INTO edges" in sql:
            self.inserted_edges.append((args[1], args[2], args[3]))
            return {"id": "edge"}
        return None

    async def fetch(self, sql, *args):
        if "kind='Host'" in sql:
            return self.hosts
        if "kind='Endpoint'" in sql:
            return self.endpoints
        return []

    async def execute(self, sql, *args):
        return None


def _finding(ftype="bola-cross-tenant", endpoint=None, host=None, file=None):
    return Finding(id="11111111-1111-1111-1111-111111111111", scan_id="s", type=ftype,
                   squad="SaaSLogic", confidence="potential",
                   location=Location(host=host, endpoint=endpoint, file=file),
                   evidence=Evidence(notes="n"),
                   oracle_result=OracleResult(oracle="multi-session-diff", verdict="inconclusive"))


async def test_bridge_reuses_existing_scanner_endpoint():
    conn = _FakeConn(hosts=[{"id": "h-1", "value": "http://localhost:3000"}],
                     endpoints=[{"id": "ep-1", "value": "/rest/user/login", "attrs": {}}])
    await bridge_finding(conn, "s", _finding(endpoint="POST /rest/user/login",
                                             host="http://localhost:3000"))
    # Only the Finding node is created — the existing methodless Endpoint is reused.
    kinds = [k for (k, _v, _a) in conn.inserted_nodes]
    assert kinds == ["Finding"], f"should not synthesize an Endpoint: {conn.inserted_nodes}"
    assert ("ep-1", "node-1001", "proves") in conn.inserted_edges


async def test_bridge_tool_location_links_to_host_not_fake_endpoint():
    conn = _FakeConn(hosts=[{"id": "h-1", "value": "http://localhost:3000"}])
    await bridge_finding(conn, "s", _finding(ftype="tool-desc-injection",
                                             endpoint="tool:fetch_url", host="http://localhost:3000"))
    kinds = [k for (k, _v, _a) in conn.inserted_nodes]
    assert kinds == ["Finding"], "a tool: pseudo-location must not create an Endpoint"
    assert ("h-1", "node-1001", "proves") in conn.inserted_edges


async def test_bridge_external_origin_is_not_an_endpoint():
    conn = _FakeConn(hosts=[{"id": "h-1", "value": "http://juice-shop:3000"}])
    await bridge_finding(conn, "s", _finding(ftype="baas-keyleak",
                                             endpoint="https://abc.supabase.co/rest/v1/users",
                                             host="http://juice-shop:3000"))
    kinds = [k for (k, _v, _a) in conn.inserted_nodes]
    assert kinds == ["Finding"], "an external SaaS origin must not create an Endpoint under the target host"


async def test_bridge_reuses_whitebox_endpoint_by_route_attrs():
    # LOW-05 #5: whitebox Endpoint value/attrs vs concrete runtime oracle endpoint.
    conn = _FakeConn(
        hosts=[{"id": "h-1", "value": "http://localhost:3000"}],
        endpoints=[{"id": "ep-wb", "value": "GET /users/:id",
                    "attrs": {"route": "/users/:id", "method": "GET", "source": "whitebox"}}],
    )
    f = Finding(id="11111111-1111-1111-1111-111111111111", scan_id="s",
                type="bola-cross-tenant", squad="SaaSLogic", confidence="potential",
                location=Location(host="http://localhost:3000", endpoint="GET /users/2"),
                evidence=Evidence(notes="n"),
                oracle_result=OracleResult(oracle="multi-session-diff", verdict="inconclusive"))
    await bridge_finding(conn, "s", f)
    kinds = [k for (k, _v, _a) in conn.inserted_nodes]
    assert kinds == ["Finding"], f"must reuse whitebox GET /users/:id node: {conn.inserted_nodes}"
    assert ("ep-wb", "node-1001", "proves") in conn.inserted_edges


async def test_bridge_selects_host_by_location_host():
    conn = _FakeConn(hosts=[{"id": "h-a", "value": "http://a.example.com"},
                            {"id": "h-b", "value": "http://b.example.com"}])
    await bridge_finding(conn, "s", _finding(ftype="subdomain-takeover", host="http://b.example.com"))
    # No endpoint -> Finding links to the Host matching loc.host (h-b), not the first UUID.
    assert ("h-b", "node-1001", "proves") in conn.inserted_edges
