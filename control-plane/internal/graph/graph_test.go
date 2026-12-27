package graph

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
)

// Build: Host -> Endpoint -> (CodeSink) -> Finding, plus a stray node.
func sample() *Graph {
	g := New()
	g.AddNode(Node{ID: "h1", Kind: KindHost, Value: "juice.local"})
	g.AddNode(Node{ID: "e1", Kind: KindEndpoint, Value: "/rest/basket/{id}",
		Attrs: map[string]any{"tags": []string{"object_id_in_path"}}})
	g.AddNode(Node{ID: "s1", Kind: KindCodeSink, Value: "basket.ts:42"})
	g.AddNode(Node{ID: "f1", Kind: KindFinding, Value: "bola-cross-tenant"})
	g.AddNode(Node{ID: "orphan", Kind: KindSecret, Value: "stray"})
	g.AddEdge(Edge{Src: "h1", Dst: "e1", Relation: "routes_to"})
	g.AddEdge(Edge{Src: "e1", Dst: "s1", Relation: "handled_by"})
	g.AddEdge(Edge{Src: "s1", Dst: "f1", Relation: "unlocks"})
	return g
}

func TestCountsAndAccessors(t *testing.T) {
	g := sample()
	n, e := g.Counts()
	if n != 5 || e != 3 {
		t.Fatalf("counts: nodes=%d edges=%d", n, e)
	}
	if _, ok := g.Node("e1"); !ok {
		t.Fatal("e1 missing")
	}
}

func TestTagsParsing(t *testing.T) {
	g := sample()
	e1, _ := g.Node("e1")
	if len(e1.Tags()) != 1 || e1.Tags()[0] != "object_id_in_path" {
		t.Fatalf("tags: %v", e1.Tags())
	}
	// []any form (as it arrives from JSON) must also parse.
	n := Node{Attrs: map[string]any{"tags": []any{"a", "b"}}}
	if len(n.Tags()) != 2 {
		t.Fatalf("[]any tags: %v", n.Tags())
	}
}

func TestKillChainEntryToFinding(t *testing.T) {
	g := sample()
	chains := g.KillChains(12)
	if len(chains) != 1 {
		t.Fatalf("expected 1 chain, got %d", len(chains))
	}
	c := chains[0]
	// entry (Host) -> ... -> finding
	if c.Nodes[0] != "h1" || c.Nodes[len(c.Nodes)-1] != "f1" {
		t.Fatalf("chain endpoints wrong: %v", c.Nodes)
	}
	if len(c.Nodes) != 4 || len(c.Relations) != 3 {
		t.Fatalf("chain shape wrong: nodes=%v rels=%v", c.Nodes, c.Relations)
	}
	if c.Relations[0] != "routes_to" || c.Relations[2] != "unlocks" {
		t.Fatalf("relations wrong: %v", c.Relations)
	}
	if c.Kinds[0] != KindHost || c.Kinds[3] != KindFinding {
		t.Fatalf("kinds wrong: %v", c.Kinds)
	}
}

func TestKillChainShortestPathWins(t *testing.T) {
	g := New()
	g.AddNode(Node{ID: "h", Kind: KindHost})
	g.AddNode(Node{ID: "a", Kind: KindEndpoint})
	g.AddNode(Node{ID: "b", Kind: KindCodeSink})
	g.AddNode(Node{ID: "f", Kind: KindFinding})
	g.AddEdge(Edge{Src: "h", Dst: "a", Relation: "r1"})
	g.AddEdge(Edge{Src: "a", Dst: "b", Relation: "r2"})
	g.AddEdge(Edge{Src: "b", Dst: "f", Relation: "r3"})
	g.AddEdge(Edge{Src: "a", Dst: "f", Relation: "shortcut"}) // shorter path a->f
	chains := g.KillChains(12)
	if len(chains) != 1 {
		t.Fatalf("want 1 chain, got %d", len(chains))
	}
	// Nearest entry to f is 'a' via the shortcut: chain a->f (len 2), prefixed to h.
	c := chains[0]
	if c.Nodes[len(c.Nodes)-1] != "f" {
		t.Fatalf("must end at f: %v", c.Nodes)
	}
	if len(c.Nodes) > 3 {
		t.Fatalf("expected shortest (<=3 nodes), got %v", c.Nodes)
	}
}

// With two Hosts reaching one finding, the chain anchors at the NEAREST host (H2 at d=1),
// not the farthest, giving the shortest entry->finding path (HIGH-08).
func TestKillChainAnchorsAtNearestHost(t *testing.T) {
	g := New()
	g.AddNode(Node{ID: "h1", Kind: KindHost})
	g.AddNode(Node{ID: "e", Kind: KindEndpoint})
	g.AddNode(Node{ID: "h2", Kind: KindHost})
	g.AddNode(Node{ID: "f", Kind: KindFinding})
	g.AddEdge(Edge{Src: "h1", Dst: "e", Relation: "exposes"})
	g.AddEdge(Edge{Src: "e", Dst: "f", Relation: "proves"}) // h1 -> e -> f (d=2)
	g.AddEdge(Edge{Src: "h2", Dst: "f", Relation: "proves"}) // h2 -> f (d=1, nearer)
	c := g.KillChains(12)[0]
	if c.Nodes[0] != "h2" || len(c.Nodes) != 2 {
		t.Fatalf("should anchor at nearest host h2 (h2->f), got %v", c.Nodes)
	}
}

// A static-only chain with no Host/Endpoint keeps its full source path (deepest root).
func TestKillChainStaticChainKeepsDeepestRoot(t *testing.T) {
	g := New()
	g.AddNode(Node{ID: "cf", Kind: KindCodeFile})
	g.AddNode(Node{ID: "s", Kind: KindSecret})
	g.AddNode(Node{ID: "f", Kind: KindFinding})
	g.AddEdge(Edge{Src: "cf", Dst: "s", Relation: "leaks"})
	g.AddEdge(Edge{Src: "s", Dst: "f", Relation: "evidences"})
	c := g.KillChains(12)[0]
	if len(c.Nodes) != 3 || c.Nodes[0] != "cf" || c.Kinds[0] != KindCodeFile {
		t.Fatalf("static chain should be cf->s->f, got %v", c.Nodes)
	}
}

// The Finding node's finding_id attr is carried onto Chain.FindingID for frontend joins.
func TestKillChainCarriesFindingID(t *testing.T) {
	g := New()
	g.AddNode(Node{ID: "h", Kind: KindHost})
	g.AddNode(Node{ID: "f", Kind: KindFinding, Attrs: map[string]any{"finding_id": "row-123"}})
	g.AddEdge(Edge{Src: "h", Dst: "f", Relation: "proves"})
	if c := g.KillChains(12)[0]; c.FindingID != "row-123" {
		t.Fatalf("chain should carry finding_id row-123, got %q", c.FindingID)
	}
}

func TestFindingWithNoEntryStillSurfaces(t *testing.T) {
	g := New()
	g.AddNode(Node{ID: "f", Kind: KindFinding, Value: "orphan-finding"})
	chains := g.KillChains(12)
	if len(chains) != 1 || len(chains[0].Nodes) != 1 || chains[0].Nodes[0] != "f" {
		t.Fatalf("orphan finding should be a 1-node chain: %v", chains)
	}
}

func TestKillChainsMarshalNonNilSlices(t *testing.T) {
	g := New()
	b, err := json.Marshal(g.KillChains(12))
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "[]" {
		t.Fatalf("empty graph KillChains marshaled to %s, want []", b)
	}

	g.AddNode(Node{ID: "orphan-f", Kind: KindFinding})
	b, err = json.Marshal(g.KillChains(12))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Contains(s, "null") {
		t.Fatalf("1-node chain contains null slice: %s", s)
	}
	if !strings.Contains(s, `"relations":[]`) {
		t.Fatalf("1-node chain missing \"relations\":[]: %s", s)
	}
}

// A dangling edge (src or dst not a real node, e.g. a cross-scan edge) must never
// steer BFS onto a non-existent node and nil-panic the /report and /chains handlers.
func TestKillChainsSkipDanglingEdges(t *testing.T) {
	g := New()
	g.AddNode(Node{ID: "f", Kind: KindFinding})
	g.AddNode(Node{ID: "h", Kind: KindHost})
	g.AddEdge(Edge{Src: "ghost", Dst: "f", Relation: "x"})    // src missing
	g.AddEdge(Edge{Src: "f", Dst: "nowhere", Relation: "y"})  // dst missing
	g.AddEdge(Edge{Src: "h", Dst: "f", Relation: "routes_to"}) // real
	chains := g.KillChains(12) // must not panic
	if len(chains) != 1 {
		t.Fatalf("want 1 chain, got %d", len(chains))
	}
	c := chains[0]
	if c.Nodes[0] != "h" || c.Nodes[len(c.Nodes)-1] != "f" {
		t.Fatalf("chain should be h->f, got %v", c.Nodes)
	}
	for _, id := range c.Nodes {
		if id == "ghost" || id == "nowhere" {
			t.Fatalf("dangling node leaked into chain: %v", c.Nodes)
		}
	}
}

// A finding reachable ONLY via a dangling edge still surfaces as a 1-node chain.
func TestFindingWithOnlyDanglingEdge(t *testing.T) {
	g := New()
	g.AddNode(Node{ID: "f", Kind: KindFinding})
	g.AddEdge(Edge{Src: "ghost", Dst: "f", Relation: "x"})
	chains := g.KillChains(12)
	if len(chains) != 1 || len(chains[0].Nodes) != 1 || chains[0].Nodes[0] != "f" {
		t.Fatalf("want 1-node chain [f], got %v", chains)
	}
}

// Chain order must be identical across repeated calls (no map-iteration randomness).
func TestKillChainsDeterministicOrder(t *testing.T) {
	g := New()
	g.AddNode(Node{ID: "h", Kind: KindHost})
	for _, fid := range []string{"f3", "f1", "f2"} {
		g.AddNode(Node{ID: fid, Kind: KindFinding})
		g.AddEdge(Edge{Src: "h", Dst: fid, Relation: "routes_to"})
	}
	var first []string
	for i := 0; i < 25; i++ {
		chains := g.KillChains(12)
		order := make([]string, len(chains))
		for j, c := range chains {
			order[j] = c.Nodes[len(c.Nodes)-1] // the finding id (chain tail)
		}
		if first == nil {
			first = order
			continue
		}
		for j := range order {
			if order[j] != first[j] {
				t.Fatalf("non-deterministic order: %v vs %v", order, first)
			}
		}
	}
	if len(first) != 3 || first[0] != "f1" || first[1] != "f2" || first[2] != "f3" {
		t.Fatalf("expected sorted finding order [f1 f2 f3], got %v", first)
	}
}

// The stored attrs map must never be shared with a caller, in either direction.
func TestAttrsNotAliased(t *testing.T) {
	g := New()
	orig := map[string]any{"tags": []string{"a"}, "k": "v"}
	g.AddNode(Node{ID: "n", Kind: KindEndpoint, Attrs: orig})
	orig["k"] = "MUTATED" // mutate the map we passed in
	got, _ := g.Node("n")
	if got.Attrs["k"] != "v" {
		t.Fatalf("stored attrs aliased the caller's input map: %v", got.Attrs)
	}
	got.Attrs["k"] = "ALSO" // mutate a read-back copy
	again, _ := g.Node("n")
	if again.Attrs["k"] != "v" {
		t.Fatalf("read-back attrs aliased the stored map: %v", again.Attrs)
	}
}

// Concurrent reads (which mutate their own returned copies) racing node replacement
// must not trip the race detector or the fatal "concurrent map read and map write".
// Run with -race to exercise the real guarantee.
func TestConcurrentReadWriteNoRace(t *testing.T) {
	g := sample()
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			g.AddNode(Node{ID: "e1", Kind: KindEndpoint,
				Attrs: map[string]any{"tags": []string{"t"}, "i": i}})
		}
	}()
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if n, ok := g.Node("e1"); ok {
					n.Attrs["x"] = 1 // mutate our private copy (fatal if aliased)
					_ = n.Tags()
				}
				_ = g.Nodes()
				_ = g.KillChains(12)
			}
		}()
	}
	time.Sleep(60 * time.Millisecond)
	close(stop)
	wg.Wait()
}
