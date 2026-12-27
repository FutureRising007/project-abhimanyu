// Package graph is the in-memory attack-surface graph the control plane builds
// from scanner output: typed nodes (Host, Endpoint, CodeFile, CodeSink,
// AuthIdentity, Secret, AIEndpoint, Finding) and directed edges. It provides the
// kill-chain path-finding (BFS) that links individual findings into multi-step
// chains for the Swimlane view. Pure and concurrency-safe; no external deps.
package graph

import (
	"sort"
	"sync"
)

// Node kinds (mirror infra/postgres schema + /shared constants).
const (
	KindHost         = "Host"
	KindEndpoint     = "Endpoint"
	KindCodeFile     = "CodeFile"
	KindCodeSink     = "CodeSink"
	KindAuthIdentity = "AuthIdentity"
	KindSecret       = "Secret"
	KindAIEndpoint   = "AIEndpoint"
	KindFinding      = "Finding"
)

// cloneAttrs returns a deep copy of JSON-like attrs (maps and slices cloned recursively).
// The graph stores and hands out only deep clones so neither top-level keys nor nested
// slices/maps (like tags or location) are shared with a caller — caller mutations can
// never race a concurrent reader of stored graph state.
func cloneAttrs(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	cp := make(map[string]any, len(m))
	for k, v := range m {
		cp[k] = cloneAttrValue(v)
	}
	return cp
}

func cloneAttrValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return cloneAttrs(x)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = cloneAttrValue(e)
		}
		return out
	case []string:
		out := make([]string, len(x))
		copy(out, x)
		return out
	default:
		return v
	}
}

// Node is a vertex in the attack-surface graph.
type Node struct {
	ID    string         `json:"id"`
	Kind  string         `json:"kind"`
	Value string         `json:"value,omitempty"`
	Attrs map[string]any `json:"attrs,omitempty"`
}

// Tags reads the string list under attrs.tags (surface-match triggers live here).
// It returns a fresh slice so callers never alias graph-held state.
func (n Node) Tags() []string {
	raw, ok := n.Attrs["tags"]
	if !ok {
		return nil
	}
	switch v := raw.(type) {
	case []string:
		out := make([]string, len(v))
		copy(out, v)
		return out
	case []any:
		out := make([]string, 0, len(v))
		for _, e := range v {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// Edge is a directed relationship (routes_to, leaks, pivots_into, unlocks, ...).
type Edge struct {
	ID       string         `json:"id,omitempty"`
	Src      string         `json:"src"`
	Dst      string         `json:"dst"`
	Relation string         `json:"relation"`
	Attrs    map[string]any `json:"attrs,omitempty"`
}

// Graph is a concurrency-safe typed digraph.
type Graph struct {
	mu    sync.RWMutex
	nodes map[string]*Node
	out   map[string][]Edge
	edges []Edge
}

func New() *Graph {
	return &Graph{nodes: map[string]*Node{}, out: map[string][]Edge{}}
}

// AddNode inserts or replaces a node by ID.
func (g *Graph) AddNode(n Node) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.nodes == nil {
		g.nodes = map[string]*Node{} // lazy init for zero-value Graph
	}
	cp := n
	cp.Attrs = cloneAttrs(n.Attrs) // store a private copy: caller mutations can't race readers
	g.nodes[n.ID] = &cp
}

// AddEdge inserts a directed edge (both endpoints should already exist).
func (g *Graph) AddEdge(e Edge) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.out == nil {
		g.out = map[string][]Edge{} // lazy init for zero-value Graph
	}
	e.Attrs = cloneAttrs(e.Attrs)
	g.edges = append(g.edges, e)
	g.out[e.Src] = append(g.out[e.Src], e)
}

func (g *Graph) Node(id string) (Node, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	n, ok := g.nodes[id]
	if !ok {
		return Node{}, false
	}
	out := *n
	out.Attrs = cloneAttrs(n.Attrs) // hand back a private copy, never the stored map
	return out, true
}

func (g *Graph) Nodes() []Node {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]Node, 0, len(g.nodes))
	for _, n := range g.nodes {
		c := *n
		c.Attrs = cloneAttrs(n.Attrs)
		out = append(out, c)
	}
	// Deterministic order so /graph and dispatch MatchGraph never reorder across requests.
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (g *Graph) Edges() []Edge {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]Edge, len(g.edges))
	copy(out, g.edges)
	for i := range out {
		out[i].Attrs = cloneAttrs(out[i].Attrs)
	}
	return out
}

func (g *Graph) Counts() (nodes, edges int) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return len(g.nodes), len(g.edges)
}

// Chain is one kill-chain: an ordered path of node IDs with the relations between.
type Chain struct {
	Nodes     []string `json:"nodes"`                // node IDs, entry -> ... -> finding
	Relations []string `json:"relations"`            // len == len(Nodes)-1
	Kinds     []string `json:"kinds"`                // kind of each node (for rendering)
	FindingID string   `json:"finding_id,omitempty"` // Finding row id (nodes.attrs.finding_id) so the frontend joins a chain to its finding
}

// KillChains returns a chain for every Finding node in the graph (sorted by Finding
// node ID): entry-anchored when a Host or Endpoint is reachable, or source-anchored
// (e.g. CodeFile) for static-only findings so static findings stay visible too.
// Paths are bounded by maxDepth hops and reconstructed via reverse-BFS parent pointers.
//
// The result is deterministic: findings are processed in sorted-ID order and the
// reverse adjacency is built once from edges whose BOTH endpoints are real nodes,
// so a dangling edge (src or dst missing — e.g. a cross-scan edge) can never steer
// BFS onto a non-existent node and nil-panic the /report and /chains handlers.
func (g *Graph) KillChains(maxDepth int) []Chain {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if maxDepth <= 0 {
		maxDepth = 12
	}
	// Reverse adjacency (dst -> incoming edges), built ONCE rather than per finding.
	// Skip dangling edges so every ID that enters BFS is a node that exists.
	in := map[string][]Edge{}
	for _, e := range g.edges {
		if _, ok := g.nodes[e.Src]; !ok {
			continue
		}
		if _, ok := g.nodes[e.Dst]; !ok {
			continue
		}
		in[e.Dst] = append(in[e.Dst], e)
	}
	// Sort each incoming list so the BFS `prev` assignment for equal-depth alternative
	// parents is deterministic regardless of the DB/edge insertion order.
	for dst := range in {
		lst := in[dst]
		sort.Slice(lst, func(i, j int) bool {
			if lst[i].Src != lst[j].Src {
				return lst[i].Src < lst[j].Src
			}
			return lst[i].Relation < lst[j].Relation
		})
	}
	findingIDs := make([]string, 0)
	for id, n := range g.nodes {
		if n.Kind == KindFinding {
			findingIDs = append(findingIDs, id)
		}
	}
	sort.Strings(findingIDs) // stable, deterministic chain order across requests
	chains := make([]Chain, 0, len(findingIDs)) // non-nil: marshals to [] not null
	for _, id := range findingIDs {
		chains = append(chains, g.chainForFindingLocked(id, in, maxDepth))
	}
	return chains
}

func isEntry(kind string) bool { return kind == KindHost || kind == KindEndpoint }

// chainForFindingLocked reverse-BFSes from the finding over the prebuilt incoming
// adjacency `in`, then anchors the chain at the externally-reachable root: the
// nearest reachable Host (minimum reverse-BFS distance) if any, else the nearest
// entry (Endpoint), else the deepest upstream node (for non-entry static chains),
// else the finding alone. It reconstructs the shortest path root -> finding. Every node visited is guaranteed to exist (dangling edges were
// filtered out of `in`), and node lookups in the forward walk are still guarded so
// a corrupted graph degrades gracefully instead of panicking. Caller holds the lock.
func (g *Graph) chainForFindingLocked(findingID string, in map[string][]Edge, maxDepth int) Chain {
	type step struct {
		prev string
		rel  string
		d    int
	}
	visited := map[string]step{findingID: {d: 0}}
	queue := []string{findingID}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		st := visited[cur]
		if st.d >= maxDepth {
			continue
		}
		for _, e := range in[cur] {
			if _, seen := visited[e.Src]; seen {
				continue
			}
			visited[e.Src] = step{prev: cur, rel: e.Relation, d: st.d + 1}
			queue = append(queue, e.Src)
		}
	}
	// Deterministic root selection: iterate the reached IDs in sorted order so ties
	// at the same depth always resolve to the same node across requests.
	ids := make([]string, 0, len(visited))
	for id := range visited {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	kindOf := func(id string) string {
		if n, ok := g.nodes[id]; ok {
			return n.Kind
		}
		return ""
	}
	// Root selection (HIGH-08): anchor at the NEAREST reachable Host (minimum reverse-BFS
	// distance from the finding — gives the shortest entry->finding chain and still starts
	// at a Host), else the nearest Endpoint, else the DEEPEST upstream node so a non-entry
	// static chain (CodeFile -> Secret -> Finding) keeps its full source path.
	const inf = 1 << 30
	root, bestHost, bestEntry := findingID, inf, inf
	for _, id := range ids {
		if kindOf(id) == KindHost && visited[id].d < bestHost {
			bestHost, root = visited[id].d, id
		}
	}
	if bestHost == inf {
		for _, id := range ids {
			if kindOf(id) == KindEndpoint && visited[id].d < bestEntry {
				bestEntry, root = visited[id].d, id
			}
		}
	}
	if bestHost == inf && bestEntry == inf {
		deepest := -1
		for _, id := range ids {
			if visited[id].d > deepest {
				deepest, root = visited[id].d, id
			}
		}
	}
	// Walk forward root -> finding via prev pointers. The prev chain is acyclic by
	// construction (BFS visits each node once); the seen guard is belt-and-braces.
	nodes, rels, kinds := []string{}, []string{}, []string{} // non-nil: 1-node chains emit "relations":[] not null
	seen := map[string]bool{}
	for cur := root; ; {
		if seen[cur] {
			break
		}
		seen[cur] = true
		nodes = append(nodes, cur)
		kinds = append(kinds, kindOf(cur))
		if cur == findingID {
			break
		}
		st := visited[cur]
		rels = append(rels, st.rel)
		cur = st.prev
	}
	ch := Chain{Nodes: nodes, Relations: rels, Kinds: kinds}
	// Carry the Finding row id so the frontend can join this chain to its finding directly
	// (HIGH-07) instead of guessing by type.
	if n, ok := g.nodes[findingID]; ok && n.Attrs != nil {
		if fid, ok := n.Attrs["finding_id"].(string); ok && fid != "" {
			ch.FindingID = fid
		}
	}
	return ch
}
