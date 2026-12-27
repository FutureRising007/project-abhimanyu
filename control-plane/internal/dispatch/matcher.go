// Package dispatch turns attack-surface nodes into squad jobs. A playbook fires
// when a node carries its surface-match trigger tag; the matcher maps trigger ->
// (squad, playbook) and emits a /shared Job. This is how the control plane
// "triggers squads on surface matches" (EXECUTION_PLAN Phase 3/4).
package dispatch

import (
	"sort"
	"strings"

	"redteam-swarm/control-plane/internal/graph"
	"redteam-swarm/shared"
)

// Rule maps a surface trigger to the squad+playbook that handles it.
type Rule struct {
	Trigger      string
	Squad        string
	PlaybookHint string
	Budget       shared.Budget
	// Kinds restricts which graph node kinds this rule may fire on. Empty = any kind
	// (legacy). Set explicitly so an HTTP attack never fires on a CodeSink/AuthIdentity
	// "file:line" node and dispatches against a source location instead of a URL (HIGH-10).
	Kinds []string
}

// DefaultRules maps every surface trigger to the squad+playbook(s) that handle it.
// One entry per playbook in /playbooks — the hint MUST equal a real playbook id and
// the squad its declared squad, or that playbook is unreachable. Several playbooks
// can share a trigger; each fires.
var DefaultRules = []Rule{
	// SaaSLogic — business-logic / multi-tenant (all HTTP endpoints)
	{Trigger: "object_id_in_path", Squad: "SaaSLogic", PlaybookHint: "bola-cross-tenant", Budget: shared.Budget{MaxRequests: 40, MaxSeconds: 120}, Kinds: []string{graph.KindEndpoint}},
	{Trigger: "object_id_in_path", Squad: "SaaSLogic", PlaybookHint: "tenant-isolation", Budget: shared.Budget{MaxRequests: 40, MaxSeconds: 120}, Kinds: []string{graph.KindEndpoint}},
	{Trigger: "graphql", Squad: "SaaSLogic", PlaybookHint: "graphql-introspection", Budget: shared.Budget{MaxRequests: 30, MaxSeconds: 90}, Kinds: []string{graph.KindEndpoint}},
	{Trigger: "client_bundle", Squad: "SaaSLogic", PlaybookHint: "baas-keyleak", Budget: shared.Budget{MaxRequests: 40, MaxSeconds: 120}, Kinds: []string{graph.KindEndpoint, graph.KindCodeFile}},
	// Identity — auth / tokens / non-human identities
	{Trigger: "login_form", Squad: "Identity", PlaybookHint: "cred-default", Budget: shared.Budget{MaxRequests: 60, MaxSeconds: 120}, Kinds: []string{graph.KindEndpoint}},
	{Trigger: "jwt", Squad: "Identity", PlaybookHint: "jwt-alg-none", Budget: shared.Budget{MaxRequests: 20, MaxSeconds: 60}, Kinds: []string{graph.KindEndpoint}},
	{Trigger: "client_bundle", Squad: "Identity", PlaybookHint: "nhi-pivot", Budget: shared.Budget{MaxRequests: 40, MaxSeconds: 120}, Kinds: []string{graph.KindEndpoint, graph.KindCodeFile}},
	// WebExploit — injection / traversal / xss (HTTP endpoints)
	{Trigger: "login_form", Squad: "WebExploit", PlaybookHint: "sqli-auth-bypass", Budget: shared.Budget{MaxRequests: 60, MaxSeconds: 120}, Kinds: []string{graph.KindEndpoint}},
	{Trigger: "query_param", Squad: "WebExploit", PlaybookHint: "sqli-error-based", Budget: shared.Budget{MaxRequests: 80, MaxSeconds: 180}, Kinds: []string{graph.KindEndpoint}},
	{Trigger: "query_param", Squad: "WebExploit", PlaybookHint: "xss-reflected", Budget: shared.Budget{MaxRequests: 60, MaxSeconds: 120}, Kinds: []string{graph.KindEndpoint}},
	{Trigger: "file_param", Squad: "WebExploit", PlaybookHint: "path-traversal", Budget: shared.Budget{MaxRequests: 60, MaxSeconds: 120}, Kinds: []string{graph.KindEndpoint}},
	// SupplyChain — dependencies / subdomains. dependency-vuln now checks vendored JS library
	// CVE ranges on client_bundle Endpoints; dependency-confusion stays manifest/file_param detection.
	{Trigger: "client_bundle", Squad: "SupplyChain", PlaybookHint: "dependency-vuln", Budget: shared.Budget{MaxRequests: 24, MaxSeconds: 90}, Kinds: []string{graph.KindEndpoint}},
	{Trigger: "file_param", Squad: "SupplyChain", PlaybookHint: "dependency-confusion", Budget: shared.Budget{MaxRequests: 40, MaxSeconds: 120}, Kinds: []string{graph.KindEndpoint, graph.KindCodeFile}},
	{Trigger: "host", Squad: "SupplyChain", PlaybookHint: "subdomain-takeover", Budget: shared.Budget{MaxRequests: 20, MaxSeconds: 60}, Kinds: []string{graph.KindHost}},
	// Exposure — deterministic breadth checks (direct-mode tool + structural oracle + YAML).
	{Trigger: "host", Squad: "Exposure", PlaybookHint: "exposed-vcs", Budget: shared.Budget{MaxRequests: 10, MaxSeconds: 60}, Kinds: []string{graph.KindHost}},
	{Trigger: "host", Squad: "Exposure", PlaybookHint: "exposed-dotenv", Budget: shared.Budget{MaxRequests: 10, MaxSeconds: 60}, Kinds: []string{graph.KindHost}},
	{Trigger: "host", Squad: "Exposure", PlaybookHint: "sensitive-config", Budget: shared.Budget{MaxRequests: 10, MaxSeconds: 60}, Kinds: []string{graph.KindHost}},
	{Trigger: "host", Squad: "Exposure", PlaybookHint: "open-cors", Budget: shared.Budget{MaxRequests: 10, MaxSeconds: 60}, Kinds: []string{graph.KindHost}},
	{Trigger: "host", Squad: "Exposure", PlaybookHint: "insecure-cookies", Budget: shared.Budget{MaxRequests: 10, MaxSeconds: 60}, Kinds: []string{graph.KindHost}},
	{Trigger: "host", Squad: "Exposure", PlaybookHint: "directory-listing", Budget: shared.Budget{MaxRequests: 10, MaxSeconds: 60}, Kinds: []string{graph.KindHost}},
	{Trigger: "client_bundle", Squad: "Exposure", PlaybookHint: "known-cve-js", Budget: shared.Budget{MaxRequests: 24, MaxSeconds: 90}, Kinds: []string{graph.KindEndpoint}},
	{Trigger: "host", Squad: "Exposure", PlaybookHint: "missing-security-headers", Budget: shared.Budget{MaxRequests: 5, MaxSeconds: 60}, Kinds: []string{graph.KindHost}},
	{Trigger: "query_param", Squad: "Exposure", PlaybookHint: "open-redirect", Budget: shared.Budget{MaxRequests: 15, MaxSeconds: 60}, Kinds: []string{graph.KindEndpoint}},
	// AIGauntlet — LLM / agent attacks (token-budgeted); Endpoint or AIEndpoint surfaces
	{Trigger: "ai_endpoint", Squad: "AIGauntlet", PlaybookHint: "prompt-injection-indirect", Budget: shared.Budget{MaxTokens: 50000, MaxSeconds: 180}, Kinds: []string{graph.KindEndpoint, graph.KindAIEndpoint}},
	{Trigger: "ai_endpoint", Squad: "AIGauntlet", PlaybookHint: "encoding-jailbreak", Budget: shared.Budget{MaxTokens: 40000, MaxSeconds: 150}, Kinds: []string{graph.KindEndpoint, graph.KindAIEndpoint}},
	{Trigger: "ai_endpoint", Squad: "AIGauntlet", PlaybookHint: "zero-click-exfil", Budget: shared.Budget{MaxTokens: 50000, MaxSeconds: 180}, Kinds: []string{graph.KindEndpoint, graph.KindAIEndpoint}},
	{Trigger: "ai_endpoint", Squad: "AIGauntlet", PlaybookHint: "mcp-tool-poisoning", Budget: shared.Budget{MaxTokens: 30000, MaxSeconds: 120}, Kinds: []string{graph.KindEndpoint, graph.KindAIEndpoint}},
	// --- Wave 1–3 capability expansion (deterministic playbooks). Open-ended playbooks
	// (ai-commander, exploit-open) are operator-invoked by id and intentionally have no rule. ---
	// WebExploit — injection / upload
	{Trigger: "query_param", Squad: "WebExploit", PlaybookHint: "dom-xss", Budget: shared.Budget{MaxRequests: 60, MaxSeconds: 150}, Kinds: []string{graph.KindEndpoint}},
	{Trigger: "query_param", Squad: "WebExploit", PlaybookHint: "verbose-error", Budget: shared.Budget{MaxRequests: 40, MaxSeconds: 120}, Kinds: []string{graph.KindEndpoint}},
	{Trigger: "query_param", Squad: "WebExploit", PlaybookHint: "sqli-blind", Budget: shared.Budget{MaxRequests: 90, MaxSeconds: 240}, Kinds: []string{graph.KindEndpoint}},
	{Trigger: "query_param", Squad: "WebExploit", PlaybookHint: "sqli-header", Budget: shared.Budget{MaxRequests: 60, MaxSeconds: 150}, Kinds: []string{graph.KindEndpoint}},
	{Trigger: "query_param", Squad: "WebExploit", PlaybookHint: "ssti", Budget: shared.Budget{MaxRequests: 60, MaxSeconds: 150}, Kinds: []string{graph.KindEndpoint}},
	{Trigger: "query_param", Squad: "WebExploit", PlaybookHint: "ssrf", Budget: shared.Budget{MaxRequests: 40, MaxSeconds: 150}, Kinds: []string{graph.KindEndpoint}},
	{Trigger: "query_param", Squad: "WebExploit", PlaybookHint: "xxe", Budget: shared.Budget{MaxRequests: 40, MaxSeconds: 120}, Kinds: []string{graph.KindEndpoint}},
	{Trigger: "host", Squad: "WebExploit", PlaybookHint: "upload", Budget: shared.Budget{MaxRequests: 30, MaxSeconds: 120}, Kinds: []string{graph.KindHost}},
	// Identity — auth / token
	{Trigger: "login_form", Squad: "Identity", PlaybookHint: "jwt-weak-secret", Budget: shared.Budget{MaxRequests: 40, MaxSeconds: 120}, Kinds: []string{graph.KindEndpoint}},
	{Trigger: "login_form", Squad: "Identity", PlaybookHint: "rate-limit", Budget: shared.Budget{MaxRequests: 80, MaxSeconds: 120}, Kinds: []string{graph.KindEndpoint}},
	{Trigger: "login_form", Squad: "Identity", PlaybookHint: "predictable-token", Budget: shared.Budget{MaxRequests: 40, MaxSeconds: 120}, Kinds: []string{graph.KindEndpoint}},
	{Trigger: "jwt", Squad: "Identity", PlaybookHint: "jwt-alg-confusion", Budget: shared.Budget{MaxRequests: 30, MaxSeconds: 90}, Kinds: []string{graph.KindEndpoint}},
	{Trigger: "query_param", Squad: "Identity", PlaybookHint: "padding-oracle", Budget: shared.Budget{MaxRequests: 40, MaxSeconds: 120}, Kinds: []string{graph.KindEndpoint}},
	// SaaSLogic — API logic
	{Trigger: "object_id_in_path", Squad: "SaaSLogic", PlaybookHint: "bfla-authed", Budget: shared.Budget{MaxRequests: 40, MaxSeconds: 120}, Kinds: []string{graph.KindEndpoint}},
	{Trigger: "object_id_in_path", Squad: "SaaSLogic", PlaybookHint: "excessive-exposure", Budget: shared.Budget{MaxRequests: 40, MaxSeconds: 120}, Kinds: []string{graph.KindEndpoint}},
	{Trigger: "object_id_in_path", Squad: "SaaSLogic", PlaybookHint: "value-tamper", Budget: shared.Budget{MaxRequests: 40, MaxSeconds: 120}, Kinds: []string{graph.KindEndpoint}},
	{Trigger: "object_id_in_path", Squad: "SaaSLogic", PlaybookHint: "csrf", Budget: shared.Budget{MaxRequests: 30, MaxSeconds: 90}, Kinds: []string{graph.KindEndpoint}},
	{Trigger: "object_id_in_path", Squad: "SaaSLogic", PlaybookHint: "race", Budget: shared.Budget{MaxRequests: 60, MaxSeconds: 120}, Kinds: []string{graph.KindEndpoint}},
	{Trigger: "host", Squad: "SaaSLogic", PlaybookHint: "mass-assignment", Budget: shared.Budget{MaxRequests: 40, MaxSeconds: 120}, Kinds: []string{graph.KindHost}},
	// Exposure / AIGauntlet — wave 1
	{Trigger: "host", Squad: "Exposure", PlaybookHint: "exposed-secrets", Budget: shared.Budget{MaxRequests: 10, MaxSeconds: 60}, Kinds: []string{graph.KindHost}},
	{Trigger: "host", Squad: "AIGauntlet", PlaybookHint: "ai-rules-poisoning", Budget: shared.Budget{MaxRequests: 15, MaxSeconds: 90}, Kinds: []string{graph.KindHost}},
}

// validSurfaceKinds mirrors job.schema.json's surface.kind enum. A node whose kind is not
// one of these (e.g. a "Finding" node) never produces a Job — it would fail Job validation.
var validSurfaceKinds = map[string]bool{
	graph.KindHost: true, graph.KindEndpoint: true, graph.KindCodeFile: true,
	graph.KindCodeSink: true, graph.KindAuthIdentity: true, graph.KindSecret: true,
	graph.KindAIEndpoint: true,
}

func kindAllowed(kinds []string, kind string) bool {
	if len(kinds) == 0 {
		return true
	}
	for _, k := range kinds {
		if k == kind {
			return true
		}
	}
	return false
}

func attrString(attrs map[string]any, key string) string {
	if attrs == nil {
		return ""
	}
	if v, ok := attrs[key].(string); ok {
		return v
	}
	return ""
}

// surfaceValue returns the canonical attack target for a node: for HTTP endpoints the URL
// or path (never a "routes/users.js:/users/:id" source location), for everything else the
// node value.
func surfaceValue(n graph.Node) string {
	if n.Kind == graph.KindEndpoint || n.Kind == graph.KindAIEndpoint {
		for _, k := range []string{"url", "path", "route"} {
			if v := attrString(n.Attrs, k); v != "" {
				return v
			}
		}
		// Legacy whitebox "<file>:<route>" value -> keep only the route part ("/users/:id"),
		// but leave a real URL ("http://host/x") untouched.
		if !strings.Contains(n.Value, "://") {
			if i := strings.Index(n.Value, ":/"); i >= 0 {
				return n.Value[i+1:]
			}
		}
	}
	return n.Value
}

func isManifestFile(value string) bool {
	low := strings.ToLower(value)
	base := low
	if i := strings.LastIndexAny(low, "/\\"); i >= 0 {
		base = low[i+1:]
	}
	return base == "package.json"
}

// Match returns the jobs a single node triggers.
func Match(scanID string, n graph.Node, rules []Rule) []shared.Job {
	// A node whose kind is not a valid Surface.kind (e.g. a Finding node) can never yield a
	// schema-valid Job — refuse it outright rather than emit an invalid surface.
	if !validSurfaceKinds[n.Kind] {
		return nil
	}
	// Triggers come from attrs.tags, the single attrs.trigger string (slice recon), and an
	// auth_required boolean (protected endpoints are JWT candidates).
	tags := map[string]bool{}
	for _, t := range n.Tags() {
		tags[t] = true
	}
	if t := attrString(n.Attrs, "trigger"); t != "" {
		tags[t] = true
	}
	if b, ok := n.Attrs["auth_required"].(bool); ok && b {
		tags["jwt"] = true
	}
	value := surfaceValue(n)
	var jobs []shared.Job
	for _, r := range rules {
		if !tags[r.Trigger] || !kindAllowed(r.Kinds, n.Kind) {
			continue
		}
		// dependency-confusion on a CodeFile node only makes sense for a package.json
		// manifest; a .ts/.js source file is not a dependency manifest.
		if n.Kind == graph.KindCodeFile &&
			r.PlaybookHint == "dependency-confusion" &&
			!isManifestFile(n.Value) {
			continue
		}
		jobs = append(jobs, shared.Job{
			ScanID:       scanID,
			NodeID:       n.ID,
			Surface:      shared.Surface{Kind: n.Kind, Value: value, Tags: n.Tags()},
			PlaybookHint: r.PlaybookHint,
			Budget:       r.Budget,
		})
	}
	return jobs
}

// squadFor returns the squad that owns a playbook hint (for stream routing).
func squadFor(playbookHint string, rules []Rule) string {
	for _, r := range rules {
		if r.PlaybookHint == playbookHint {
			return r.Squad
		}
	}
	return ""
}

// MatchGraph returns every job triggered across the whole graph, in a stable order and
// with duplicate (playbook, surface-value) jobs collapsed to one — so calling /dispatch
// twice, or matching ten identical route nodes, never enqueues ten identical fixed-sequence
// runs (CRIT-02). Always returns a non-nil slice.
func MatchGraph(scanID string, g *graph.Graph, rules []Rule) []shared.Job {
	jobs := []shared.Job{}
	for _, n := range g.Nodes() {
		jobs = append(jobs, Match(scanID, n, rules)...)
	}
	sort.SliceStable(jobs, func(i, j int) bool {
		a, b := jobs[i], jobs[j]
		switch {
		case a.PlaybookHint != b.PlaybookHint:
			return a.PlaybookHint < b.PlaybookHint
		case a.Surface.Kind != b.Surface.Kind:
			return a.Surface.Kind < b.Surface.Kind
		case a.Surface.Value != b.Surface.Value:
			return a.Surface.Value < b.Surface.Value
		default:
			return a.NodeID < b.NodeID
		}
	})
	seen := map[string]bool{}
	out := jobs[:0] // in-place dedup over the already-sorted slice
	for _, j := range jobs {
		key := j.PlaybookHint + "|" + j.Surface.Value
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, j)
	}
	return out
}

// SquadFor is the exported squad lookup for a job (control plane routes to
// JobStreams[squad]).
func SquadFor(j shared.Job, rules []Rule) string { return squadFor(j.PlaybookHint, rules) }
