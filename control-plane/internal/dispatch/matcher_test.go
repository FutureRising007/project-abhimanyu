package dispatch

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"redteam-swarm/control-plane/internal/graph"
	"redteam-swarm/shared"
)

func hintsOf(jobs []shared.Job) map[string]bool {
	m := map[string]bool{}
	for _, j := range jobs {
		m[j.PlaybookHint] = true
	}
	return m
}

func TestMatchTriggersBolaAndTenantOnObjectIdEndpoint(t *testing.T) {
	n := graph.Node{ID: "e1", Kind: graph.KindEndpoint, Value: "/rest/basket/{id}",
		Attrs: map[string]any{"tags": []string{"object_id_in_path"}}}
	jobs := Match("scan1", n, DefaultRules)
	// object_id_in_path fans out to EVERY object_id_in_path rule (bola/tenant plus the
	// wave 1-3 SaaSLogic API-logic playbooks). Derive the count from the rules so this stays
	// correct as the attack set grows.
	want := 0
	for _, r := range DefaultRules {
		if r.Trigger == "object_id_in_path" {
			want++
		}
	}
	if len(jobs) != want {
		t.Fatalf("expected %d jobs, got %d: %+v", want, len(jobs), jobs)
	}
	h := hintsOf(jobs)
	if !h["bola-cross-tenant"] || !h["tenant-isolation"] {
		t.Fatalf("missing expected playbooks: %+v", h)
	}
	for _, j := range jobs {
		if j.ScanID != "scan1" || j.NodeID != "e1" {
			t.Fatalf("job identity wrong: %+v", j)
		}
		if SquadFor(j, DefaultRules) != "SaaSLogic" {
			t.Fatalf("squad routing wrong for %s", j.PlaybookHint)
		}
	}
	if shared.JobStreams["SaaSLogic"] != "tasks:saas_logic" {
		t.Fatalf("stream mapping drifted")
	}
}

func TestNoTagsNoJobs(t *testing.T) {
	n := graph.Node{ID: "h", Kind: graph.KindHost, Value: "x"}
	if len(Match("s", n, DefaultRules)) != 0 {
		t.Fatal("a plain host triggers nothing")
	}
}

func TestMatchGraphAcrossNodes(t *testing.T) {
	g := graph.New()
	g.AddNode(graph.Node{ID: "e1", Kind: graph.KindEndpoint,
		Attrs: map[string]any{"tags": []string{"object_id_in_path"}}})
	g.AddNode(graph.Node{ID: "e2", Kind: graph.KindEndpoint,
		Attrs: map[string]any{"tags": []string{"query_param", "login_form"}}})
	jobs := MatchGraph("s", g, DefaultRules)
	// e1 fans out every object_id_in_path rule; e2 fans out every query_param and
	// login_form rule. Both nodes have an empty Value, so dedup never collapses two
	// distinct playbooks. Derive the expected total from the rules so growth in the
	// attack set keeps this honest.
	want := 0
	for _, r := range DefaultRules {
		switch r.Trigger {
		case "object_id_in_path", "query_param", "login_form":
			want++
		}
	}
	if len(jobs) != want {
		t.Fatalf("expected %d jobs, got %d: %+v", want, len(jobs), jobs)
	}
}

// SupplyChain playbooks dispatch on their surface triggers (file_param for confusion,
// client_bundle for vendored-lib dependency-vuln), and Host tags fan out host checks.
func TestSupplyChainReachable(t *testing.T) {
	fileNode := graph.Node{ID: "e", Kind: graph.KindEndpoint,
		Attrs: map[string]any{"tags": []string{"file_param"}}}
	jobs := Match("s", fileNode, DefaultRules)
	h := hintsOf(jobs)
	if h["dependency-vuln"] || !h["dependency-confusion"] || !h["path-traversal"] {
		t.Fatalf("file_param should fan out to dependency-confusion + path-traversal (not dependency-vuln): %+v", h)
	}

	bundleNode := graph.Node{ID: "b", Kind: graph.KindEndpoint,
		Attrs: map[string]any{"tags": []string{"client_bundle"}}}
	bjobs := Match("s", bundleNode, DefaultRules)
	bh := hintsOf(bjobs)
	if !bh["dependency-vuln"] || !bh["known-cve-js"] {
		t.Fatalf("client_bundle should fan out to dependency-vuln + known-cve-js: %+v", bh)
	}
	for _, j := range bjobs {
		if (j.PlaybookHint == "dependency-vuln" || j.PlaybookHint == "dependency-confusion") &&
			SquadFor(j, DefaultRules) != "SupplyChain" {
			t.Fatalf("%s must route to SupplyChain", j.PlaybookHint)
		}
	}

	hostNode := graph.Node{ID: "h", Kind: graph.KindHost,
		Attrs: map[string]any{"tags": []string{"host"}}}
	hj := Match("s", hostNode, DefaultRules)
	if !hintsOf(hj)["subdomain-takeover"] {
		t.Fatalf("host tag must dispatch subdomain-takeover: %+v", hj)
	}
	for _, j := range hj {
		if j.PlaybookHint == "subdomain-takeover" && SquadFor(j, DefaultRules) != "SupplyChain" {
			t.Fatalf("subdomain-takeover must route to SupplyChain")
		}
	}
}

// A whitebox CodeSink carries data-flow tags like "query_param"/"sqli", but it is a
// SOURCE LINE, not an HTTP route. HTTP attack rules must NOT fire on it (the bug was
// dispatching sqli/xss against "file.py:12").
func TestCodeSinkDoesNotTriggerHTTPJobs(t *testing.T) {
	n := graph.Node{ID: "s1", Kind: graph.KindCodeSink, Value: "app/db.py:12",
		Attrs: map[string]any{"tags": []string{"query_param", "sqli"}}}
	if jobs := Match("s", n, DefaultRules); len(jobs) != 0 {
		t.Fatalf("CodeSink must not trigger HTTP jobs, got %d: %+v", len(jobs), jobs)
	}
	// AuthIdentity "jwt" on a file:line node likewise triggers nothing.
	a := graph.Node{ID: "a1", Kind: graph.KindAuthIdentity, Value: "auth/jwt.py:45",
		Attrs: map[string]any{"tags": []string{"jwt"}}}
	if jobs := Match("s", a, DefaultRules); len(jobs) != 0 {
		t.Fatalf("AuthIdentity must not trigger HTTP jobs, got %d: %+v", len(jobs), jobs)
	}
}

// A Finding node (kind not in the Surface enum) can never yield a schema-valid Job.
func TestFindingKindNeverDispatches(t *testing.T) {
	n := graph.Node{ID: "f1", Kind: graph.KindFinding, Value: "x",
		Attrs: map[string]any{"tags": []string{"query_param", "jwt", "object_id_in_path"}}}
	if jobs := Match("s", n, DefaultRules); len(jobs) != 0 {
		t.Fatalf("Finding node must never dispatch, got %d: %+v", len(jobs), jobs)
	}
}

// An Endpoint carries its canonical path in attrs; the Surface.Value must be that path,
// never a "routes/x.js:/path" source location. A protected endpoint (auth_required) is a
// JWT candidate even without an explicit "jwt" tag.
func TestEndpointSurfaceValueAndAuthRequiredJWT(t *testing.T) {
	n := graph.Node{ID: "e1", Kind: graph.KindEndpoint, Value: "routes/users.js:/users/:id",
		Attrs: map[string]any{"path": "/rest/user/profile", "auth_required": true}}
	jobs := Match("s", n, DefaultRules)
	if !hintsOf(jobs)["jwt-alg-none"] {
		t.Fatalf("auth_required endpoint should become a jwt-alg-none candidate: %+v", hintsOf(jobs))
	}
	for _, j := range jobs {
		if j.Surface.Value != "/rest/user/profile" {
			t.Fatalf("surface value should be the canonical path, got %q", j.Surface.Value)
		}
		if !validSurfaceKinds[j.Surface.Kind] {
			t.Fatalf("surface kind %q not in schema enum", j.Surface.Kind)
		}
	}
	// Legacy "<file>:<route>" value with no attrs falls back to the route part.
	legacy := graph.Node{ID: "e2", Kind: graph.KindEndpoint, Value: "routes/users.js:/users/:id",
		Attrs: map[string]any{"tags": []string{"object_id_in_path"}}}
	for _, j := range Match("s", legacy, DefaultRules) {
		if j.Surface.Value != "/users/:id" {
			t.Fatalf("legacy endpoint value should reduce to route, got %q", j.Surface.Value)
		}
	}
}

// Slice-recon writes attrs.trigger (a single string) rather than a tags list; Match must
// still fire the matching rules.
func TestSliceReconTriggerAttrMatches(t *testing.T) {
	n := graph.Node{ID: "e1", Kind: graph.KindEndpoint, Value: "/rest/basket/1",
		Attrs: map[string]any{"trigger": "object_id_in_path"}}
	h := hintsOf(Match("s", n, DefaultRules))
	if !h["bola-cross-tenant"] || !h["tenant-isolation"] {
		t.Fatalf("attrs.trigger should match object_id_in_path rules: %+v", h)
	}
}

// dependency-confusion on a CodeFile fires only for a package.json manifest, not an
// arbitrary source file; dependency-vuln fires on client_bundle HTTP Endpoints instead.
func TestDependencyManifestGuardOnCodeFile(t *testing.T) {
	pkg := graph.Node{ID: "c1", Kind: graph.KindCodeFile, Value: "frontend/package.json",
		Attrs: map[string]any{"tags": []string{"file_param"}}}
	if !hintsOf(Match("s", pkg, DefaultRules))["dependency-confusion"] {
		t.Fatalf("package.json CodeFile should match dependency-confusion")
	}
	src := graph.Node{ID: "c2", Kind: graph.KindCodeFile, Value: "src/app.ts",
		Attrs: map[string]any{"tags": []string{"file_param"}}}
	if len(Match("s", src, DefaultRules)) != 0 {
		t.Fatalf("a non-manifest CodeFile must not trigger dependency scans")
	}
	js := graph.Node{ID: "e", Kind: graph.KindEndpoint, Value: "/assets/app.js",
		Attrs: map[string]any{"tags": []string{"client_bundle"}}}
	if !hintsOf(Match("s", js, DefaultRules))["dependency-vuln"] {
		t.Fatalf("client_bundle Endpoint should match dependency-vuln")
	}
}

// Guard against rule/playbook drift: every rule names a real playbook, a valid squad
// with a job stream, and the rule set covers all playbooks exactly once.
// playbookYAML is the slice of a playbook file this contract test reads.
type playbookYAML struct {
	ID           string `yaml:"id"`
	Squad        string `yaml:"squad"`
	OpenEnded    bool   `yaml:"open_ended"`
	SurfaceMatch struct {
		Trigger string `yaml:"trigger"`
	} `yaml:"surface_match"`
}

// resolvePlaybooksDir walks up from this test file's own path to the repo /playbooks dir, so
// the test is independent of the working directory `go test` happens to run in.
func resolvePlaybooksDir(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed; cannot locate repo playbooks dir")
	}
	cur := filepath.Dir(thisFile)
	for i := 0; i < 8; i++ {
		cand := filepath.Join(cur, "playbooks")
		if entries, err := os.ReadDir(cand); err == nil {
			for _, e := range entries {
				if strings.HasSuffix(e.Name(), ".yaml") {
					return cand
				}
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	t.Fatalf("could not find a playbooks/ dir with YAML walking up from %s", filepath.Dir(thisFile))
	return ""
}

// TestRulesCoverAllPlaybooks reads the REAL playbooks/*.yaml (not a hardcoded list) and
// asserts DefaultRules is in exact lockstep with them: one rule per playbook id, and each
// rule's Squad + Trigger match the YAML's squad + surface_match.trigger. This fails loudly
// whenever a playbook or a rule drifts without the other (HIGH-10 Step 4).
func TestRulesCoverAllPlaybooks(t *testing.T) {
	dir := resolvePlaybooksDir(t)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read playbooks dir %s: %v", dir, err)
	}
	yamls := map[string]playbookYAML{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		var pb playbookYAML
		if err := yaml.Unmarshal(raw, &pb); err != nil {
			t.Fatalf("parse %s: %v", e.Name(), err)
		}
		if pb.ID == "" {
			t.Fatalf("%s has empty id", e.Name())
		}
		// Open-ended playbooks (the agent battery / commander) are operator-invoked by id, not
		// fired from a surface match, so they intentionally have no dispatch rule. Exclude them
		// from the one-rule-per-playbook lockstep below.
		if pb.OpenEnded {
			continue
		}
		yamls[pb.ID] = pb
	}
	if len(yamls) == 0 {
		t.Fatalf("no playbook YAMLs parsed from %s", dir)
	}

	rules := map[string]Rule{}
	for _, r := range DefaultRules {
		if _, dup := rules[r.PlaybookHint]; dup {
			t.Fatalf("playbook %q appears in more than one rule (want exactly 1)", r.PlaybookHint)
		}
		rules[r.PlaybookHint] = r
		if _, ok := shared.JobStreams[r.Squad]; !ok {
			t.Fatalf("rule %q routes to squad %q with no job stream", r.PlaybookHint, r.Squad)
		}
	}

	if len(rules) != len(yamls) {
		t.Fatalf("rule count %d != playbook count %d (dir %s)", len(rules), len(yamls), dir)
	}
	for id, pb := range yamls {
		r, ok := rules[id]
		if !ok {
			t.Fatalf("playbook %q has no dispatch rule", id)
		}
		if r.Squad != pb.Squad {
			t.Fatalf("playbook %q: rule squad %q != YAML squad %q", id, r.Squad, pb.Squad)
		}
		if r.Trigger != pb.SurfaceMatch.Trigger {
			t.Fatalf("playbook %q: rule trigger %q != YAML surface_match.trigger %q", id, r.Trigger, pb.SurfaceMatch.Trigger)
		}
	}
}
