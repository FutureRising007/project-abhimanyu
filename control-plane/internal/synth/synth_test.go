package synth

import (
	"testing"

	"redteam-swarm/control-plane/internal/graph"
	"redteam-swarm/shared"
)

func TestScoreboardSeparatesTerminalReasonFromFinding(t *testing.T) {
	fail, inconclusive := "fail", "inconclusive"
	catalog := []PlaybookMeta{
		{ID: "refused"}, {ID: "unclear"}, {ID: "stopped"}, {ID: "held"},
	}
	runs := map[string]PlaybookRunInfo{
		"refused": {Status: "error", Termination: "provider_refused"},
		"unclear": {Status: "completed", OracleVerdict: &inconclusive, Termination: "completed"},
		"stopped": {Status: "budget_stopped", Termination: "tool_budget_exhausted"},
		"held":    {Status: "completed", OracleVerdict: &fail},
	}
	findings := []shared.Finding{{ID: "f1", Type: "stopped", Confidence: shared.ConfidenceConfirmed}}
	board := BuildScoreboardWithRuns(catalog, findings, runs)
	want := []string{StatusRunError, StatusInconclusive, StatusConfirmed, StatusRanFailed}
	for i, wantStatus := range want {
		row := board.Rows[i]
		if row.Status != wantStatus || row.Termination != runs[row.Playbook].Termination {
			t.Errorf("row = %+v, want status %q and stop reason %q",
				row, wantStatus, runs[row.Playbook].Termination)
		}
	}
	if board.Inconclusive != 1 || board.RanFailed != 1 {
		t.Fatalf("unexpected outcome totals: %+v", board)
	}
}

func TestScoreboardPreservesActivityAndModeAlongsideProof(t *testing.T) {
	catalog := []PlaybookMeta{{ID: "check"}, {ID: "other"}, {ID: "idle"}}
	runs := map[string]PlaybookRunInfo{
		"check": {Status: "started", Mode: "agent"},
		"other": {Status: "completed", Mode: "direct"},
	}
	findings := []shared.Finding{{ID: "older-finding", Type: "check", Confidence: shared.ConfidenceConfirmed}}
	board := BuildScoreboardWithRuns(catalog, findings, runs)
	if row := board.Rows[0]; row.Status != StatusConfirmed || !row.InFlight || row.Mode != "agent" {
		t.Fatalf("older proof and active attempt must both remain visible: %+v", row)
	}
	if row := board.Rows[1]; row.InFlight || row.Mode != "direct" {
		t.Fatalf("finished attempt: %+v", row)
	}
	if row := board.Rows[2]; row.Status != StatusNotFired || row.InFlight || row.Mode != "" {
		t.Fatalf("unrun module: %+v", row)
	}
}

// Ground rule #2: Dedup never discards distinct proof. A confirmed and a potential
// finding at the same endpoint are two different records (different evidence/verdict)
// and BOTH must survive — the old "keep strongest, drop the other" behaviour lost the
// potential record's distinct evidence.
func TestDedupKeepsDistinctConfidence(t *testing.T) {
	fs := []shared.Finding{
		{ID: "f1", Type: "sqli", Confidence: shared.ConfidencePotential, Location: shared.Location{Endpoint: "GET /x"}},
		{ID: "f2", Type: "sqli", Confidence: shared.ConfidenceConfirmed, Location: shared.Location{Endpoint: "GET /x"}},
		{ID: "f3", Type: "bola", Confidence: shared.ConfidenceConfirmed, Location: shared.Location{Endpoint: "GET /y"}},
	}
	out := Dedup(fs)
	if len(out) != 3 {
		t.Fatalf("distinct findings must all survive: want 3, got %d", len(out))
	}
	// Input order preserved.
	if out[0].ID != "f1" || out[1].ID != "f2" || out[2].ID != "f3" {
		t.Fatalf("input order not preserved: %+v", out)
	}
}

// Same type + endpoint but a DIFFERENT host or line are distinct findings and must
// survive dedup; only byte-identical records collapse.
func TestDedupKeepsDistinctHostAndLine(t *testing.T) {
	fs := []shared.Finding{
		{Type: "bola", Confidence: shared.ConfidenceConfirmed,
			Location: shared.Location{Host: "a.example.com", Endpoint: "GET /rest/basket/:id"}},
		{Type: "bola", Confidence: shared.ConfidenceConfirmed,
			Location: shared.Location{Host: "b.example.com", Endpoint: "GET /rest/basket/:id"}},
		{Type: "sqli", Confidence: shared.ConfidencePotential,
			Location: shared.Location{File: "db.ts", Line: 10}},
		{Type: "sqli", Confidence: shared.ConfidencePotential,
			Location: shared.Location{File: "db.ts", Line: 42}},
	}
	out := Dedup(fs)
	if len(out) != 4 {
		t.Fatalf("distinct host/line findings must not merge: want 4, got %d", len(out))
	}
}

// Two records at the same location with DIFFERENT evidence are distinct proofs and both
// survive; a byte-identical record (same content, no ID) collapses to one.
func TestDedupExactDuplicateCollapsesButDistinctEvidenceSurvives(t *testing.T) {
	loc := shared.Location{Host: "a.example.com", Endpoint: "GET /z"}
	distinct := Dedup([]shared.Finding{
		{Type: "bola", Confidence: shared.ConfidencePotential, Location: loc,
			Evidence: shared.Evidence{Notes: "proof A"}},
		{Type: "bola", Confidence: shared.ConfidencePotential, Location: loc,
			Evidence: shared.Evidence{Notes: "proof B"}},
	})
	if len(distinct) != 2 {
		t.Fatalf("different evidence at same location must both survive: got %d", len(distinct))
	}
	same := shared.Finding{Type: "bola", Confidence: shared.ConfidencePotential, Location: loc,
		Evidence: shared.Evidence{Notes: "same"}}
	collapsed := Dedup([]shared.Finding{same, same})
	if len(collapsed) != 1 {
		t.Fatalf("byte-identical records must collapse to 1: got %d", len(collapsed))
	}
	// Same non-empty ID repeated (DB retry) collapses regardless of other fields.
	byID := Dedup([]shared.Finding{{ID: "x"}, {ID: "x"}})
	if len(byID) != 1 {
		t.Fatalf("same-ID rows must collapse: got %d", len(byID))
	}
}

// A separator like "|" inside a field must never cause two different findings to collide
// (the old string-concat key could). The canonical json.Marshal key is collision-safe.
func TestDedupSeparatorDoesNotCollide(t *testing.T) {
	out := Dedup([]shared.Finding{
		{Type: "a|b", Confidence: shared.ConfidencePotential, Location: shared.Location{Endpoint: "c"}},
		{Type: "a", Confidence: shared.ConfidencePotential, Location: shared.Location{Endpoint: "b|c"}},
	})
	if len(out) != 2 {
		t.Fatalf("pipe in fields must not collide: got %d", len(out))
	}
}

func TestParsePlaybookMeta(t *testing.T) {
	raw := []byte("id: sqli-auth-bypass\nsquad: WebExploit\nowasp_ref: \"A03:2021-Injection\"\n\n" +
		"surface_match:\n  trigger: login_form\n")
	m := ParsePlaybookMeta(raw)
	if m.ID != "sqli-auth-bypass" || m.Squad != "WebExploit" || m.OWASPRef != "A03:2021-Injection" {
		t.Fatalf("bad meta parse: %+v", m)
	}
}

func TestParsePlaybookMetaBOMAndComments(t *testing.T) {
	// Leading UTF-8 BOM, a full-line comment, and an inline comment on owasp_ref.
	raw := []byte("\ufeff# top playbook\nid: bola-cross-tenant\nsquad: SaaSLogic\n" +
		"owasp_ref: A01:2021  # broken access control\n")
	m := ParsePlaybookMeta(raw)
	if m.ID != "bola-cross-tenant" {
		t.Fatalf("BOM broke id parse: %+v", m)
	}
	if m.OWASPRef != "A01:2021" {
		t.Fatalf("inline comment leaked into owasp_ref: %q", m.OWASPRef)
	}
}

func TestBuildScoreboardStatuses(t *testing.T) {
	cat := []PlaybookMeta{
		{ID: "sqli", Squad: "WebExploit"},
		{ID: "bola", Squad: "SaaSLogic"},
		{ID: "xss", Squad: "WebExploit"}, // no finding -> not_fired
		{ID: "baas", Squad: "SaaSLogic"}, // potential only
	}
	fs := []shared.Finding{
		{Type: "sqli", Confidence: shared.ConfidenceConfirmed},
		{Type: "bola", Confidence: shared.ConfidenceConfirmed},
		{Type: "baas", Confidence: shared.ConfidencePotential},
	}
	sb := BuildScoreboard(cat, fs)
	if sb.Total != 4 || sb.Confirmed != 2 || sb.Potential != 1 || sb.NotFired != 1 {
		t.Fatalf("totals wrong: %+v", sb)
	}
	got := map[string]string{}
	for _, r := range sb.Rows {
		got[r.Playbook] = r.Status
	}
	if got["sqli"] != StatusConfirmed || got["xss"] != StatusNotFired || got["baas"] != StatusPotential {
		t.Fatalf("statuses wrong: %+v", got)
	}
	if sb.BySquad["WebExploit"][StatusConfirmed] != 1 || sb.BySquad["WebExploit"][StatusNotFired] != 1 {
		t.Fatalf("by-squad wrong: %+v", sb.BySquad)
	}
}

func TestBuildScoreboardIncludesStaticNonCatalogTypes(t *testing.T) {
	// Layer-1 static detections (exposed-secret / dangerous-code-sink) are not catalogued
	// playbooks; they must still appear as Hive cells with their own squad+status so the
	// cell count can't contradict the headline finding count ("0 armed vs N findings").
	cat := []PlaybookMeta{{ID: "sqli", Squad: "WebExploit"}}
	fs := []shared.Finding{
		{Type: "sqli", Confidence: shared.ConfidenceConfirmed},
		{Type: "exposed-secret", Squad: "SupplyChain", Confidence: shared.ConfidencePotential},
		{Type: "dangerous-code-sink", Squad: "WebExploit", Confidence: shared.ConfidencePotential},
	}
	sb := BuildScoreboard(cat, fs)
	got := map[string]ScoreRow{}
	for _, r := range sb.Rows {
		got[r.Playbook] = r
	}
	if _, ok := got["exposed-secret"]; !ok {
		t.Fatalf("exposed-secret static type missing from scoreboard rows: %+v", sb.Rows)
	}
	if got["exposed-secret"].Squad != "SupplyChain" || got["exposed-secret"].Status != StatusPotential {
		t.Fatalf("exposed-secret row wrong: %+v", got["exposed-secret"])
	}
	if got["dangerous-code-sink"].Status != StatusPotential {
		t.Fatalf("dangerous-code-sink row wrong: %+v", got["dangerous-code-sink"])
	}
	// Total now counts all three cells, and the count buckets stay consistent with it.
	if sb.Total != 3 || sb.Confirmed != 1 || sb.Potential != 2 || sb.NotFired != 0 {
		t.Fatalf("totals must include static rows: %+v", sb)
	}
	if sb.Confirmed+sb.Potential+sb.NotFired != sb.Total {
		t.Fatalf("status buckets must sum to Total: %+v", sb)
	}
}

func TestBuildScoreboardWithRuns(t *testing.T) {
	// HIGH-09 Part B: run outcomes let a cell read CONTROL HELD / ERROR / BUDGET HALT /
	// RUNNING instead of all falsely reading DORMANT; a finding always outranks run status.
	cat := []PlaybookMeta{
		{ID: "sqli", Squad: "WebExploit"},
		{ID: "bola", Squad: "SaaSLogic"},
		{ID: "xss", Squad: "WebExploit"},
		{ID: "jwt", Squad: "Identity"},
		{ID: "race", Squad: "SaaSLogic"},
		{ID: "err", Squad: "AIGauntlet"},
	}
	fs := []shared.Finding{{Type: "sqli", Confidence: shared.ConfidenceConfirmed}}
	fail := "fail"
	runs := map[string]PlaybookRunInfo{
		"sqli": {Status: "completed", OracleVerdict: &fail}, // finding wins -> confirmed
		"bola": {Status: "completed", OracleVerdict: &fail}, // ran, no finding -> control held
		"jwt":  {Status: "started"},                         // in flight -> running
		"race": {Status: "budget_stopped"},                  // budget halt
		"err":  {Status: "error"},                           // run error
		// xss: no run and no finding -> not_fired
	}
	sb := BuildScoreboardWithRuns(cat, fs, runs)
	want := map[string]string{
		"sqli": StatusConfirmed, "bola": StatusRanFailed, "xss": StatusNotFired,
		"jwt": StatusRunning, "race": StatusSkippedBudget, "err": StatusRunError,
	}
	got := map[string]string{}
	for _, r := range sb.Rows {
		got[r.Playbook] = r.Status
	}
	for id, w := range want {
		if got[id] != w {
			t.Fatalf("playbook %q status = %q, want %q (all: %+v)", id, got[id], w, got)
		}
	}
	if sb.Total != 6 || sb.Confirmed != 1 || sb.RanFailed != 1 || sb.NotFired != 1 ||
		sb.Running != 1 || sb.BudgetStopped != 1 || sb.RunError != 1 {
		t.Fatalf("bucket counts wrong: %+v", sb)
	}
	if sb.Confirmed+sb.Potential+sb.NotFired+sb.RanFailed+sb.RunError+sb.BudgetStopped+sb.Running != sb.Total {
		t.Fatalf("status buckets must sum to Total: %+v", sb)
	}
}

func TestBuildScoreboardNilRunsIsDormant(t *testing.T) {
	// Backward compat: with no run data a ran-but-no-finding playbook still reads not_fired.
	cat := []PlaybookMeta{{ID: "bola", Squad: "SaaSLogic"}}
	sb := BuildScoreboard(cat, nil)
	if len(sb.Rows) != 1 || sb.Rows[0].Status != StatusNotFired || sb.NotFired != 1 {
		t.Fatalf("nil-runs scoreboard should be not_fired: %+v", sb)
	}
}

func TestBuildReportTotals(t *testing.T) {
	fs := []shared.Finding{
		{Type: "sqli", Confidence: shared.ConfidenceConfirmed, Location: shared.Location{Endpoint: "/a"}},
		{Type: "sqli", Confidence: shared.ConfidenceConfirmed, Location: shared.Location{Endpoint: "/a"}}, // byte-identical dup -> collapses
		{Type: "dep", Confidence: shared.ConfidencePotential, Location: shared.Location{File: "package.json"}},
	}
	chains := []graph.Chain{{Nodes: []string{"h", "f"}}}
	rep := BuildReport(struct{}{}, fs, chains, []PlaybookMeta{{ID: "sqli", Squad: "WebExploit"}})
	if rep.Totals.Findings != 2 || rep.Totals.Confirmed != 1 || rep.Totals.Potential != 1 || rep.Totals.Chains != 1 {
		t.Fatalf("report totals wrong: %+v", rep.Totals)
	}
}

func TestLoadRealCatalog(t *testing.T) {
	dir := ResolvePlaybooksDir()
	cat, err := LoadPlaybookCatalog(dir)
	if err != nil {
		t.Fatalf("real playbooks catalog must load from %s (never silently skip): %v", dir, err)
	}
	if len(cat) < 15 {
		t.Fatalf("expected the full playbook set, got %d from %s", len(cat), dir)
	}
	for _, m := range cat {
		if m.Squad == "" {
			t.Fatalf("playbook %q has no squad", m.ID)
		}
	}
}
