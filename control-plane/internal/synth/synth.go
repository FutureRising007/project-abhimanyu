// Package synth is Phase-6 synthesis: it turns raw findings + the attack graph +
// the playbook catalog into the single report model the frontend renders —
// deduplicated findings, assembled kill-chains, and a coverage scoreboard
// ("here's everything we cover, here's what's proven").
//
// Discovery & proof only: nothing here proposes a fix.
package synth

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"redteam-swarm/control-plane/internal/graph"
	"redteam-swarm/shared"
)

// ---- dedup ---- //

// Dedup collapses ONLY byte-identical duplicate records (e.g. a DB read returning the
// same row twice on retry) and preserves input order. Ground rule #2 forbids discarding
// findings or evidence: two findings of the same type at the same location but with
// different evidence, oracle verdicts, or IDs are DISTINCT proofs and both survive — each
// keeps its own ID, Evidence, OracleResult and chain_id so every kill-chain highlights
// its own finding. Two records collapse iff they have the same non-empty ID, or (absent
// an ID) identical full content including location, evidence and oracle result. The key
// is a canonical json.Marshal, so values containing "|" or other separators never collide.
func Dedup(fs []shared.Finding) []shared.Finding {
	seen := map[string]bool{}
	out := make([]shared.Finding, 0, len(fs))
	for _, f := range fs {
		var key string
		if f.ID != "" {
			// Distinct non-empty IDs are distinct findings; only an exact ID repeat collapses.
			key = "id\x00" + f.ID
		} else {
			// No ID: collapse only on identical content (type/squad/confidence/location/
			// evidence/oracle). Marshal a canonical tuple so arbitrary string content is safe.
			b, err := json.Marshal([]any{
				f.Type, f.Squad, f.Confidence, f.Location, f.Evidence, f.OracleResult,
			})
			if err != nil {
				// Never drop a finding because it failed to marshal — keep it unconditionally.
				out = append(out, f)
				continue
			}
			key = "content\x00" + string(b)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	return out
}

// ---- playbook catalog ---- //

// PlaybookMeta is the slice of a playbook the scoreboard needs.
type PlaybookMeta struct {
	ID       string `json:"id"`
	Squad    string `json:"squad"`
	OWASPRef string `json:"owasp_ref,omitempty"`
}

// ParsePlaybookMeta reads a playbook YAML's top-level id/squad/owasp_ref using a real
// YAML parser (handles quotes, escapes, inline comments, and multi-line values). On
// invalid YAML returns a zero PlaybookMeta (ID == "") and logs the parse failure.
func ParsePlaybookMeta(raw []byte) PlaybookMeta {
	var v struct {
		ID       string `yaml:"id"`
		Squad    string `yaml:"squad"`
		OWASPRef string `yaml:"owasp_ref"`
	}
	text := strings.TrimPrefix(string(raw), "\ufeff")
	if err := yaml.Unmarshal([]byte(text), &v); err != nil {
		log.Printf("synth: failed to parse playbook YAML metadata: %v", err)
		return PlaybookMeta{}
	}
	return PlaybookMeta{ID: strings.TrimSpace(v.ID), Squad: strings.TrimSpace(v.Squad), OWASPRef: v.OWASPRef}
}

func squadInCatalog(s string) bool {
	for _, sq := range shared.Squads {
		if sq == s {
			return true
		}
	}
	return false
}

// LoadPlaybookCatalog parses every *.yaml in dir for its id/squad/owasp_ref.
// Skips bad files with a logged warning, deduplicates IDs (first in filename order
// wins, matching Python loader), validates squads, and fails if YAML files exist
// but none parse — never silently returns an empty catalog for a broken directory.
func LoadPlaybookCatalog(dir string) ([]PlaybookMeta, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := []PlaybookMeta{}
	seen := map[string]bool{}
	yamlFiles := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		yamlFiles++
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			log.Printf("synth: skipping unreadable playbook file %s: %v", e.Name(), err)
			continue
		}
		m := ParsePlaybookMeta(raw)
		if m.ID == "" {
			log.Printf("synth: skipping playbook %s with empty/missing id", e.Name())
			continue
		}
		if seen[m.ID] {
			log.Printf("synth: duplicate playbook id %q in %s — keeping first", m.ID, e.Name())
			continue
		}
		if !squadInCatalog(m.Squad) {
			log.Printf("synth: skipping playbook %q with invalid squad %q", m.ID, m.Squad)
			continue
		}
		seen[m.ID] = true
		out = append(out, m)
	}
	if yamlFiles > 0 && len(out) == 0 {
		return nil, fmt.Errorf("no valid playbooks parsed from %d YAML file(s) in %s", yamlFiles, dir)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Squad != out[j].Squad {
			return out[i].Squad < out[j].Squad
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func dirHasPlaybookYAML(dir string) bool {
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		return false
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".yaml") {
			return true
		}
	}
	return false
}

// ResolvePlaybooksDir finds the playbooks directory from the env override or by
// walking upward from the working directory and executable directory (so running
// from control-plane/internal/synth or cmd/control-plane also finds repo /playbooks).
func ResolvePlaybooksDir() string {
	if d := strings.TrimSpace(os.Getenv("RTS_PLAYBOOKS_DIR")); d != "" {
		if abs, err := filepath.Abs(d); err == nil {
			return abs
		}
		return d
	}
	var bases []string
	if wd, err := os.Getwd(); err == nil {
		bases = append(bases, wd)
	}
	if exe, err := os.Executable(); err == nil {
		bases = append(bases, filepath.Dir(exe))
	}
	for _, base := range bases {
		cur := base
		for i := 0; i < 8 && cur != ""; i++ {
			cand := filepath.Join(cur, "playbooks")
			if dirHasPlaybookYAML(cand) {
				if abs, err := filepath.Abs(cand); err == nil {
					return abs
				}
				return cand
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
	}
	if wd, err := os.Getwd(); err == nil {
		if abs, err := filepath.Abs(filepath.Join(wd, "playbooks")); err == nil {
			return abs
		}
	}
	return "playbooks"
}

// ---- scoreboard ---- //

// Status values for a coverage row.
const (
	StatusConfirmed     = "confirmed"
	StatusPotential     = "potential"
	StatusNotFired      = "not_fired"
	StatusRanFailed     = "ran_failed"     // ran cleanly, oracle did not confirm — the control HELD
	StatusRunError      = "run_error"      // the run crashed / errored
	StatusSkippedBudget = "budget_stopped" // the run was cut short by the budget breaker
	StatusRunning       = "running"        // a run is in flight (started, not finished)
	StatusInconclusive  = "inconclusive"
)

// PlaybookRunInfo is the latest run outcome for one playbook, as the scoreboard needs it.
// (Mirrors store.PlaybookRunStatus without coupling synth to the store package.)
type PlaybookRunInfo struct {
	Status        string
	Mode          string
	OracleVerdict *string
	Termination   string
}

// ScoreRow is one attack module's coverage status.
type ScoreRow struct {
	Playbook    string `json:"playbook"`
	Squad       string `json:"squad"`
	OWASPRef    string `json:"owasp_ref,omitempty"`
	Status      string `json:"status"`
	Termination string `json:"termination,omitempty"`
	Mode        string `json:"mode,omitempty"`
	InFlight    bool   `json:"in_flight,omitempty"`
}

// Scoreboard is the coverage matrix the Swarm-Hive view renders.
type Scoreboard struct {
	Rows      []ScoreRow                `json:"rows"`
	BySquad   map[string]map[string]int `json:"by_squad"` // squad -> status -> count
	Total     int                       `json:"total"`
	Confirmed int                       `json:"confirmed"`
	Potential int                       `json:"potential"`
	NotFired  int                       `json:"not_fired"`
	// Run-outcome buckets (HIGH-09 Part B). All default to 0 and sum with the three above to Total.
	RanFailed     int `json:"ran_failed"`
	RunError      int `json:"run_error"`
	BudgetStopped int `json:"budget_stopped"`
	Running       int `json:"running"`
	Inconclusive  int `json:"inconclusive"`
}

// BuildScoreboard scores every catalogued playbook against the findings only (no run data):
// confirmed if it produced a confirmed finding, potential if only potential, else not_fired.
// Kept for callers/tests that have no playbook_runs; delegates to BuildScoreboardWithRuns.
func BuildScoreboard(catalog []PlaybookMeta, fs []shared.Finding) Scoreboard {
	return BuildScoreboardWithRuns(catalog, fs, nil)
}

// BuildScoreboardWithRuns scores each catalogued playbook using findings AND the latest run
// outcome, so a playbook that ran cleanly with the control holding reads CONTROL HELD
// (ran_failed), a crashed one RUN ERROR, a budget-cut one BUDGET HALT, an in-flight one
// RUNNING — instead of all falsely reading DORMANT (HIGH-09 Part B). Finding types that are
// NOT catalogued playbooks (the Layer-1 static detections) are appended as their own rows so
// the Hive cell count can never contradict the headline finding count.
func BuildScoreboardWithRuns(catalog []PlaybookMeta, fs []shared.Finding, runs map[string]PlaybookRunInfo) Scoreboard {
	byType := map[string]string{}
	byTypeSquad := map[string]string{}
	for _, f := range fs {
		if f.Confidence == shared.ConfidenceConfirmed {
			byType[f.Type] = StatusConfirmed
		} else if byType[f.Type] == "" {
			byType[f.Type] = StatusPotential
		}
		if byTypeSquad[f.Type] == "" && f.Squad != "" {
			byTypeSquad[f.Type] = f.Squad
		}
	}
	sb := Scoreboard{Rows: []ScoreRow{}, BySquad: map[string]map[string]int{}} // Rows non-nil -> [] not null
	add := func(playbook, squad, owasp, st string) {
		run := runs[playbook]
		row := ScoreRow{Playbook: playbook, Squad: squad, OWASPRef: owasp, Status: st,
			Termination: run.Termination, InFlight: run.Status == "started"}
		if run.Mode == "direct" || run.Mode == "agent" {
			row.Mode = run.Mode
		}
		sb.Rows = append(sb.Rows, row)
		if sb.BySquad[squad] == nil {
			sb.BySquad[squad] = map[string]int{}
		}
		sb.BySquad[squad][st]++
		sb.Total++
		switch st {
		case StatusConfirmed:
			sb.Confirmed++
		case StatusPotential:
			sb.Potential++
		case StatusRanFailed:
			sb.RanFailed++
		case StatusRunError:
			sb.RunError++
		case StatusSkippedBudget:
			sb.BudgetStopped++
		case StatusRunning:
			sb.Running++
		case StatusInconclusive:
			sb.Inconclusive++
		default:
			sb.NotFired++
		}
	}
	// statusFor resolves one playbook's cell: a finding always wins (confirmed > potential),
	// else the recorded run outcome, else not_fired.
	statusFor := func(id string) string {
		if st := byType[id]; st != "" {
			return st // confirmed or potential finding present
		}
		if runs != nil {
			if r, ok := runs[id]; ok {
				switch r.Status {
				case "error":
					return StatusRunError
				case "budget_stopped":
					return StatusSkippedBudget
				case "started":
					return StatusRunning
				case "completed":
					if r.OracleVerdict != nil && *r.OracleVerdict == "fail" {
						return StatusRanFailed
					}
					return StatusInconclusive
				}
			}
		}
		return StatusNotFired
	}
	inCatalog := map[string]bool{}
	for _, m := range catalog {
		inCatalog[m.ID] = true
		add(m.ID, m.Squad, m.OWASPRef, statusFor(m.ID))
	}
	// Append rows for finding types with no catalogued playbook (Layer-1 static detections),
	// deterministically ordered so the Hive cells never reshuffle between /report requests.
	staticTypes := []string{}
	for t := range byType {
		if !inCatalog[t] {
			staticTypes = append(staticTypes, t)
		}
	}
	sort.Strings(staticTypes)
	for _, t := range staticTypes {
		squad := byTypeSquad[t]
		if squad == "" {
			squad = "Synthesis"
		}
		add(t, squad, "", byType[t])
	}
	return sb
}

// ---- report ---- //

// Report is the whole frontend-facing synthesis payload for a scan.
type Report struct {
	Scan       any              `json:"scan"`
	Findings   []shared.Finding `json:"findings"`
	Chains     []graph.Chain    `json:"chains"`
	Scoreboard Scoreboard       `json:"scoreboard"`
	Totals     Totals           `json:"totals"`
}

// Totals is the headline count bar.
type Totals struct {
	Findings  int `json:"findings"`
	Confirmed int `json:"confirmed"`
	Potential int `json:"potential"`
	Chains    int `json:"chains"`
}

// BuildReport assembles the report from already-loaded pieces (dedup is applied here), with
// no playbook-run data. Kept for existing callers/tests; delegates to BuildReportWithRuns.
func BuildReport(scan any, findings []shared.Finding, chains []graph.Chain, catalog []PlaybookMeta) Report {
	return BuildReportWithRuns(scan, findings, chains, catalog, nil)
}

// BuildReportWithRuns is BuildReport plus the latest per-playbook run outcomes, so the
// scoreboard can distinguish CONTROL HELD from DORMANT (HIGH-09 Part B).
func BuildReportWithRuns(scan any, findings []shared.Finding, chains []graph.Chain,
	catalog []PlaybookMeta, runs map[string]PlaybookRunInfo) Report {
	ded := Dedup(findings)
	t := Totals{Findings: len(ded), Chains: len(chains)}
	for _, f := range ded {
		if f.Confidence == shared.ConfidenceConfirmed {
			t.Confirmed++
		} else if f.Confidence == shared.ConfidencePotential {
			t.Potential++
		}
	}
	return Report{Scan: scan, Findings: ded, Chains: chains,
		Scoreboard: BuildScoreboardWithRuns(catalog, ded, runs), Totals: t}
}
