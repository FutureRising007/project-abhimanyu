// Package shared holds the Go-side mirror of the language-neutral JSON contracts
// in this directory. The JSON Schemas (finding/job/event) remain canonical and are
// embedded here so a contract test can validate these structs against them.
//
// Discovery & proof only: there is deliberately no Fix/Remediation field.
package shared

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
)

var (
	oracleIDsOnce sync.Once
	oracleIDSet   map[string]bool
)

// knownOracleIDs returns the set of canonical oracle ids from embedded constants.json.
func knownOracleIDs() map[string]bool {
	oracleIDsOnce.Do(func() {
		oracleIDSet = map[string]bool{}
		var c struct {
			OracleIDs []string `json:"oracle_ids"`
		}
		if err := json.Unmarshal(ConstantsJSON, &c); err == nil {
			for _, id := range c.OracleIDs {
				oracleIDSet[id] = true
			}
		}
	})
	return oracleIDSet
}

//go:embed finding.schema.json
var FindingSchema []byte

//go:embed job.schema.json
var JobSchema []byte

//go:embed event.schema.json
var EventSchema []byte

//go:embed constants.json
var ConstantsJSON []byte

// Confidence labels.
const (
	ConfidenceConfirmed = "confirmed"
	ConfidencePotential = "potential"
)

// Event kinds.
const (
	EventThought = "thought"
	EventProbe   = "probe"
	EventFinding = "finding"
	EventStatus  = "status"
	EventError   = "error"
)

// Squads.
var Squads = []string{"Recon", "WebExploit", "Identity", "SaaSLogic", "AIGauntlet", "SupplyChain", "Synthesis", "Exposure"}

// JobStreams maps a squad to its Redis job stream name.
var JobStreams = map[string]string{
	"Recon":       "tasks:recon",
	"WebExploit":  "tasks:webexploit",
	"Identity":    "tasks:identity",
	"SaaSLogic":   "tasks:saas_logic",
	"AIGauntlet":  "tasks:ai_redteam",
	"SupplyChain": "tasks:supply_chain",
	"Exposure":    "tasks:exposure",
}

// EventStream returns the telemetry stream name for a scan.
func EventStream(scanID string) string { return "events:scan:" + scanID }

// Location is where a finding lives.
type Location struct {
	Host     string `json:"host,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
}

// Evidence is the proof attached to a finding.
type Evidence struct {
	Request  string `json:"request,omitempty"`
	Response string `json:"response,omitempty"`
	Snippet  string `json:"snippet,omitempty"`
	Notes    string `json:"notes,omitempty"`
}

// OracleResult is the verdict from the non-LLM verification oracle.
type OracleResult struct {
	Oracle  string `json:"oracle"`
	Verdict string `json:"verdict"` // pass | fail | inconclusive
	Detail  string `json:"detail,omitempty"`
}

// Finding is the report unit (matches finding.schema.json / the findings table).
type Finding struct {
	ID           string        `json:"id"`
	ScanID       string        `json:"scan_id"`
	Type         string        `json:"type"`
	Squad        string        `json:"squad"`
	Confidence   string        `json:"confidence"`
	Location     Location      `json:"location"`
	Evidence     Evidence      `json:"evidence"`
	OracleResult *OracleResult `json:"oracle_result,omitempty"`
	// ChainID is the UUID of this finding's Finding graph node (nodes.id), anchoring its kill-chain.
	ChainID      string        `json:"chain_id,omitempty"`
	OWASPRef     string        `json:"owasp_ref,omitempty"`
	CreatedAt    string        `json:"created_at,omitempty"`
}

// Validate enforces the Finding invariants from finding.schema.json, including
// ground rule #2: a `confirmed` finding must carry a passing non-LLM oracle result.
// Callers constructing Findings in Go should check Validate() before persisting or
// publishing them (Postgres also enforces this via CHECK constraint).
func (f Finding) Validate() error {
	if strings.TrimSpace(f.ID) == "" || strings.TrimSpace(f.ScanID) == "" || strings.TrimSpace(f.Type) == "" {
		return fmt.Errorf("finding id, scan_id and type must be non-empty")
	}
	squadOK := false
	for _, s := range Squads {
		if f.Squad == s {
			squadOK = true
			break
		}
	}
	if !squadOK {
		return fmt.Errorf("invalid finding squad %q", f.Squad)
	}
	if f.Confidence != ConfidenceConfirmed && f.Confidence != ConfidencePotential {
		return fmt.Errorf("invalid confidence %q", f.Confidence)
	}
	if f.OracleResult != nil {
		if strings.TrimSpace(f.OracleResult.Oracle) == "" {
			return fmt.Errorf("oracle_result.oracle must be non-empty when oracle_result is set")
		}
		switch f.OracleResult.Verdict {
		case "pass", "fail", "inconclusive":
		default:
			return fmt.Errorf("invalid oracle_result.verdict %q", f.OracleResult.Verdict)
		}
	}
	if f.Confidence == ConfidenceConfirmed {
		if f.OracleResult == nil || f.OracleResult.Verdict != "pass" {
			return fmt.Errorf("a 'confirmed' finding requires oracle_result.verdict == 'pass'")
		}
		if !knownOracleIDs()[f.OracleResult.Oracle] {
			return fmt.Errorf("unknown oracle id %q for a 'confirmed' finding", f.OracleResult.Oracle)
		}
	}
	return nil
}

// Surface is the matched attack surface carried in a Job.
type Surface struct {
	Kind  string   `json:"kind"`
	Value string   `json:"value,omitempty"`
	Tags  []string `json:"tags,omitempty"`
}

// Budget caps a job (enforced by the control-plane circuit breakers).
type Budget struct {
	MaxTokens   int `json:"max_tokens,omitempty"`
	MaxSeconds  int `json:"max_seconds,omitempty"`
	MaxRequests int `json:"max_requests,omitempty"`
}

// Job is a unit of work dispatched to a Python agent.
type Job struct {
	ScanID       string  `json:"scan_id"`
	NodeID       string  `json:"node_id"`
	Surface      Surface `json:"surface"`
	PlaybookHint string  `json:"playbook_hint,omitempty"`
	Budget       Budget  `json:"budget,omitempty"`
}

// Event is live telemetry.
type Event struct {
	TS     string `json:"ts"`
	Actor  string `json:"actor"`
	Kind   string `json:"kind"`
	ScanID string `json:"scan_id,omitempty"`
	Data   any    `json:"data"`
}
