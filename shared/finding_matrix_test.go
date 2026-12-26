package shared

import (
	"encoding/json"
	"testing"
)

// TestFindingValidateMatrixParity enforces the Go half of the cross-language contract
// matrix (MED-04, LOW-05 #7): Finding.Validate() accepts/rejects the same oracle/shape
// cases as Pydantic (test_contract_matrix.py) and finding.schema.json.
func TestFindingValidateMatrixParity(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want bool
	}{
		{"confirmed+pass valid",
			`{"id":"1","scan_id":"s","type":"t","squad":"WebExploit","confidence":"confirmed","location":{"endpoint":"/x"},"evidence":{"request":"GET /x","response":"200"},"oracle_result":{"oracle":"auth-success","verdict":"pass"}}`, true},
		{"confirmed last canonical oracle id",
			`{"id":"1","scan_id":"s","type":"t","squad":"WebExploit","confidence":"confirmed","location":{},"evidence":{},"oracle_result":{"oracle":"version-match","verdict":"pass"}}`, true},
		{"confirmed missing oracle_result",
			`{"id":"1","scan_id":"s","type":"t","squad":"WebExploit","confidence":"confirmed","location":{},"evidence":{}}`, false},
		{"confirmed oracle_result null",
			`{"id":"1","scan_id":"s","type":"t","squad":"WebExploit","confidence":"confirmed","location":{},"evidence":{},"oracle_result":null}`, false},
		{"confirmed verdict null",
			`{"id":"1","scan_id":"s","type":"t","squad":"WebExploit","confidence":"confirmed","location":{},"evidence":{},"oracle_result":{"oracle":"auth-success","verdict":null}}`, false},
		{"confirmed missing oracle name",
			`{"id":"1","scan_id":"s","type":"t","squad":"WebExploit","confidence":"confirmed","location":{},"evidence":{},"oracle_result":{"verdict":"pass"}}`, false},
		{"confirmed verdict fail",
			`{"id":"1","scan_id":"s","type":"t","squad":"WebExploit","confidence":"confirmed","location":{},"evidence":{},"oracle_result":{"oracle":"auth-success","verdict":"fail"}}`, false},
		{"confirmed verdict inconclusive",
			`{"id":"1","scan_id":"s","type":"t","squad":"WebExploit","confidence":"confirmed","location":{},"evidence":{},"oracle_result":{"oracle":"auth-success","verdict":"inconclusive"}}`, false},
		{"confirmed unknown oracle",
			`{"id":"1","scan_id":"s","type":"t","squad":"WebExploit","confidence":"confirmed","location":{},"evidence":{},"oracle_result":{"oracle":"totally-fake-oracle","verdict":"pass"}}`, false},
		{"confirmed stale underscore oracle",
			`{"id":"1","scan_id":"s","type":"t","squad":"WebExploit","confidence":"confirmed","location":{},"evidence":{},"oracle_result":{"oracle":"forged_token_accept","verdict":"pass"}}`, false},
		{"confirmed bad squad",
			`{"id":"1","scan_id":"s","type":"t","squad":"Nope","confidence":"confirmed","location":{},"evidence":{},"oracle_result":{"oracle":"auth-success","verdict":"pass"}}`, false},
		{"empty id", `{"id":"","scan_id":"s","type":"t","squad":"WebExploit","confidence":"potential","location":{},"evidence":{}}`, false},
		{"empty scan_id", `{"id":"1","scan_id":"","type":"t","squad":"WebExploit","confidence":"potential","location":{},"evidence":{}}`, false},
		{"empty type", `{"id":"1","scan_id":"s","type":"","squad":"WebExploit","confidence":"potential","location":{},"evidence":{}}`, false},
		{"potential without oracle_result",
			`{"id":"1","scan_id":"s","type":"t","squad":"WebExploit","confidence":"potential","location":{},"evidence":{}}`, true},
		{"potential with inconclusive oracle",
			`{"id":"1","scan_id":"s","type":"t","squad":"WebExploit","confidence":"potential","location":{},"evidence":{},"oracle_result":{"oracle":"auth-success","verdict":"inconclusive"}}`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var f Finding
			if err := json.Unmarshal([]byte(tc.in), &f); err != nil {
				t.Fatalf("unmarshal failed: %v", err)
			}
			err := f.Validate()
			if (err == nil) != tc.want {
				t.Fatalf("Finding.Validate() error=%v, want ok=%v", err, tc.want)
			}
			// Accepted Finding values must marshal to JSON that includes location & evidence
			// (both required by finding.schema.json even when empty structs).
			if err == nil {
				b, merr := json.Marshal(f)
				if merr != nil {
					t.Fatalf("marshal failed: %v", merr)
				}
				var m map[string]any
				_ = json.Unmarshal(b, &m)
				if _, ok := m["location"]; !ok {
					t.Fatalf("marshaled Finding missing required 'location': %s", b)
				}
				if _, ok := m["evidence"]; !ok {
					t.Fatalf("marshaled Finding missing required 'evidence': %s", b)
				}
			}
		})
	}
}
