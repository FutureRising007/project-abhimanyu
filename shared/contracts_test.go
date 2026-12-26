package shared

import (
	"encoding/json"
	"strings"
	"testing"
)

// Every embedded schema must be present and valid JSON.
func TestSchemasEmbedAndParse(t *testing.T) {
	for name, raw := range map[string][]byte{
		"finding":   FindingSchema,
		"job":       JobSchema,
		"event":     EventSchema,
		"constants": ConstantsJSON,
	} {
		if len(raw) == 0 {
			t.Fatalf("%s schema is empty — go:embed failed", name)
		}
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatalf("%s schema is not valid JSON: %v", name, err)
		}
	}
}

// A Finding must round-trip through JSON unchanged in its core fields.
func TestFindingRoundTrip(t *testing.T) {
	in := Finding{
		ID:         "11111111-1111-1111-1111-111111111111",
		ScanID:     "22222222-2222-2222-2222-222222222222",
		Type:       "jwt-alg-none",
		Squad:      "Identity",
		Confidence: ConfidenceConfirmed,
		Location:   Location{Host: "localhost:3000", Endpoint: "/rest/user/whoami"},
		Evidence:   Evidence{Request: "GET /rest/user/whoami", Response: "200 OK"},
		OracleResult: &OracleResult{
			Oracle: "forged-token-accept", Verdict: "pass",
		},
		OWASPRef: "API2:2023-Broken Authentication",
	}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out Finding
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out.Confidence != ConfidenceConfirmed || out.Squad != "Identity" || out.Type != "jwt-alg-none" {
		t.Fatalf("round-trip mismatch: %+v", out)
	}
}

// GUARDRAIL: the product discovers and proves — it never fixes. No schema may
// introduce a remediation-shaped field. This test fails the build if one does.
func TestFindingValidateOracleAndConfidenceRules(t *testing.T) {
	base := Finding{
		ID: "11111111-1111-1111-1111-111111111111", ScanID: "22222222-2222-2222-2222-222222222222",
		Type: "jwt-alg-none", Squad: "Identity", Confidence: ConfidencePotential,
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("valid potential finding rejected: %v", err)
	}
	conf := base
	conf.Confidence = ConfidenceConfirmed
	if err := conf.Validate(); err == nil {
		t.Fatal("confirmed with nil oracle_result must fail validation")
	}
	for _, v := range []string{"fail", "inconclusive", "PASS", ""} {
		c := conf
		c.OracleResult = &OracleResult{Oracle: "x", Verdict: v}
		if err := c.Validate(); err == nil {
			t.Fatalf("confirmed with verdict %q must fail validation", v)
		}
	}
	conf.OracleResult = &OracleResult{Oracle: "multi-session-diff", Verdict: "pass"}
	if err := conf.Validate(); err != nil {
		t.Fatalf("confirmed with passing oracle rejected: %v", err)
	}
	for _, badOracle := range []string{"totally-fake-oracle", "forged_token_accept"} {
		c := conf
		c.OracleResult = &OracleResult{Oracle: badOracle, Verdict: "pass"}
		if err := c.Validate(); err == nil {
			t.Fatalf("confirmed with non-canonical oracle %q must fail validation", badOracle)
		}
	}
	badSquad := base
	badSquad.Squad = "NotASquad"
	if err := badSquad.Validate(); err == nil {
		t.Fatal("invalid squad accepted")
	}
}

func TestFindingSchemaEncodesConfirmedOracleInvariant(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(FindingSchema, &doc); err != nil {
		t.Fatalf("parse finding schema: %v", err)
	}
	props := doc["properties"].(map[string]any)
	oracleProps := props["oracle_result"].(map[string]any)
	req, ok := oracleProps["required"].([]any)
	if !ok || len(req) != 2 {
		t.Fatalf("oracle_result should require oracle and verdict, got %v", oracleProps["required"])
	}
	allOf, ok := doc["allOf"].([]any)
	if !ok || len(allOf) == 0 {
		t.Fatal("finding schema missing allOf confirmed->pass rule")
	}
	raw, _ := json.Marshal(allOf)
	if !strings.Contains(string(raw), `"const":"pass"`) || !strings.Contains(string(raw), `"const":"confirmed"`) {
		t.Fatalf("allOf missing confirmed/pass const rule: %s", string(raw))
	}
}

func TestConstantsMatchGoMirrors(t *testing.T) {
	var c struct {
		Squads      []string `json:"squads"`
		EventKinds  []string `json:"event_kinds"`
		OracleIDs   []string `json:"oracle_ids"`
		Streams     struct {
			JobStreams          map[string]string `json:"job_streams"`
			EventStreamTemplate string            `json:"event_stream_template"`
		} `json:"streams"`
	}
	if err := json.Unmarshal(ConstantsJSON, &c); err != nil {
		t.Fatalf("parse constants.json: %v", err)
	}
	if len(c.Squads) != len(Squads) {
		t.Fatalf("Squads length mismatch: %v vs %v", Squads, c.Squads)
	}
	for i, s := range c.Squads {
		if Squads[i] != s {
			t.Fatalf("Squads[%d] = %q, constants has %q", i, Squads[i], s)
		}
	}
	for squad, stream := range c.Streams.JobStreams {
		if JobStreams[squad] != stream {
			t.Fatalf("JobStreams[%q] = %q, constants has %q", squad, JobStreams[squad], stream)
		}
	}
	wantEvStream := strings.ReplaceAll(c.Streams.EventStreamTemplate, "{scan_id}", "abc-123")
	if EventStream("abc-123") != wantEvStream {
		t.Fatalf("EventStream mismatch: %q vs %q", EventStream("abc-123"), wantEvStream)
	}
	// finding.schema.json conditional oracle enum must equal constants.json oracle_ids.
	var doc map[string]any
	if err := json.Unmarshal(FindingSchema, &doc); err != nil {
		t.Fatalf("parse finding schema: %v", err)
	}
	allOf := doc["allOf"].([]any)
	condThen := allOf[0].(map[string]any)["then"].(map[string]any)
	oProps := condThen["properties"].(map[string]any)["oracle_result"].(map[string]any)["properties"].(map[string]any)
	enumAny := oProps["oracle"].(map[string]any)["enum"].([]any)
	enumSet := map[string]bool{}
	for _, v := range enumAny {
		enumSet[v.(string)] = true
	}
	if len(enumSet) != len(c.OracleIDs) {
		t.Fatalf("schema oracle enum size %d != constants oracle_ids size %d", len(enumSet), len(c.OracleIDs))
	}
	for _, id := range c.OracleIDs {
		if !enumSet[id] {
			t.Fatalf("constants oracle_id %q missing from schema enum", id)
		}
		f := Finding{
			ID: "11111111-1111-4111-8111-111111111111", ScanID: "22222222-2222-4222-8222-222222222222",
			Type: "t", Squad: "Identity", Confidence: ConfidenceConfirmed,
			OracleResult: &OracleResult{Oracle: id, Verdict: "pass"},
		}
		if err := f.Validate(); err != nil {
			t.Fatalf("canonical oracle %q rejected on confirmed Finding: %v", id, err)
		}
	}
}

func TestNoRemediationFields(t *testing.T) {
	banned := []string{"\"fix\"", "\"patch\"", "\"remediation\"", "\"remediate\"", "\"autopatch\"", "\"auto_patch\""}
	for name, raw := range map[string][]byte{"finding": FindingSchema, "job": JobSchema, "event": EventSchema} {
		low := strings.ToLower(string(raw))
		for _, b := range banned {
			if strings.Contains(low, b) {
				t.Fatalf("%s schema contains banned remediation field %s — discovery & proof only", name, b)
			}
		}
	}
}
