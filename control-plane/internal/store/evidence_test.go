package store

import (
	"encoding/json"
	"strings"
	"testing"

	"redteam-swarm/shared"
)

func TestUnmarshalEvidencePreservesValidFieldsOnPartialFailure(t *testing.T) {
	raw := []byte(`{"request":"GET /x HTTP/1.1","response":12345,"notes":"keep me"}`)
	got := unmarshalEvidence(raw, "f1")
	if got.Request != "GET /x HTTP/1.1" || got.Notes != "keep me" {
		t.Fatalf("valid evidence fields lost on partial error: %+v", got)
	}
	// Happy path unchanged.
	full := unmarshalEvidence([]byte(`{"request":"a","response":"b","snippet":"c","notes":"d"}`), "f2")
	if full.Request != "a" || full.Response != "b" || full.Snippet != "c" || full.Notes != "d" {
		t.Fatalf("full evidence round-trip failed: %+v", full)
	}
}

func TestLegacyInvalidConfirmedDemotionLogicMatchesValidate(t *testing.T) {
	f := shared.Finding{
		ID: "11111111-1111-4111-8111-111111111111", ScanID: "22222222-2222-4222-8222-222222222222",
		Type: "jwt-alg-none", Squad: "Identity", Confidence: shared.ConfidenceConfirmed,
		OracleResult: &OracleResultAliasPass,
	}
	if err := f.Validate(); err == nil {
		t.Fatal("expected invalid confirmed without known oracle verdict to fail Validate")
	}
}

var OracleResultAliasPass = shared.OracleResult{Oracle: "not-a-real-oracle", Verdict: "pass"}

func TestEvidenceJSONBNullSafe(t *testing.T) {
	if got := unmarshalEvidence([]byte("null"), "f3"); got != (shared.Evidence{}) {
		t.Fatalf("JSON null evidence want empty struct, got %+v", got)
	}
	// Verify round-trip of empty struct is valid JSON.
	b, err := json.Marshal(shared.Evidence{})
	if err != nil || string(b) != "{}" {
		t.Fatalf("evidence marshal: %s %v", b, err)
	}
}
func TestRedactLegacyEvidence(t *testing.T) {
	e := redactEvidence(shared.Evidence{
		Request:  "GET /?api_key=sensitive-fixture&view=1\nCookie: session=sensitive-fixture",
		Response: "HTTP 200\n\n{\"token\":\"sensitive-fixture\",\"status\":\"ok\"}",
	})
	if strings.Contains(e.Request+e.Response, "sensitive-fixture") {
		t.Fatal("credential present in returned evidence")
	}
	if !strings.Contains(e.Response, `"status":"ok"`) {
		t.Fatal("unrelated evidence was removed")
	}
}
