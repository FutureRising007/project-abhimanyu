package bus

import (
	"encoding/json"
	"testing"

	"redteam-swarm/shared"
)

func TestValidStreamEvent(t *testing.T) {
	valid := []string{
		`{"ts":"2026-12-25T04:00:00Z","actor":"agent:X","kind":"probe","data":{"tool":"ping"}}`,
		`{"ts":"2026-12-25T04:00:00Z","actor":"agent:X","kind":"thought","data":"thinking"}`,
	}
	for _, raw := range valid {
		var ev shared.Event
		if err := json.Unmarshal([]byte(raw), &ev); err != nil || !validStreamEvent(&ev, raw) {
			t.Fatalf("valid event rejected: %s (%v)", raw, err)
		}
	}
	invalid := []string{
		`null`,
		`{}`,
		`{"ts":"2026-12-25T04:00:00Z","actor":"a","kind":"bogus","data":{}}`,
		`{"ts":"","actor":"a","kind":"probe","data":{}}`,
		`{"ts":"2026-12-25T04:00:00Z","actor":"","kind":"probe","data":{}}`,
		`{"ts":"2026-12-25T04:00:00Z","actor":"a","kind":"probe","data":null}`,
		`{"ts":"2026-12-25T04:00:00Z","actor":"a","kind":"probe","data":123}`,
		`{"ts":"2026-12-25T04:00:00Z","actor":"a","kind":"probe","data":[1,2]}`,
	}
	for _, raw := range invalid {
		var ev shared.Event
		err := json.Unmarshal([]byte(raw), &ev)
		if err == nil && validStreamEvent(&ev, raw) {
			t.Fatalf("invalid event accepted: %s", raw)
		}
	}
}
