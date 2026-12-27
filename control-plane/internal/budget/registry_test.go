package budget

import (
	"testing"

	"redteam-swarm/shared"
)

func TestRegistryObserveTripsOnRequests(t *testing.T) {
	reg := NewRegistry()
	reg.Ensure("s", Limits{MaxRequests: 2})
	probe := func() (bool, string) {
		return reg.Observe(shared.Event{ScanID: "s", Kind: "probe", Data: map[string]any{"tool": "x"}})
	}
	probe()
	if ok, _ := probe(); !ok {
		t.Fatal("2/2 probes should still pass")
	}
	if ok, _ := probe(); ok {
		t.Fatal("3/2 probes should trip")
	}
	m, _ := reg.Get("s")
	if !m.Tripped() {
		t.Fatal("meter should be latched tripped")
	}
}

func TestRegistryObserveUnknownScanIsNoop(t *testing.T) {
	reg := NewRegistry()
	if ok, _ := reg.Observe(shared.Event{ScanID: "nope", Kind: "probe"}); !ok {
		t.Fatal("unknown scan must be a no-op pass")
	}
}

func TestRegistryObserveTokens(t *testing.T) {
	reg := NewRegistry()
	reg.Ensure("s", Limits{MaxTokens: 10})
	// JSON numbers arrive as float64 through the event's `any` data.
	if ok, _ := reg.Observe(shared.Event{ScanID: "s", Kind: "status",
		Data: map[string]any{"tokens": float64(15)}}); ok {
		t.Fatal("15/10 tokens should trip")
	}
}

func TestRegistryEnsureIdempotentAndForget(t *testing.T) {
	reg := NewRegistry()
	m1 := reg.Ensure("s", Limits{MaxRequests: 1})
	m2 := reg.Ensure("s", Limits{MaxRequests: 999}) // must not replace/weaken
	if m1 != m2 {
		t.Fatal("Ensure should return the same meter for a scan")
	}
	reg.Forget("s")
	if _, ok := reg.Get("s"); ok {
		t.Fatal("forgotten meter should be gone")
	}
}

func TestAggregateJobs(t *testing.T) {
	jobs := []shared.Job{
		{Budget: shared.Budget{MaxTokens: 100, MaxRequests: 10, MaxSeconds: 60}},
		{Budget: shared.Budget{MaxTokens: 50, MaxRequests: 5, MaxSeconds: 120}},
		{Budget: shared.Budget{MaxRequests: 0, MaxSeconds: 30}}, // zero request cap ignored
	}
	agg := AggregateJobs(jobs)
	// tokens/requests sum (total consumption), seconds takes the max (wall-clock).
	if agg.MaxTokens != 150 || agg.MaxRequests != 15 || agg.MaxSeconds != 120 {
		t.Fatalf("aggregate wrong: %+v", agg)
	}
}
