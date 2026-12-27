package budget

import (
	"sync"

	"redteam-swarm/shared"
)

// Registry holds one Meter per scan and feeds it from the live telemetry stream, so a
// scan that blows its aggregated token/request/time budget trips a breaker the
// dispatcher then honours by refusing to hand out new work ("starve the runaway").
//
// It meters the events:scan:{id} telemetry the control-plane already tails (teed from
// the hub fan-out): a `probe` event is one attack request, and an event that reports
// token usage adds tokens. A dedicated always-on per-scan consumer is a later
// orchestration step — today a scan's meter advances whenever its stream is being
// tailed (the console is open during a run), plus the wall-clock time cap always
// applies from the moment the scan is dispatched.
type Registry struct {
	mu     sync.Mutex
	meters map[string]*Meter
}

func NewRegistry() *Registry { return &Registry{meters: map[string]*Meter{}} }

// Ensure returns the scan's meter, creating it from limits on first call. A later call
// keeps the existing meter (and its accrued state), so re-dispatching a scan never
// resets or weakens its breaker.
func (r *Registry) Ensure(scanID string, limits Limits) *Meter {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.meters == nil {
		r.meters = make(map[string]*Meter) // lazy init for zero-value Registry
	}
	m := r.meters[scanID]
	if m == nil {
		// An all-zero (unlimited) limit set must NOT be cached: because "first non-empty
		// wins", a cached {0,0,0} would make a later Ensure with real caps a no-op and leave
		// the scan permanently uncapped (e.g. /dispatch with 0 matched jobs). Hand back a
		// transient meter instead so r.meters is never poisoned (HIGH-05 Part B).
		if limits.MaxTokens <= 0 && limits.MaxRequests <= 0 && limits.MaxSeconds <= 0 {
			return New(limits)
		}
		m = New(limits)
		r.meters[scanID] = m
	}
	return m
}

// Get returns the scan's meter if one exists.
func (r *Registry) Get(scanID string) (*Meter, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	m, ok := r.meters[scanID]
	return m, ok
}

// Forget drops a scan's meter (e.g. once the scan is done) to bound memory.
func (r *Registry) Forget(scanID string) {
	r.mu.Lock()
	delete(r.meters, scanID)
	r.mu.Unlock()
}

// Observe charges one telemetry event against the meter for the event's own ScanID.
// Kept for existing callers; delegates to ObserveFor.
func (r *Registry) Observe(ev shared.Event) (ok bool, reason string) {
	return r.ObserveFor(ev.ScanID, ev)
}

// ObserveFor charges one telemetry event against the meter for scanID (the AUTHORITATIVE
// stream scan id, not a payload-controlled ev.ScanID): token usage adds tokens AND a probe
// adds its request count. It never early-returns between the two dimensions, so a probe
// event that also carried usage would be charged on both. Unknown scans are ignored.
func (r *Registry) ObserveFor(scanID string, ev shared.Event) (ok bool, reason string) {
	m, found := r.Get(scanID)
	if !found {
		return true, ""
	}
	if n := tokensOf(ev.Data); n > 0 {
		if okTok, reasonTok := m.AddTokens(n); !okTok {
			return false, reasonTok
		}
	}
	if ev.Kind == shared.EventProbe {
		return m.AddRequests(requestsOf(ev.Data))
	}
	return m.Check()
}

// requestsOf returns how many HTTP requests a probe event represents: an explicit
// data.requests count (a burst tool such as /x/race reports >1) or 1 when absent.
func requestsOf(data any) int {
	if d, ok := data.(map[string]any); ok {
		if n, ok := asInt(d["requests"]); ok && n > 0 {
			return n
		}
	}
	return 1
}

// tokensOf extracts a non-negative token count from an event's data payload if it
// carries one (data.tokens or data.usage.total_tokens); 0 otherwise. JSON numbers
// decode to float64 through the `any` event data.
func tokensOf(data any) int {
	d, ok := data.(map[string]any)
	if !ok {
		return 0
	}
	if n, ok := asInt(d["tokens"]); ok {
		return n
	}
	if u, ok := d["usage"].(map[string]any); ok {
		if n, ok := asInt(u["total_tokens"]); ok {
			return n
		}
	}
	return 0
}

func asInt(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		// NaN fails `n <= 0` (NaN comparisons are always false) and int(NaN) on amd64/arm64
		// wraps to MinInt64 — guard NaN explicitly and saturate +Inf/huge before converting.
		if n != n || n <= 0 {
			return 0, false
		}
		if n >= float64(maxInt) {
			return maxInt, true
		}
		return int(n), true
	case int64:
		if n <= 0 {
			return 0, false
		}
		if uint64(n) > uint64(maxInt) {
			return maxInt, true
		}
		return int(n), true
	case int:
		if n <= 0 {
			return 0, false
		}
		return n, true
	}
	return 0, false
}

// AggregateJobs rolls a scan's per-job budgets into one scan-wide ceiling: token and
// request caps SUM (total consumption across squads), while the time cap takes the MAX
// (wall-clock, not additive). A zero/unset cap in one dimension is ignored so it never
// pins the scan to a zero budget there.
func AggregateJobs(jobs []shared.Job) Limits {
	var agg Limits
	for _, j := range jobs {
		agg.MaxTokens = addCap(agg.MaxTokens, j.Budget.MaxTokens)
		agg.MaxRequests = addCap(agg.MaxRequests, j.Budget.MaxRequests)
		if j.Budget.MaxSeconds > agg.MaxSeconds {
			agg.MaxSeconds = j.Budget.MaxSeconds
		}
	}
	return agg
}

func addCap(a, b int) int {
	if b <= 0 {
		return a
	}
	if a > maxInt-b {
		return maxInt
	}
	return a + b
}
