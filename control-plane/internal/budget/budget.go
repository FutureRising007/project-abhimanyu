// Package budget enforces per-scan and per-job token/time/request caps with a
// circuit breaker. Once a meter trips it stays tripped, so a runaway agent is
// starved of new work instead of burning the whole budget. Pure, concurrency-safe.
package budget

import (
	"fmt"
	"sync"
	"time"
)

// Limits caps a unit of work (mirrors /shared Budget).
type Limits struct {
	MaxTokens   int `json:"max_tokens,omitempty"`
	MaxSeconds  int `json:"max_seconds,omitempty"`
	MaxRequests int `json:"max_requests,omitempty"`
}

// Meter tracks consumption against Limits and trips a breaker when exceeded.
type Meter struct {
	mu       sync.Mutex
	limits   Limits
	tokens   int
	requests int
	start    time.Time
	tripped  bool
	reason   string
	now      func() time.Time // injectable for tests
}

// maxInt saturates the counters so a bogus huge value can never overflow int
// (a wrap to negative would silently un-trip the breaker).
const maxInt = int(^uint(0) >> 1)

func New(l Limits) *Meter {
	return &Meter{limits: l, start: time.Now(), now: time.Now}
}

// AddTokens records token consumption and returns the breaker state, atomically
// (the add and the check happen under one lock, so the verdict reflects this add).
// A negative n — an agent "refunding" tokens to slip back under the cap — is ignored,
// and the counter saturates instead of overflowing.
func (m *Meter) AddTokens(n int) (ok bool, reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if n > 0 {
		if n > maxInt-m.tokens {
			m.tokens = maxInt
		} else {
			m.tokens += n
		}
	}
	return m.checkLocked()
}

// AddRequest records one request and returns the breaker state, atomically.
func (m *Meter) AddRequest() (ok bool, reason string) { return m.AddRequests(1) }

// AddRequests records n requests and returns the breaker state, atomically. A tool that
// fires a burst (e.g. /x/race making N HTTP calls from one tool invocation) charges all N
// against the request budget. Negative n is ignored; the counter saturates at maxInt
// instead of overflowing (a wrap to negative would silently un-trip the breaker).
func (m *Meter) AddRequests(n int) (ok bool, reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if n > 0 {
		if n > maxInt-m.requests {
			m.requests = maxInt
		} else {
			m.requests += n
		}
	}
	return m.checkLocked()
}

// Check reports whether work may continue. Trips (and latches) the breaker on
// the first exceeded limit.
func (m *Meter) Check() (ok bool, reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.checkLocked()
}

// checkLocked is Check's body; the caller already holds m.mu (so AddTokens/AddRequest
// can add-and-check in one critical section).
func (m *Meter) checkLocked() (ok bool, reason string) {
	if m.tripped {
		return false, m.reason
	}
	switch {
	case m.limits.MaxTokens > 0 && m.tokens > m.limits.MaxTokens:
		m.trip(fmt.Sprintf("token budget exceeded (%d/%d)", m.tokens, m.limits.MaxTokens))
	case m.limits.MaxRequests > 0 && m.requests > m.limits.MaxRequests:
		m.trip(fmt.Sprintf("request budget exceeded (%d/%d)", m.requests, m.limits.MaxRequests))
	case m.limits.MaxSeconds > 0 && m.elapsedLocked().Seconds() > float64(m.limits.MaxSeconds):
		m.trip(fmt.Sprintf("time budget exceeded (%ds)", m.limits.MaxSeconds))
	}
	if m.tripped {
		return false, m.reason
	}
	return true, ""
}

// clock returns the time source, tolerating a zero-value Meter (nil now func).
func (m *Meter) clock() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

// elapsedLocked is wall-clock since start, or 0 for a zero-value Meter (start unset)
// so Snapshot/Check never report a nonsensical ~now-since-epoch duration or panic.
func (m *Meter) elapsedLocked() time.Duration {
	if m.start.IsZero() {
		return 0
	}
	return m.clock().Sub(m.start)
}

func (m *Meter) trip(reason string) {
	m.tripped = true
	m.reason = reason
}

func (m *Meter) Tripped() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tripped
}

// Snapshot returns current consumption (for the /scans status view).
func (m *Meter) Snapshot() (tokens, requests int, elapsed time.Duration, tripped bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tokens, m.requests, m.elapsedLocked(), m.tripped
}
