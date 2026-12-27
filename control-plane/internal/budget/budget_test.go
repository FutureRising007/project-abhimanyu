package budget

import (
	"sync"
	"testing"
	"time"
)

func TestTokenBudgetTrips(t *testing.T) {
	m := New(Limits{MaxTokens: 100})
	if ok, _ := m.AddTokens(50); !ok {
		t.Fatal("50/100 should pass")
	}
	ok, reason := m.AddTokens(60) // 110 > 100
	if ok || reason == "" {
		t.Fatalf("should trip on 110/100, got ok=%v", ok)
	}
	// Latches: further checks stay tripped even with no new consumption.
	if ok, _ := m.Check(); ok {
		t.Fatal("breaker must latch")
	}
}

func TestRequestBudgetTrips(t *testing.T) {
	m := New(Limits{MaxRequests: 2})
	m.AddRequest()
	if ok, _ := m.AddRequest(); !ok {
		t.Fatal("2/2 should still pass")
	}
	if ok, _ := m.AddRequest(); ok {
		t.Fatal("3/2 should trip")
	}
}

func TestTimeBudgetTrips(t *testing.T) {
	m := New(Limits{MaxSeconds: 10})
	now := m.start
	m.now = func() time.Time { return now }
	if ok, _ := m.Check(); !ok {
		t.Fatal("0s should pass")
	}
	now = now.Add(11 * time.Second)
	if ok, _ := m.Check(); ok {
		t.Fatal("11s/10s should trip")
	}
}

func TestNoLimitsNeverTrips(t *testing.T) {
	m := New(Limits{})
	m.AddTokens(1_000_000)
	m.AddRequest()
	if m.Tripped() {
		t.Fatal("zero limits mean unbounded")
	}
}

func TestNegativeTokensIgnored(t *testing.T) {
	m := New(Limits{MaxTokens: 100})
	m.AddTokens(80)
	m.AddTokens(-50) // a "refund" must not lower usage back under the cap (evasion)
	if tok, _, _, _ := m.Snapshot(); tok != 80 {
		t.Fatalf("negative tokens changed the counter: %d", tok)
	}
	if ok, _ := m.AddTokens(21); ok { // 101 > 100
		t.Fatal("should trip at 101/100 despite the refund attempt")
	}
}

func TestTokenCounterSaturatesNoOverflow(t *testing.T) {
	m := New(Limits{MaxTokens: 100})
	m.AddTokens(maxInt)
	m.AddTokens(1000) // must saturate, never wrap negative (which would un-trip the breaker)
	tok, _, _, tripped := m.Snapshot()
	if tok != maxInt || !tripped {
		t.Fatalf("expected saturated+tripped, got tokens=%d tripped=%v", tok, tripped)
	}
}

func TestZeroValueMeterSafe(t *testing.T) {
	var m Meter // no New(): now is nil, start is the zero time
	tok, req, elapsed, tripped := m.Snapshot()
	if tok != 0 || req != 0 || elapsed != 0 || tripped {
		t.Fatalf("zero-value snapshot wrong: %d %d %v %v", tok, req, elapsed, tripped)
	}
	if ok, _ := m.Check(); !ok {
		t.Fatal("zero-value meter has no limits -> should pass, not panic")
	}
}

func TestConcurrentMeterNoRace(t *testing.T) {
	m := New(Limits{MaxRequests: 1000, MaxTokens: 1000})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				m.AddTokens(1)
				m.AddRequest()
				m.Check()
				m.Snapshot()
			}
		}()
	}
	wg.Wait()
	if !m.Tripped() {
		t.Fatal("8*500 adds must have tripped the 1000 caps")
	}
}
