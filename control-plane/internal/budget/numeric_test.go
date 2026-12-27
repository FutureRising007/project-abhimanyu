package budget

import (
	"math"
	"testing"
	"time"
)

func TestAsIntNaNInfOverflowSafe(t *testing.T) {
	if n, ok := asInt(math.NaN()); ok || n != 0 {
		t.Fatalf("asInt(NaN) = %d,%v — must reject NaN", n, ok)
	}
	if n, ok := asInt(math.Inf(1)); !ok || n != maxInt {
		t.Fatalf("asInt(+Inf) = %d,%v — want saturated maxInt,true", n, ok)
	}
	if n, ok := asInt(math.Inf(-1)); ok || n != 0 {
		t.Fatalf("asInt(-Inf) = %d,%v — want 0,false", n, ok)
	}
	if n, ok := asInt(1e30); !ok || n != maxInt {
		t.Fatalf("asInt(1e30) = %d,%v — want saturated maxInt,true", n, ok)
	}
}

func TestHugeMaxSecondsDoesNotOverflowOrTripImmediately(t *testing.T) {
	m := New(Limits{MaxSeconds: 1 << 40}) // far above int64-nanosecond overflow threshold
	m.start = time.Now().Add(-time.Second)
	if ok, reason := m.Check(); !ok {
		t.Fatalf("huge MaxSeconds overflowed and tripped immediately: %s", reason)
	}
}

func TestZeroValueRegistryEnsureDoesNotPanic(t *testing.T) {
	var r Registry
	m := r.Ensure("scan-x", Limits{MaxSeconds: 10})
	if m == nil {
		t.Fatal("Ensure returned nil")
	}
}
