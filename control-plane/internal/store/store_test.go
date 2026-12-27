package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Invalid statuses must be rejected in Go before touching s.pool (s.pool is nil
// here, so any DB call would panic). This runs without Postgres.
func TestSetStatusRejectsInvalidStatusWithoutDB(t *testing.T) {
	s := &Store{} // nil pool: proves validation happens before any query
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	for _, bad := range []string{"", "running", "DONE", "attacking ", "bogus", "done'; DROP TABLE scans;--"} {
		err := s.SetStatus(ctx, "11111111-1111-4111-8111-111111111111", bad)
		if !errors.Is(err, ErrInvalidStatus) {
			t.Fatalf("SetStatus(%q) err = %v, want ErrInvalidStatus", bad, err)
		}
	}
}

func TestAllowedStatusSetMatchesSchema(t *testing.T) {
	want := []string{"created", "recon", "attacking", "synthesizing", "done", "failed"}
	if len(allowedStatuses) != len(want) {
		t.Fatalf("allowedStatuses size = %d, want %d", len(allowedStatuses), len(want))
	}
	for _, st := range want {
		if !allowedStatuses[st] {
			t.Fatalf("allowedStatuses missing %q", st)
		}
	}
}
