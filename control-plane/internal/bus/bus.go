// Package bus is the Redis glue: it dispatches jobs to the per-squad streams
// (tasks:<squad>) and tails the per-scan telemetry stream (events:scan:{id}) so
// the control plane can fan events out over WebSocket.
package bus

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"redteam-swarm/shared"
)

const (
	// subscribeBlock is finite so every XREAD also carries a server-side BLOCK and
	// a bounded socket read timeout instead of blocking forever (BLOCK 0).
	subscribeBlock = 2 * time.Second

	backoffMin = 100 * time.Millisecond
	backoffMax = 2 * time.Second
)

type Bus struct {
	rdb       *redis.Client
	done      chan struct{} // closed when Close is called, terminating active subscriptions
	closeOnce sync.Once

	// lastIDs remembers the last stream ID delivered per scan so a RE-subscribe (every WS
	// client dropped -> the hub room was destroyed -> a new client recreated it) resumes
	// from where the previous subscription left off instead of restarting at "$" and
	// permanently dropping every event published during the disconnect gap (HIGH-14).
	// Retained for the process lifetime (one short entry per scan seen — bounded, small).
	mu      sync.Mutex
	lastIDs map[string]string
}

// maxTrackedScans caps lastIDs growth: once this many scans have been seen in a process,
// a brand-new scan simply starts at "$" (no resume) rather than growing the map without end.
const maxTrackedScans = 8192

func Open(url string) (*Bus, error) {
	opt, err := redis.ParseURL(url)
	if err != nil {
		return nil, fmt.Errorf("bus: parse %q: %w", url, err)
	}
	return &Bus{rdb: redis.NewClient(opt), done: make(chan struct{}), lastIDs: map[string]string{}}, nil
}

// startCursor returns the stream ID a new subscription for scanID should resume from:
// the last ID delivered to a prior subscription, or "$" (new events only) on first subscribe.
func (b *Bus) startCursor(scanID string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if id, ok := b.lastIDs[scanID]; ok {
		return id
	}
	return "$"
}

// rememberCursor records the last delivered stream ID for scanID (monotonic — never moves a
// cursor backwards, so concurrent subscriptions of one scan can't lose each other's progress).
func (b *Bus) rememberCursor(scanID, id string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.lastIDs == nil {
		b.lastIDs = map[string]string{}
	}
	if _, known := b.lastIDs[scanID]; !known && len(b.lastIDs) >= maxTrackedScans {
		return // map full and this is a new scan — don't grow unbounded
	}
	if cur, ok := b.lastIDs[scanID]; !ok || streamIDLess(cur, id) {
		b.lastIDs[scanID] = id
	}
}

func (b *Bus) Ping(ctx context.Context) error {
	if b == nil || b.rdb == nil {
		return errors.New("bus: redis client not configured")
	}
	return b.rdb.Ping(ctx).Err()
}

// Close releases the shared Redis client and signals active subscriptions to stop.
// For graceful shutdown, cancel subscription contexts first and then call Close
// (main's graceful shutdown cancels hub rooms before closing the bus).
func (b *Bus) Close() error {
	if b == nil {
		return nil
	}
	b.closeOnce.Do(func() {
		if b.done != nil {
			close(b.done)
		}
	})
	if b.rdb == nil {
		return nil
	}
	return b.rdb.Close()
}

// Dispatch pushes a job onto the squad's task stream. Returns the stream it used.
func (b *Bus) Dispatch(ctx context.Context, squad string, job shared.Job) (string, error) {
	stream, ok := shared.JobStreams[squad]
	if !ok {
		return "", fmt.Errorf("bus: no task stream for squad %q", squad)
	}
	if b == nil || b.rdb == nil {
		return stream, errors.New("bus: redis client not configured")
	}
	payload, err := json.Marshal(job)
	if err != nil {
		return stream, fmt.Errorf("bus: marshal job: %w", err)
	}
	// MaxLen+Approx caps each task stream (~10k entries) so repeated /dispatch calls or a
	// forged XADD flood cannot grow Redis RAM / AOF unboundedly (CRIT-02).
	return stream, b.rdb.XAdd(ctx, &redis.XAddArgs{
		Stream: stream,
		MaxLen: 10_000,
		Approx: true,
		Values: map[string]any{"job": payload},
	}).Err()
}

// Subscribe tails events:scan:{id} and delivers decoded events on the returned channel
// until cancel() is called, ctx ends, or the Bus is closed. The first subscription for a
// scan starts at "now" ("$"); a later re-subscription resumes from the last ID already
// delivered, so events published while no client was connected are not lost (HIGH-14).
//
// Blocking XREADs run on a small dedicated Redis client (an unmutated copy of the
// shared client's options) so they never starve the shared pool used by Dispatch,
// and cancelling ctx closes that dedicated client's sockets immediately — aborting
// an in-flight XREAD in milliseconds even if Redis never replies. Block is also
// finite as a backstop, and non-Nil errors retry with capped exponential backoff
// (100ms -> 2s) so WRONGTYPE/NOPERM/network errors never cause a hot spin loop.
func (b *Bus) Subscribe(ctx context.Context, scanID string) (<-chan shared.Event, func()) {
	// WS path: resume from the prior subscription's cursor on reconnect, and keep that
	// cursor updated as we deliver.
	return b.subscribe(ctx, scanID, b.startCursor(scanID), true)
}

// SubscribeFrom tails events:scan:{id} starting at an explicit stream ID (e.g. "$" for only
// new events). Unlike Subscribe it does NOT share or update the per-scan resume cursor, so an
// always-on budget consumer can read the same stream independently of the WS fan-out
// (HIGH-05 Part C). Same dedicated-client / cancel / backoff behavior as Subscribe.
func (b *Bus) SubscribeFrom(ctx context.Context, scanID, startID string) (<-chan shared.Event, func()) {
	if startID == "" {
		startID = "$"
	}
	return b.subscribe(ctx, scanID, startID, false)
}

// PublishEvent appends one telemetry event to events:scan:{id}, bounded like the task streams.
// Used by the control plane to emit its own durable status events (e.g. budget breaker tripped)
// so headless runs and the WS ticker both see them.
func (b *Bus) PublishEvent(ctx context.Context, scanID string, ev shared.Event) error {
	if b == nil || b.rdb == nil {
		return errors.New("bus: redis client not configured")
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("bus: marshal event: %w", err)
	}
	return b.rdb.XAdd(ctx, &redis.XAddArgs{
		Stream: shared.EventStream(scanID),
		MaxLen: 10_000,
		Approx: true,
		Values: map[string]any{"event": string(raw)},
	}).Err()
}

func (b *Bus) subscribe(ctx context.Context, scanID, startID string, remember bool) (<-chan shared.Event, func()) {
	out := make(chan shared.Event, 64)
	ctx, cancel := context.WithCancel(ctx)
	if b == nil || b.rdb == nil {
		close(out)
		return out, cancel
	}

	opt := *b.rdb.Options() // value copy: never mutate shared b.rdb.Options()
	opt.PoolSize = 2
	opt.MaxRetries = -1 // -1 disables internal retries (0 would mean go-redis default 3)
	opt.MinRetryBackoff = -1
	opt.MaxRetryBackoff = -1
	if opt.MaintNotificationsConfig != nil {
		// Avoid registering global maintenance push handlers per subscription client.
		cfg := *opt.MaintNotificationsConfig
		cfg.Mode = "disabled"
		opt.MaintNotificationsConfig = &cfg
	}
	subRdb := redis.NewClient(&opt)

	// Closing subRdb on ctx cancellation interrupts any in-flight socket read at once.
	var closeOnce sync.Once
	closeSub := func() { closeOnce.Do(func() { _ = subRdb.Close() }) }
	stopAfter := context.AfterFunc(ctx, closeSub)
	if b.done != nil {
		done := b.done
		go func() {
			select {
			case <-done:
				cancel()
			case <-ctx.Done():
			}
		}()
	}

	stream := shared.EventStream(scanID)
	go func() {
		defer close(out)
		defer closeSub()
		defer stopAfter()
		defer cancel() // also stops the bus-close watcher goroutine

		lastID := startID
		backoff := backoffMin
		failures := 0
		for {
			if ctx.Err() != nil {
				return
			}
			res, err := subRdb.XRead(ctx, &redis.XReadArgs{
				Streams: []string{stream, lastID},
				Block:   subscribeBlock,
				Count:   64,
			}).Result()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				switch {
				case errors.Is(err, redis.ErrClosed) || errors.Is(err, context.Canceled):
					return
				case errors.Is(err, redis.Nil):
					// Normal empty BLOCK timeout (server returned nil array).
					backoff = backoffMin
					failures = 0
					continue
				default:
					failures++
					if failures == 1 || failures%10 == 0 {
						log.Printf("bus: XREAD %s failed (failure #%d), retrying in %s: %v", stream, failures, backoff, err)
					}
					timer := time.NewTimer(backoff)
					select {
					case <-ctx.Done():
						timer.Stop()
						return
					case <-timer.C:
					}
					backoff *= 2
					if backoff > backoffMax {
						backoff = backoffMax
					}
					continue
				}
			}
			backoff = backoffMin
			failures = 0
			for _, s := range res {
				for _, m := range s.Messages {
					lastID = m.ID // always advance cursor so a bad entry cannot wedge redelivery
					if remember {
						b.rememberCursor(scanID, m.ID) // persist for WS resume across reconnects
					}
					val, ok := m.Values["event"]
					if !ok {
						log.Printf("bus: skipping entry %s on %s: missing \"event\" field", m.ID, stream)
						continue
					}
					raw, ok := val.(string)
					if !ok {
						log.Printf("bus: skipping entry %s on %s: \"event\" field has type %T, want string", m.ID, stream, val)
						continue
					}
					var ev shared.Event
					if err := json.Unmarshal([]byte(raw), &ev); err != nil {
						log.Printf("bus: skipping entry %s on %s: malformed event JSON: %v", m.ID, stream, err)
						continue
					}
					if !validStreamEvent(&ev, raw) {
						log.Printf("bus: skipping entry %s on %s: event fails schema invariants (kind/ts/actor/data)", m.ID, stream)
						continue
					}
					select {
					case out <- ev:
					case <-ctx.Done():
						return
					}
				}
			}
		}
	}()
	return out, cancel
}

// streamIDLess reports whether Redis stream ID a sorts before b. IDs are "<ms>-<seq>";
// both parts compare numerically. A malformed/empty id sorts lowest so a real id replaces it.
func streamIDLess(a, b string) bool {
	ams, aseq := splitStreamID(a)
	bms, bseq := splitStreamID(b)
	if ams != bms {
		return ams < bms
	}
	return aseq < bseq
}

func splitStreamID(id string) (ms, seq uint64) {
	dash := strings.IndexByte(id, '-')
	if dash < 0 {
		ms, _ = strconv.ParseUint(id, 10, 64)
		return ms, 0
	}
	ms, _ = strconv.ParseUint(id[:dash], 10, 64)
	seq, _ = strconv.ParseUint(id[dash+1:], 10, 64)
	return ms, seq
}

// validStreamEvent enforces the event.schema.json essentials before fan-out to browser
// WebSocket clients. Go's json.Unmarshal("null", &struct) is a no-op that yields a zero
// Event (ts:"", kind:"") — never forward those or non-object/string data to clients.
func validStreamEvent(ev *shared.Event, raw string) bool {
	if ev == nil || raw == "null" || ev.TS == "" || ev.Actor == "" {
		return false
	}
	switch ev.Kind {
	case shared.EventThought, shared.EventProbe, shared.EventFinding, shared.EventStatus, shared.EventError:
	default:
		return false
	}
	switch ev.Data.(type) {
	case map[string]any, string:
		return true
	default:
		return false
	}
}
