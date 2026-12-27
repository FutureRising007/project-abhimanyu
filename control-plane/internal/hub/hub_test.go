package hub

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"redteam-swarm/shared"
)

// ---- fake subscription source ---- //

type subHandle struct {
	scanID     string
	ctx        context.Context
	ch         chan shared.Event
	cancels    atomic.Int32
	cancelled  chan struct{}
	cancelOnce sync.Once
}

type fakeBroker struct {
	mu   sync.Mutex
	subs []*subHandle
}

func (b *fakeBroker) subscribe(ctx context.Context, scanID string) (<-chan shared.Event, func()) {
	h := &subHandle{
		scanID:    scanID,
		ctx:       ctx,
		ch:        make(chan shared.Event, 256),
		cancelled: make(chan struct{}),
	}
	b.mu.Lock()
	b.subs = append(b.subs, h)
	b.mu.Unlock()
	return h.ch, func() {
		h.cancels.Add(1)
		h.cancelOnce.Do(func() { close(h.cancelled) })
	}
}

func (b *fakeBroker) list() []*subHandle {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]*subHandle, len(b.subs))
	copy(out, b.subs)
	return out
}

func (b *fakeBroker) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.subs)
}

// ---- helpers ---- //

func newTestHubServer(t *testing.T, h *Hub) *httptest.Server {
	t.Helper()
	t.Setenv("CORS_ALLOW_ORIGIN", "")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ws/{id}", func(w http.ResponseWriter, r *http.Request) {
		h.ServeWS(w, r, r.PathValue("id"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(func() {
		h.Close()
		srv.Close()
	})
	return srv
}

func wsURL(srv *httptest.Server, path string) string {
	return "ws" + strings.TrimPrefix(srv.URL, "http") + path
}

func dialWS(t *testing.T, url string, hdr http.Header) *websocket.Conn {
	t.Helper()
	d := &websocket.Dialer{HandshakeTimeout: 2 * time.Second}
	c, resp, err := d.Dial(url, hdr)
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		t.Fatalf("dial %s: %v", url, err)
	}
	return c
}

func roomClientCount(h *Hub, scanID string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	rm := h.rooms[scanID]
	if rm == nil {
		return 0
	}
	return len(rm.clients)
}

func roomCount(h *Hub) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.rooms)
}

func getRoom(h *Hub, scanID string) *room {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.rooms[scanID]
}

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !cond() {
		t.Fatalf("timed out after %s waiting for: %s", timeout, what)
	}
}

func readEvent(t *testing.T, c *websocket.Conn, timeout time.Duration) shared.Event {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	_, raw, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("ws read: %v", err)
	}
	var ev shared.Event
	if err := json.Unmarshal(raw, &ev); err != nil {
		t.Fatalf("unmarshal ws event %s: %v", raw, err)
	}
	return ev
}

// ---- tests ---- //

func TestHubFanOutAndDisconnectCleanup(t *testing.T) {
	broker := &fakeBroker{}
	h := newWithSubscriber(broker.subscribe)
	srv := newTestHubServer(t, h)

	c1 := dialWS(t, wsURL(srv, "/ws/scan-1"), nil)
	waitFor(t, 2*time.Second, "first subscription", func() bool { return broker.count() == 1 })

	c2 := dialWS(t, wsURL(srv, "/ws/scan-1"), nil)
	waitFor(t, 2*time.Second, "two clients in room", func() bool { return roomClientCount(h, "scan-1") == 2 })
	if broker.count() != 1 {
		t.Fatalf("want exactly 1 subscription per scan, got %d", broker.count())
	}

	sub := broker.list()[0]
	sub.ch <- shared.Event{
		TS:     time.Now().UTC().Format(time.RFC3339),
		Actor:  "agent-7",
		Kind:   shared.EventProbe,
		ScanID: "scan-1",
		Data:   map[string]any{"url": "/rest/basket/1"},
	}

	for _, c := range []*websocket.Conn{c1, c2} {
		got := readEvent(t, c, 2*time.Second)
		if got.Actor != "agent-7" || got.Kind != shared.EventProbe || got.ScanID != "scan-1" {
			t.Fatalf("unexpected event fields: %+v", got)
		}
		m, ok := got.Data.(map[string]any)
		if !ok || m["url"] != "/rest/basket/1" {
			t.Fatalf("unexpected event data: %#v", got.Data)
		}
	}

	// Disconnect one client: room + subscription must stay alive for the other.
	_ = c2.Close()
	waitFor(t, 2*time.Second, "second client removed", func() bool { return roomClientCount(h, "scan-1") == 1 })
	if sub.cancels.Load() != 0 {
		t.Fatalf("subscription cancelled while a client is still connected (%d calls)", sub.cancels.Load())
	}

	// Last client leaves -> room torn down, subscription cancel + room ctx cancelled.
	_ = c1.Close()
	waitFor(t, 2*time.Second, "room removed", func() bool { return roomCount(h) == 0 })
	waitFor(t, 2*time.Second, "subscription cancelled once", func() bool { return sub.cancels.Load() == 1 })
	select {
	case <-sub.cancelled:
	case <-time.After(time.Second):
		t.Fatal("cancel func returned by subscribe was not invoked")
	}
	select {
	case <-sub.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("room context was not cancelled on teardown")
	}
}

func TestHubCrossGenerationIsolation(t *testing.T) {
	broker := &fakeBroker{}
	h := newWithSubscriber(broker.subscribe)
	srv := newTestHubServer(t, h)

	// Generation 1 joins, receives an event, then leaves.
	c1 := dialWS(t, wsURL(srv, "/ws/scan-a"), nil)
	waitFor(t, 2*time.Second, "gen1 client registered", func() bool { return roomClientCount(h, "scan-a") == 1 })
	rm1 := getRoom(h, "scan-a")
	sub1 := broker.list()[0]
	sub1.ch <- shared.Event{Actor: "gen1", Kind: shared.EventProbe, ScanID: "scan-a"}
	if ev := readEvent(t, c1, 2*time.Second); ev.Actor != "gen1" {
		t.Fatalf("gen1 got unexpected event: %+v", ev)
	}
	_ = c1.Close()
	waitFor(t, 2*time.Second, "gen1 room torn down", func() bool {
		return roomCount(h) == 0 && sub1.cancels.Load() == 1
	})

	// Generation 2 joins the SAME scanID -> distinct room and distinct subscription.
	c2 := dialWS(t, wsURL(srv, "/ws/scan-a"), nil)
	defer c2.Close()
	waitFor(t, 2*time.Second, "gen2 client registered", func() bool { return roomClientCount(h, "scan-a") == 1 })
	rm2 := getRoom(h, "scan-a")
	if rm1 == rm2 || rm2 == nil {
		t.Fatalf("expected a brand new room generation (rm1=%p rm2=%p)", rm1, rm2)
	}
	if broker.count() < 2 {
		t.Fatalf("expected gen2 to open its own subscription, got %d subs", broker.count())
	}
	sub2 := broker.list()[len(broker.list())-1]

	// 1) Push stale data into gen1's subscription channel (pump may still drain buffer).
	staleEv := shared.Event{Actor: "stale-gen1", Kind: shared.EventProbe, ScanID: "scan-a"}
	sub1.ch <- staleEv
	// 2) Directly invoke broadcastToRoom with gen1's captured room pointer (deterministic).
	rawStale, _ := json.Marshal(staleEv)
	h.broadcastToRoom("scan-a", rm1, rawStale)

	// Now emit a live event through gen2's real subscription.
	sub2.ch <- shared.Event{Actor: "gen2-live", Kind: shared.EventProbe, ScanID: "scan-a"}
	got := readEvent(t, c2, 2*time.Second)
	if got.Actor != "gen2-live" {
		t.Fatalf("cross-generation bleed: gen2 received %q (%+v) instead of gen2-live", got.Actor, got)
	}

	// Exported Broadcast also reaches only the current room.
	h.Broadcast("scan-a", []byte(`{"ts":"2026-01-01T00:00:00Z","actor":"current","kind":"status","data":{}}`))
	if ev := readEvent(t, c2, 2*time.Second); ev.Actor != "current" {
		t.Fatalf("Broadcast did not reach current room: %+v", ev)
	}
}

func TestHubBroadcastUnregisterConcurrencyStress(t *testing.T) {
	broker := &fakeBroker{}
	h := newWithSubscriber(broker.subscribe)
	srv := newTestHubServer(t, h)
	url := wsURL(srv, "/ws/stress-scan")

	var okDials atomic.Int32
	var wg sync.WaitGroup

	// Concurrent broadcasters hammering the room lookup path while clients churn.
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			payload := []byte(`{"ts":"2026-01-01T00:00:00Z","actor":"b","kind":"probe","data":{}}`)
			for i := 0; i < 800; i++ {
				if id%2 == 0 {
					h.broadcast("stress-scan", payload)
				} else {
					h.Broadcast("stress-scan", payload)
				}
			}
		}(g)
	}

	// Feeders pushing into fake Redis subscription channels so pumps broadcast concurrently.
	stopFeed := make(chan struct{})
	var feedWg sync.WaitGroup
	for g := 0; g < 2; g++ {
		feedWg.Add(1)
		go func() {
			defer feedWg.Done()
			for {
				select {
				case <-stopFeed:
					return
				default:
				}
				for _, s := range broker.list() {
					select {
					case s.ch <- shared.Event{Actor: "feed", Kind: shared.EventProbe}:
					default:
					}
				}
			}
		}()
	}

	// Rapid connect/disconnect churn: some clients read, some never read (slow clients).
	deadline := time.Now().Add(400 * time.Millisecond)
	for g := 0; g < 14; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			d := &websocket.Dialer{HandshakeTimeout: 2 * time.Second}
			for time.Now().Before(deadline) {
				c, _, err := d.Dial(url, nil)
				if err != nil {
					continue
				}
				okDials.Add(1)
				if id%2 == 0 {
					_ = c.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
					_, _, _ = c.ReadMessage()
				}
				_ = c.Close()
			}
		}(g)
	}

	wg.Wait()
	close(stopFeed)
	feedWg.Wait()
	if okDials.Load() < 10 {
		t.Fatalf("stress test did not exercise enough real WS connections: %d", okDials.Load())
	}

	// Every room must be torn down and every subscription cancelled exactly once.
	waitFor(t, 3*time.Second, "all rooms cleaned up", func() bool { return roomCount(h) == 0 })
	for _, s := range broker.list() {
		if got := s.cancels.Load(); got != 1 {
			t.Fatalf("subscription for %s cancelled %d times, want exactly 1", s.scanID, got)
		}
		if s.ctx.Err() == nil {
			t.Fatal("room subscription context still live after all clients left")
		}
	}
}

func TestHubOversizedInboundMessageRejected(t *testing.T) {
	broker := &fakeBroker{}
	h := newWithSubscriber(broker.subscribe)
	srv := newTestHubServer(t, h)

	c := dialWS(t, wsURL(srv, "/ws/big-msg"), nil)
	defer c.Close()
	waitFor(t, 2*time.Second, "client registered", func() bool { return roomClientCount(h, "big-msg") == 1 })
	sub := broker.list()[0]

	// Inbound limit is 64 KiB; 128 KiB must trigger server-side close (1009/EOF) + cleanup.
	big := []byte(strings.Repeat("x", 128*1024))
	_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if err := c.WriteMessage(websocket.TextMessage, big); err != nil {
		// A write error also means server already closed the connection on read limit.
		t.Logf("write returned early error (acceptable): %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := c.ReadMessage(); err == nil {
		t.Fatal("server kept connection open after oversized inbound frame")
	}

	waitFor(t, 2*time.Second, "room cleaned after oversize close", func() bool { return roomCount(h) == 0 })
	waitFor(t, 2*time.Second, "subscription cancelled after oversize close", func() bool {
		return sub.cancels.Load() == 1
	})

	// Hub is still healthy and serves new clients on other scans.
	c2 := dialWS(t, wsURL(srv, "/ws/next-scan"), nil)
	defer c2.Close()
	waitFor(t, 2*time.Second, "second client registered", func() bool { return roomClientCount(h, "next-scan") == 1 })
	broker.list()[len(broker.list())-1].ch <- shared.Event{Actor: "alive", Kind: shared.EventStatus}
	if ev := readEvent(t, c2, 2*time.Second); ev.Actor != "alive" {
		t.Fatalf("hub unhealthy after oversize test: %+v", ev)
	}
}

func TestHubCheckOriginPolicy(t *testing.T) {
	broker := &fakeBroker{}
	h := newWithSubscriber(broker.subscribe)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ws/{id}", func(w http.ResponseWriter, r *http.Request) {
		h.ServeWS(w, r, r.PathValue("id"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	defer h.Close()
	u := wsURL(srv, "/ws/origin-scan")
	d := &websocket.Dialer{HandshakeTimeout: 2 * time.Second}

	tryDial := func(origin string) (bool, int) {
		hdr := http.Header{}
		if origin != "" {
			hdr.Set("Origin", origin)
		}
		c, resp, err := d.Dial(u, hdr)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if err == nil {
			_ = c.Close()
			return true, http.StatusSwitchingProtocols
		}
		if resp != nil {
			return false, resp.StatusCode
		}
		return false, 0
	}

	t.Run("specific origin enforced", func(t *testing.T) {
		t.Setenv("CORS_ALLOW_ORIGIN", "https://app.example.com")
		if ok, code := tryDial("https://app.example.com"); !ok {
			t.Fatalf("matching origin rejected (code %d)", code)
		}
		if ok, code := tryDial("https://evil.example.com"); ok || code != http.StatusForbidden {
			t.Fatalf("evil origin: ok=%v code=%d, want rejected with 403", ok, code)
		}
		if ok, code := tryDial(""); !ok {
			t.Fatalf("empty Origin header (CLI client) should be allowed, code=%d", code)
		}
	})

	t.Run("empty config allows all", func(t *testing.T) {
		t.Setenv("CORS_ALLOW_ORIGIN", "")
		if ok, code := tryDial("https://anything.example"); !ok {
			t.Fatalf("empty CORS_ALLOW_ORIGIN rejected origin: %d", code)
		}
	})

	t.Run("wildcard config allows all", func(t *testing.T) {
		t.Setenv("CORS_ALLOW_ORIGIN", "*")
		if ok, code := tryDial("https://anything.example"); !ok {
			t.Fatalf("wildcard CORS_ALLOW_ORIGIN rejected origin: %d", code)
		}
	})
}

func TestHubPingTickerAndPongHandler(t *testing.T) {
	t.Setenv("CORS_ALLOW_ORIGIN", "")
	broker := &fakeBroker{}
	h := newWithSubscriber(broker.subscribe)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /pingws/{id}", func(w http.ResponseWriter, r *http.Request) {
		conn, err := h.upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		c := &client{conn: conn, send: make(chan []byte, 8), pingEvery: 15 * time.Millisecond}
		if !h.register(r.PathValue("id"), c) {
			_ = conn.Close()
			return
		}
		defer h.unregister(r.PathValue("id"), c)
		go c.writePump()
		c.readPump()
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	defer h.Close()

	d := &websocket.Dialer{HandshakeTimeout: 2 * time.Second}
	c, _, err := d.Dial(wsURL(srv, "/pingws/ping-scan"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	var pings atomic.Int32
	c.SetPingHandler(func(appData string) error {
		pings.Add(1)
		return c.WriteControl(websocket.PongMessage, []byte(appData), time.Now().Add(time.Second))
	})

	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			if _, _, err := c.ReadMessage(); err != nil {
				return
			}
		}
	}()

	waitFor(t, 2*time.Second, "at least 2 server pings received", func() bool { return pings.Load() >= 2 })
	_ = c.Close()
	select {
	case <-readerDone:
	case <-time.After(2 * time.Second):
		t.Fatal("client reader goroutine did not exit after Close")
	}
	waitFor(t, 2*time.Second, "ping-scan room cleaned", func() bool { return roomCount(h) == 0 })
}

func TestHubCloseTerminatesRoomsAndClients(t *testing.T) {
	broker := &fakeBroker{}
	h := newWithSubscriber(broker.subscribe)
	srv := newTestHubServer(t, h)

	c1 := dialWS(t, wsURL(srv, "/ws/s1"), nil)
	c2 := dialWS(t, wsURL(srv, "/ws/s2"), nil)
	defer c1.Close()
	defer c2.Close()
	waitFor(t, 2*time.Second, "both rooms populated", func() bool {
		return roomClientCount(h, "s1") == 1 && roomClientCount(h, "s2") == 1
	})

	h.Close() // must not block or panic

	for i, c := range []*websocket.Conn{c1, c2} {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, _, err := c.ReadMessage(); err == nil {
			t.Fatalf("client %d still reading after h.Close()", i)
		}
	}
	if roomCount(h) != 0 {
		t.Fatalf("rooms remain after Close: %d", roomCount(h))
	}
	for _, s := range broker.list() {
		if s.cancels.Load() != 1 {
			t.Fatalf("subscription %s cancelled %d times after Close", s.scanID, s.cancels.Load())
		}
	}

	// h.Close() is idempotent.
	h.Close()
}
