// Package hub fans the per-scan Redis event stream out to WebSocket clients.
// One Redis subscription per scan is started on the first client and stopped when
// the last one leaves, so idle scans cost nothing.
package hub

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"redteam-swarm/control-plane/internal/bus"
	"redteam-swarm/shared"
)

const (
	maxMessageSize = 64 << 10 // 64 KiB max inbound message from a viewer client
	pongWait       = 90 * time.Second
	pingPeriod     = 25 * time.Second
	writeWait      = 10 * time.Second
	clientBuf      = 64
)

type Hub struct {
	mu        sync.Mutex
	rooms     map[string]*room
	bus       *bus.Bus
	subscribe func(ctx context.Context, scanID string) (<-chan shared.Event, func())
	observer  func(shared.Event) // optional tee of every fanned event (e.g. budget meter)
	upgrader  websocket.Upgrader
	closed    bool
}

// SetObserver registers a callback invoked with every event the hub fans out (before
// broadcast). Used to feed the per-scan budget breaker from live telemetry. Must be
// set before clients connect; the callback must not block.
func (h *Hub) SetObserver(fn func(shared.Event)) {
	h.mu.Lock()
	h.observer = fn
	h.mu.Unlock()
}

type room struct {
	clients map[*client]bool
	cancel  context.CancelFunc
}

type client struct {
	conn      *websocket.Conn
	send      chan []byte
	room      *room // exact room generation this client belongs to (set under h.mu)
	pingEvery time.Duration
}

func New(b *bus.Bus) *Hub {
	h := newWithSubscriber(nil)
	h.bus = b
	if b != nil {
		h.subscribe = b.Subscribe
	}
	return h
}

// newWithSubscriber builds a Hub with an injected subscription source (tests).
func newWithSubscriber(subscribe func(context.Context, string) (<-chan shared.Event, func())) *Hub {
	return &Hub{
		rooms:     make(map[string]*room),
		subscribe: subscribe,
		upgrader:  websocket.Upgrader{CheckOrigin: checkOrigin},
	}
}

func checkOrigin(r *http.Request) bool {
	allowed := strings.TrimSpace(os.Getenv("CORS_ALLOW_ORIGIN"))
	if allowed == "" || allowed == "*" {
		return true
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true // non-browser clients (CLI, tests) legitimately send no Origin header
	}
	// CORS_ALLOW_ORIGIN may be a comma-separated list (e.g. local console + public tunnel
	// domain during a demo), so both origins work without weakening checks to "*".
	for _, cand := range strings.Split(allowed, ",") {
		cand = strings.TrimSpace(cand)
		if cand == "*" || strings.EqualFold(origin, cand) {
			return true
		}
	}
	return false
}

// ServeWS upgrades the connection and streams this scan's events until close.
func (h *Hub) ServeWS(w http.ResponseWriter, r *http.Request, scanID string) {
	up := h.upgrader
	if up.CheckOrigin == nil {
		up.CheckOrigin = checkOrigin
	}
	conn, err := up.Upgrade(w, r, nil)
	if err != nil {
		return // Upgrade already wrote the error
	}
	defer conn.Close()

	c := &client{conn: conn, send: make(chan []byte, clientBuf), pingEvery: pingPeriod}
	if !h.register(scanID, c) {
		return // hub is shutting down
	}
	defer h.unregister(scanID, c) // idempotent cleanup on every exit path

	go c.writePump()
	c.readPump() // blocks until the client disconnects
}

// Close cancels all room subscriptions and closes all client WebSocket connections.
func (h *Hub) Close() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	var cancels []context.CancelFunc
	var conns []*websocket.Conn
	for id, rm := range h.rooms {
		for c := range rm.clients {
			delete(rm.clients, c)
			close(c.send) // under h.mu; clients were never closed elsewhere unless unregistered
			if c.conn != nil {
				conns = append(conns, c.conn)
			}
		}
		if rm.cancel != nil {
			cancels = append(cancels, rm.cancel)
			rm.cancel = nil
		}
		delete(h.rooms, id)
	}
	h.mu.Unlock()

	for _, cancel := range cancels {
		cancel()
	}
	for _, conn := range conns {
		_ = conn.Close()
	}
}

// register adds c to scanID's room (creating the room + its single pump on first
// join). It returns false without registering if the hub is closed.
func (h *Hub) register(scanID string, c *client) bool {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return false
	}
	if h.rooms == nil {
		h.rooms = make(map[string]*room)
	}
	if rm := h.rooms[scanID]; rm != nil {
		rm.clients[c] = true
		c.room = rm
		h.mu.Unlock()
		return true
	}
	h.mu.Unlock()

	// No room yet: open the subscription outside h.mu so external/subscriber code
	// never runs under the hub lock.
	ctx, cancelCtx := context.WithCancel(context.Background())
	var ch <-chan shared.Event
	var cancelSub func()
	if h.subscribe != nil {
		ch, cancelSub = h.subscribe(ctx, scanID)
	}
	if cancelSub == nil {
		cancelSub = func() {}
	}
	var once sync.Once
	rm := &room{clients: make(map[*client]bool)}
	rm.cancel = func() {
		once.Do(func() {
			cancelSub()
			cancelCtx()
		})
	}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		rm.cancel()
		return false
	}
	if existing := h.rooms[scanID]; existing != nil {
		// Lost the first-join race: use the winner's room/pump and drop our duplicate.
		existing.clients[c] = true
		c.room = existing
		h.mu.Unlock()
		rm.cancel()
		return true
	}
	rm.clients[c] = true
	c.room = rm
	h.rooms[scanID] = rm
	h.mu.Unlock()

	h.startPump(ctx, scanID, rm, ch)
	return true
}

func (h *Hub) unregister(scanID string, c *client) {
	h.mu.Lock()
	rm := c.room
	if rm == nil {
		rm = h.rooms[scanID]
	}
	if rm == nil || !rm.clients[c] {
		h.mu.Unlock()
		return
	}
	delete(rm.clients, c)
	close(c.send) // under h.mu: paired with non-blocking send under h.mu in broadcast

	var cancel context.CancelFunc
	if len(rm.clients) == 0 {
		if h.rooms[scanID] == rm {
			delete(h.rooms, scanID)
		}
		cancel = rm.cancel
		rm.cancel = nil
	}
	h.mu.Unlock()

	if cancel != nil {
		cancel() // outside h.mu (cancels both subscription and room context)
	}
}

// startPump launches the fan-out loop for ONE specific room generation. It only
// spawns a goroutine and never locks h.mu or blocks its caller.
func (h *Hub) startPump(ctx context.Context, scanID string, rm *room, ch <-chan shared.Event) {
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-ch:
				if !ok {
					return
				}
				h.mu.Lock()
				obs := h.observer
				h.mu.Unlock()
				if obs != nil {
					obs(ev) // feed the budget meter etc. (must not block)
				}
				data, err := json.Marshal(ev)
				if err != nil {
					log.Printf("hub: marshal event on scan %s: %v", scanID, err)
					continue
				}
				h.broadcastToRoom(scanID, rm, data)
			}
		}
	}()
}

// Broadcast sends raw bytes to the current clients of scanID (non-blocking per client).
func (h *Hub) Broadcast(scanID string, data []byte) {
	h.mu.Lock()
	rm := h.rooms[scanID]
	dropped := h.sendRoomLocked(rm, data)
	h.mu.Unlock()
	if dropped > 0 {
		log.Printf("hub: dropping %d buffered send(s) on scan %s due to slow client(s)", dropped, scanID)
	}
}

// broadcast is retained for package-internal callers; safe under concurrent unregister.
func (h *Hub) broadcast(scanID string, data []byte) { h.Broadcast(scanID, data) }

// broadcastToRoom sends only to members of the captured room generation rm, so a
// stale pump from a torn-down room can never bleed events into a new room for the
// same scanID.
func (h *Hub) broadcastToRoom(scanID string, rm *room, data []byte) {
	h.mu.Lock()
	dropped := h.sendRoomLocked(rm, data)
	h.mu.Unlock()
	if dropped > 0 {
		log.Printf("hub: dropping %d buffered send(s) on scan %s due to slow client(s)", dropped, scanID)
	}
}

// sendRoomLocked non-blockingly enqueues data to each client in rm. Caller MUST hold h.mu
// (which also serializes close(c.send) in unregister/Close, making send-on-closed impossible).
func (h *Hub) sendRoomLocked(rm *room, data []byte) (dropped int) {
	if rm == nil {
		return 0
	}
	for c := range rm.clients {
		select {
		case c.send <- data:
		default:
			dropped++ // slow client: drop rather than block the whole fan-out
		}
	}
	return dropped
}

// writePump is the ONLY goroutine that writes application frames/pings to c.conn.
func (c *client) writePump() {
	interval := c.pingEvery
	if interval <= 0 {
		interval = pingPeriod
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	defer c.conn.Close()

	for {
		select {
		case msg, ok := <-c.send:
			_ = c.conn.SetWriteDeadline(time.Now().Add(writeWait))
			if !ok {
				_ = c.conn.WriteMessage(websocket.CloseMessage, []byte{})
				return
			}
			if err := c.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				return
			}
		case <-ticker.C:
			_ = c.conn.SetWriteDeadline(time.Now().Add(writeWait))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

func (c *client) readPump() {
	defer c.conn.Close()
	c.conn.SetReadLimit(maxMessageSize)
	_ = c.conn.SetReadDeadline(time.Now().Add(pongWait))
	c.conn.SetPongHandler(func(string) error {
		return c.conn.SetReadDeadline(time.Now().Add(pongWait))
	})
	for {
		if _, _, err := c.conn.ReadMessage(); err != nil {
			return
		}
	}
}
