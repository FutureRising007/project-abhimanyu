package bus

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"redteam-swarm/shared"
)

// ---- in-process RESP2 fake Redis server ---- //

type xfield struct {
	k   string
	raw string // pre-encoded RESP value (bulk string, integer, etc.)
}

func bstr(s string) string {
	return "$" + strconv.Itoa(len(s)) + "\r\n" + s + "\r\n"
}

func bulkField(k, v string) xfield { return xfield{k: k, raw: bstr(v)} }

type xentry struct {
	id     string
	seq    int64
	fields []xfield
}

type xreadStreamData struct {
	name string
	list []xentry
}

type fakeRedis struct {
	ln        net.Listener
	mu        sync.Mutex
	streams   map[string][]xentry
	notify    chan struct{} // closed & replaced on every append to wake XREAD blockers
	seq       int64
	conns     map[net.Conn]struct{}
	done      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup

	xreadCnt atomic.Int64
	xaddCnt  atomic.Int64

	wrongType      atomic.Bool
	blackholeXRead atomic.Bool

	lastIDs        []string
	lastXAddKey    string
	lastXAddField  map[string]string
	lastXAddMaxLen int64
}

func newFakeRedis(t *testing.T) *fakeRedis {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeRedis{
		ln:            ln,
		streams:       make(map[string][]xentry),
		notify:        make(chan struct{}),
		conns:         make(map[net.Conn]struct{}),
		done:          make(chan struct{}),
		lastXAddField: make(map[string]string),
	}
	s.wg.Add(1)
	go s.acceptLoop()
	t.Cleanup(s.Close)
	return s
}

func (s *fakeRedis) redisURL() string { return "redis://" + s.ln.Addr().String() }

func (s *fakeRedis) Close() {
	s.closeOnce.Do(func() {
		close(s.done)
		_ = s.ln.Close()
		s.mu.Lock()
		conns := make([]net.Conn, 0, len(s.conns))
		for c := range s.conns {
			conns = append(conns, c)
		}
		s.mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
		s.wg.Wait()
	})
}

func (s *fakeRedis) activeConns() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns)
}

func (s *fakeRedis) xreadCount() int64 { return s.xreadCnt.Load() }

func (s *fakeRedis) lastSeenIDs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.lastIDs))
	copy(out, s.lastIDs)
	return out
}

func (s *fakeRedis) lastXAdd() (string, map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := make(map[string]string, len(s.lastXAddField))
	for k, v := range s.lastXAddField {
		m[k] = v
	}
	return s.lastXAddKey, m
}

func (s *fakeRedis) lastXAddMax() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastXAddMaxLen
}

// parseXAdd parses a RESP XADD command, skipping the NOMKSTREAM / MAXLEN / MINID / LIMIT
// options that precede the entry ID, so the fake handles `XADD key MAXLEN ~ N * f v ...`
// the same way real Redis does. Returns the captured MAXLEN threshold (-1 if absent).
func parseXAdd(args []string) (key string, maxLen int64, fields map[string]string, xf []xfield, ok bool) {
	if len(args) < 4 {
		return "", -1, nil, nil, false
	}
	key = args[1]
	maxLen = -1
	for i := 2; i < len(args); {
		switch strings.ToUpper(args[i]) {
		case "NOMKSTREAM":
			i++
		case "MAXLEN", "MINID":
			isMaxLen := strings.ToUpper(args[i]) == "MAXLEN"
			i++
			if i < len(args) && (args[i] == "~" || args[i] == "=") {
				i++
			}
			if i < len(args) {
				if isMaxLen {
					maxLen, _ = strconv.ParseInt(args[i], 10, 64)
				}
				i++ // threshold value
			}
			if i+1 < len(args) && strings.ToUpper(args[i]) == "LIMIT" {
				i += 2
			}
		default:
			// args[i] is the entry ID ('*' or explicit); field/value pairs follow.
			fields = make(map[string]string)
			for j := i + 1; j+1 < len(args); j += 2 {
				fields[args[j]] = args[j+1]
				xf = append(xf, bulkField(args[j], args[j+1]))
			}
			return key, maxLen, fields, xf, true
		}
	}
	return key, maxLen, nil, nil, false
}

func (s *fakeRedis) appendEntry(stream string, fields []xfield) (string, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.appendLocked(stream, fields)
}

func (s *fakeRedis) appendLocked(stream string, fields []xfield) (string, int64) {
	s.seq++
	id := strconv.FormatInt(s.seq, 10) + "-0"
	e := xentry{id: id, seq: s.seq, fields: fields}
	s.streams[stream] = append(s.streams[stream], e)
	close(s.notify)
	s.notify = make(chan struct{})
	return id, s.seq
}

func (s *fakeRedis) pushEvent(stream string, ev shared.Event) string {
	raw, _ := json.Marshal(ev)
	id, _ := s.appendEntry(stream, []xfield{bulkField("event", string(raw))})
	return id
}

func (s *fakeRedis) acceptLoop() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns[c] = struct{}{}
		s.mu.Unlock()
		s.wg.Add(1)
		go s.serveConn(c)
	}
}

func (s *fakeRedis) serveConn(c net.Conn) {
	defer s.wg.Done()
	defer c.Close()
	defer func() {
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
	}()

	br := bufio.NewReader(c)
	for {
		args, err := readRESPCommand(br)
		if err != nil {
			return
		}
		if len(args) == 0 {
			continue
		}
		cmd := strings.ToLower(args[0])
		switch cmd {
		case "hello":
			// Force go-redis to negotiate down to RESP2 (standard fake-Redis trick).
			if !writeReply(c, "-ERR unknown command 'hello'\r\n") {
				return
			}
		case "ping":
			if !writeReply(c, "+PONG\r\n") {
				return
			}
		case "auth", "select", "client":
			if !writeReply(c, "+OK\r\n") {
				return
			}
		case "xadd":
			key, maxLen, fields, xf, okParse := parseXAdd(args)
			if !okParse {
				if !writeReply(c, "-ERR wrong number of arguments for 'xadd' command\r\n") {
					return
				}
				continue
			}
			s.mu.Lock()
			id, _ := s.appendLocked(key, xf)
			s.lastXAddKey = key
			s.lastXAddField = fields
			s.lastXAddMaxLen = maxLen
			s.mu.Unlock()
			s.xaddCnt.Add(1)
			if !writeReply(c, bstr(id)) {
				return
			}
		case "xlen":
			s.mu.Lock()
			n := len(s.streams[args[1]])
			s.mu.Unlock()
			if !writeReply(c, ":"+strconv.Itoa(n)+"\r\n") {
				return
			}
		case "xread":
			if s.wrongType.Load() {
				s.xreadCnt.Add(1)
				if !writeReply(c, "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n") {
					return
				}
				continue
			}
			if !s.handleXRead(c, args) {
				return
			}
			_ = c.SetReadDeadline(time.Time{})
		default:
			if !writeReply(c, fmt.Sprintf("-ERR unknown command '%s'\r\n", cmd)) {
				return
			}
		}
	}
}

func writeReply(c net.Conn, payload string) bool {
	_ = c.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err := io.WriteString(c, payload)
	return err == nil
}

func readRESPCommand(br *bufio.Reader) ([]string, error) {
	b, err := br.ReadByte()
	if err != nil {
		return nil, err
	}
	if b != '*' {
		return nil, fmt.Errorf("expected RESP array '*', got %q", b)
	}
	nLine, err := readLine(br)
	if err != nil {
		return nil, err
	}
	n, err := strconv.Atoi(nLine)
	if err != nil || n < 0 {
		return nil, fmt.Errorf("bad array length %q", nLine)
	}
	args := make([]string, 0, n)
	for i := 0; i < n; i++ {
		prefix, err := br.ReadByte()
		if err != nil {
			return nil, err
		}
		if prefix != '$' {
			return nil, fmt.Errorf("expected bulk string '$', got %q", prefix)
		}
		lenLine, err := readLine(br)
		if err != nil {
			return nil, err
		}
		l, err := strconv.Atoi(lenLine)
		if err != nil || l < 0 {
			return nil, fmt.Errorf("bad bulk length %q", lenLine)
		}
		buf := make([]byte, l+2)
		if _, err := io.ReadFull(br, buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:l]))
	}
	return args, nil
}

func readLine(br *bufio.Reader) (string, error) {
	s, err := br.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(strings.TrimSuffix(s, "\n"), "\r"), nil
}

// handleXRead returns false if the connection should be closed (server shutdown or write error).
func (s *fakeRedis) handleXRead(c net.Conn, args []string) bool {
	var blockMs int64 = -1 // default: non-blocking
	var count int
	streamPos := -1
	for i := 1; i < len(args); i++ {
		switch strings.ToLower(args[i]) {
		case "block":
			if i+1 >= len(args) {
				return writeReply(c, "-ERR syntax error\r\n")
			}
			v, err := strconv.ParseInt(args[i+1], 10, 64)
			if err != nil {
				return writeReply(c, "-ERR value is not an integer or out of range\r\n")
			}
			blockMs = v
			i++
		case "count":
			if i+1 >= len(args) {
				return writeReply(c, "-ERR syntax error\r\n")
			}
			v, err := strconv.Atoi(args[i+1])
			if err != nil {
				return writeReply(c, "-ERR value is not an integer or out of range\r\n")
			}
			count = v
			i++
		case "streams":
			streamPos = i + 1
			i = len(args) // stop parsing options
		}
	}
	if streamPos < 0 || (len(args)-streamPos) == 0 || (len(args)-streamPos)%2 != 0 {
		return writeReply(c, "-ERR Unbalanced XREAD list of streams\r\n")
	}
	n := (len(args) - streamPos) / 2
	keys := args[streamPos : streamPos+n]
	ids := args[streamPos+n : streamPos+2*n]

	// Snapshot cursor positions AND record xreadCount under the same lock so tests
	// observing xreadCount >= 1 know "from $" has already taken effect.
	s.mu.Lock()
	for _, id := range ids {
		s.lastIDs = append(s.lastIDs, id)
	}
	afterSeq := make([]int64, n)
	for k := 0; k < n; k++ {
		if ids[k] == "$" {
			entries := s.streams[keys[k]]
			if len(entries) > 0 {
				afterSeq[k] = entries[len(entries)-1].seq
			}
		} else {
			afterSeq[k], _ = strconv.ParseInt(strings.SplitN(ids[k], "-", 2)[0], 10, 64)
		}
	}
	notifyCh := s.notify
	s.mu.Unlock()
	s.xreadCnt.Add(1)

	if s.blackholeXRead.Load() {
		// Never reply to XREAD, but poll socket EOF so fake server notices client
		// disconnect just like a real server (frees conns map immediately).
		stop := time.Now().Add(5 * time.Second)
		for time.Now().Before(stop) {
			select {
			case <-s.done:
				return false
			case <-time.After(20 * time.Millisecond):
				if clientGone(c) {
					return false
				}
			}
		}
		return writeReply(c, "*-1\r\n")
	}

	var deadline time.Time
	if blockMs > 0 {
		deadline = time.Now().Add(time.Duration(blockMs) * time.Millisecond)
	}

	for {
		s.mu.Lock()
		var found []xreadStreamData
		total := 0
		for k, key := range keys {
			var msgs []xentry
			for _, e := range s.streams[key] {
				if e.seq > afterSeq[k] {
					msgs = append(msgs, e)
					if count > 0 && len(msgs) >= count {
						break
					}
				}
			}
			if len(msgs) > 0 {
				found = append(found, xreadStreamData{name: key, list: msgs})
				total += len(msgs)
			}
		}
		notifyCh = s.notify
		s.mu.Unlock()

		if total > 0 {
			return writeReply(c, buildXReadReply(found))
		}
		if blockMs <= 0 {
			return writeReply(c, "*-1\r\n")
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return writeReply(c, "*-1\r\n") // normal Redis BLOCK timeout -> redis.Nil in go-redis
		}
		wait := rem
		if wait > 25*time.Millisecond {
			wait = 25 * time.Millisecond
		}
		timer := time.NewTimer(wait)
		select {
		case <-notifyCh:
			timer.Stop()
		case <-timer.C:
			if clientGone(c) {
				return false
			}
		case <-s.done:
			timer.Stop()
			return false
		}
	}
}

// clientGone probes whether the peer closed the socket without sending pipelined
// bytes. Callers must reset the connection read deadline after handleXRead returns.
func clientGone(c net.Conn) bool {
	_ = c.SetReadDeadline(time.Now().Add(time.Millisecond))
	var b [1]byte
	n, err := c.Read(b[:])
	if n > 0 {
		return true // unexpected bytes during a blocking XREAD; drop conn
	}
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return false // read timeout only -> peer still connected and silent
		}
		return true // EOF / connection reset -> peer closed
	}
	return false
}

func buildXReadReply(streams []xreadStreamData) string {
	if len(streams) == 0 {
		return "*-1\r\n"
	}
	var sb strings.Builder
	sb.WriteString("*" + strconv.Itoa(len(streams)) + "\r\n")
	for _, st := range streams {
		sb.WriteString("*2\r\n")
		sb.WriteString(bstr(st.name))
		sb.WriteString("*" + strconv.Itoa(len(st.list)) + "\r\n")
		for _, e := range st.list {
			sb.WriteString("*2\r\n")
			sb.WriteString(bstr(e.id))
			sb.WriteString("*" + strconv.Itoa(2*len(e.fields)) + "\r\n")
			for _, f := range e.fields {
				sb.WriteString(bstr(f.k))
				sb.WriteString(f.raw)
			}
		}
	}
	return sb.String()
}

// ---- test helpers ---- //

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

type safeLogBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeLogBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeLogBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func assertChannelClosed(t *testing.T, out <-chan shared.Event, timeout time.Duration, label string) {
	t.Helper()
	select {
	case ev, ok := <-out:
		if ok {
			t.Fatalf("%s: expected closed channel, received event %+v", label, ev)
		}
	case <-time.After(timeout):
		t.Fatalf("%s: subscription channel did not close within %s", label, timeout)
	}
}

// ---- tests ---- //

func TestOpenInvalidURL(t *testing.T) {
	if _, err := Open("://not-a-valid-redis-url"); err == nil {
		t.Fatal("expected Open to fail on malformed URL")
	}
}

func TestSubscribeCancelOnIdleStreamReleasesConns(t *testing.T) {
	srv := newFakeRedis(t)
	b, err := Open(srv.redisURL())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	out, cancel := b.Subscribe(context.Background(), "scan-idle")
	defer cancel()
	waitFor(t, 2*time.Second, "initial XREAD in flight", func() bool { return srv.xreadCount() >= 1 && srv.activeConns() >= 1 })

	start := time.Now()
	cancel()
	assertChannelClosed(t, out, 2*time.Second, "idle cancel")
	t.Logf("idle subscription cancel latency: %v", time.Since(start))

	waitFor(t, 2*time.Second, "server connections closed after cancel", func() bool { return srv.activeConns() == 0 })

	// Shared bus pool is healthy and nothing is left checked out (in use).
	if err := b.Ping(context.Background()); err != nil {
		t.Fatalf("shared bus Ping failed after subscribe cancel: %v", err)
	}
	st := b.rdb.PoolStats()
	if st.TotalConns-st.IdleConns != 0 {
		t.Fatalf("shared bus has checked-out conns after subscribe cancel: total=%d idle=%d", st.TotalConns, st.IdleConns)
	}
}

func TestSubscribeCancelInterruptsBlackholeXRead(t *testing.T) {
	srv := newFakeRedis(t)
	srv.blackholeXRead.Store(true) // server NEVER replies to XREAD
	b, err := Open(srv.redisURL())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	out, cancel := b.Subscribe(context.Background(), "scan-blackhole")
	defer cancel()
	waitFor(t, 2*time.Second, "XREAD blocked on blackhole server", func() bool { return srv.xreadCount() >= 1 })

	start := time.Now()
	cancel()
	// With finite block alone on a shared client this would block up to Block+10s (12s).
	// Our dedicated-client close must abort it in well under a second.
	assertChannelClosed(t, out, 1*time.Second, "blackhole cancel")
	t.Logf("blackhole cancel latency: %v", time.Since(start))

	waitFor(t, 1*time.Second, "blackhole server conns closed", func() bool { return srv.activeConns() == 0 })
}

func TestSubscribeDeliversValidEventsAdvancesIDsAndLogsSkips(t *testing.T) {
	srv := newFakeRedis(t)
	b, err := Open(srv.redisURL())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	lb := &safeLogBuf{}
	origWriter := log.Writer()
	log.SetOutput(lb)
	t.Cleanup(func() { log.SetOutput(origWriter) })

	out, cancel := b.Subscribe(context.Background(), "scan-ev")
	defer cancel()
	stream := shared.EventStream("scan-ev")
	waitFor(t, 2*time.Second, "subscription XREAD active", func() bool { return srv.xreadCount() >= 1 })

	ev1 := shared.Event{TS: "2026-12-25T00:00:00Z", Actor: "agent-a", Kind: shared.EventProbe, ScanID: "scan-ev", Data: map[string]any{"step": 1}}
	evRaw1, _ := json.Marshal(ev1)
	ev2 := shared.Event{TS: "2026-12-25T00:00:01Z", Actor: "agent-b", Kind: shared.EventFinding, ScanID: "scan-ev", Data: map[string]any{"type": "jwt-alg-none"}}

	// Interleave bad entries between good ones.
	srv.appendEntry(stream, []xfield{bulkField("event", string(evRaw1))})
	srv.appendEntry(stream, []xfield{bulkField("other", "missing event key")}) // missing "event"
	srv.appendEntry(stream, []xfield{bulkField("event", "{this-is-not-json")}) // malformed JSON
	srv.appendEntry(stream, []xfield{{k: "event", raw: ":42\r\n"}})            // integer reply -> "42" not an Event JSON object
	srv.appendEntry(stream, []xfield{bulkField("event", string(evRaw1))})      // identical JSON again (different ID!)
	lastGoodID := srv.pushEvent(stream, ev2)

	wantActors := []string{"agent-a", "agent-a", "agent-b"}
	for i, want := range wantActors {
		select {
		case got, ok := <-out:
			if !ok {
				t.Fatalf("channel closed early at event #%d", i)
			}
			if got.Actor != want {
				t.Fatalf("event #%d actor = %q, want %q (full=%+v)", i, got.Actor, want, got)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for event #%d (actor %q)", i, want)
		}
	}

	// Cursor must advance past the last entry so the next XREAD uses its ID.
	waitFor(t, 2*time.Second, "lastID advanced to last delivered ID", func() bool {
		ids := srv.lastSeenIDs()
		return len(ids) > 0 && ids[len(ids)-1] == lastGoodID
	})

	logs := lb.String()
	for _, wantSub := range []string{`missing "event" field`, `malformed event JSON`} {
		if !strings.Contains(logs, wantSub) {
			t.Fatalf("expected skip log containing %q, got logs:\n%s", wantSub, logs)
		}
	}
}

func TestSubscribeWrongTypeErrorBacksOffWithoutHotSpin(t *testing.T) {
	srv := newFakeRedis(t)
	srv.wrongType.Store(true)
	b, err := Open(srv.redisURL())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	out, cancel := b.Subscribe(context.Background(), "scan-wt")
	defer cancel()
	time.Sleep(350 * time.Millisecond)

	n := srv.xreadCount()
	t.Logf("XREAD attempts in 350ms under WRONGTYPE: %d", n)
	if n < 1 {
		t.Fatal("expected at least one XREAD attempt")
	}
	if n >= 20 {
		t.Fatalf("hot spin loop detected: %d XREAD calls in 350ms (want < 20)", n)
	}

	// Cancelling during the backoff sleep must exit promptly.
	start := time.Now()
	cancel()
	assertChannelClosed(t, out, 1*time.Second, "cancel during backoff")
	t.Logf("cancel-during-backoff latency: %v", time.Since(start))
	waitFor(t, 1*time.Second, "wrongtype server conns closed", func() bool { return srv.activeConns() == 0 })
}

func TestSubscribeExitsWhenBusClosed(t *testing.T) {
	srv := newFakeRedis(t)
	srv.blackholeXRead.Store(true)
	b, err := Open(srv.redisURL())
	if err != nil {
		t.Fatal(err)
	}

	out, cancel := b.Subscribe(context.Background(), "scan-bus-close")
	defer cancel()
	waitFor(t, 2*time.Second, "XREAD blocked", func() bool { return srv.xreadCount() >= 1 })

	// Close the Bus without cancelling the subscription's parent ctx.
	if err := b.Close(); err != nil {
		t.Fatalf("bus Close: %v", err)
	}
	assertChannelClosed(t, out, 2*time.Second, "bus close")
	waitFor(t, 2*time.Second, "conns closed after bus close", func() bool { return srv.activeConns() == 0 })
}

func TestSubscribeResumesFromCursorAcrossReconnect(t *testing.T) {
	// HIGH-14: when every WS client drops and a new one re-subscribes, events published
	// during the gap must NOT be lost. The second subscription must resume from the last
	// delivered stream ID, not restart at "$".
	srv := newFakeRedis(t)
	b, err := Open(srv.redisURL())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	stream := shared.EventStream("scan-resume")

	out1, cancel1 := b.Subscribe(context.Background(), "scan-resume")
	waitFor(t, 2*time.Second, "first XREAD active", func() bool { return srv.xreadCount() >= 1 })

	ev1 := shared.Event{TS: "2026-12-25T00:00:00Z", Actor: "first", Kind: shared.EventProbe, ScanID: "scan-resume", Data: map[string]any{"n": 1}}
	id1 := srv.pushEvent(stream, ev1)
	select {
	case got, ok := <-out1:
		if !ok || got.Actor != "first" {
			t.Fatalf("first subscription: got %+v ok=%v, want actor=first", got, ok)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for first event")
	}

	// Drop the only client; the room would be destroyed in the hub.
	cancel1()
	assertChannelClosed(t, out1, 2*time.Second, "first cancel")

	// A new entry is published DURING the disconnect gap — it must still be delivered.
	gapID := srv.pushEvent(stream, shared.Event{TS: "2026-12-25T00:00:01Z", Actor: "gap", Kind: shared.EventStatus, ScanID: "scan-resume", Data: map[string]any{"detail": "mid-gap"}})

	preReconnect := len(srv.lastSeenIDs())
	out2, cancel2 := b.Subscribe(context.Background(), "scan-resume")
	defer cancel2()

	// The gap event (published while disconnected) is delivered to the resumed subscription.
	select {
	case got, ok := <-out2:
		if !ok || got.Actor != "gap" {
			t.Fatalf("resumed subscription: got %+v ok=%v, want actor=gap (gap event must not be lost)", got, ok)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for the gap event after reconnect — it was dropped")
	}

	// The resume XREAD must start from id1 (the last delivered), not "$": exactly one "$"
	// was ever used (the first-ever subscribe), and id1 appears as a start cursor afterwards.
	ids := srv.lastSeenIDs()
	dollars := 0
	for _, id := range ids {
		if id == "$" {
			dollars++
		}
	}
	if dollars != 1 {
		t.Fatalf("expected exactly one \"$\" start cursor (first subscribe only), got %d in %v", dollars, ids)
	}
	resumedFromID1 := false
	for _, id := range ids[preReconnect:] {
		if id == id1 {
			resumedFromID1 = true
			break
		}
	}
	if !resumedFromID1 {
		t.Fatalf("resumed subscription did not start from last delivered ID %q; start cursors after reconnect: %v", id1, ids[preReconnect:])
	}
	_ = gapID
}

func TestPublishEventRoundTripsToSubscriber(t *testing.T) {
	// HIGH-05 Part C: the control plane publishes its own durable status events (e.g. budget
	// stop) that a subscriber then receives — proving PublishEvent writes the wire shape
	// Subscribe decodes.
	srv := newFakeRedis(t)
	b, err := Open(srv.redisURL())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	out, cancel := b.Subscribe(context.Background(), "scan-pub")
	defer cancel()
	waitFor(t, 2*time.Second, "subscriber active", func() bool { return srv.xreadCount() >= 1 })

	ev := shared.Event{TS: "2026-12-25T00:00:00Z", Actor: "control-plane", Kind: shared.EventStatus,
		ScanID: "scan-pub", Data: map[string]any{"budget_stopped": true, "reason": "max_tokens exceeded"}}
	if err := b.PublishEvent(context.Background(), "scan-pub", ev); err != nil {
		t.Fatalf("PublishEvent: %v", err)
	}
	select {
	case got, ok := <-out:
		if !ok || got.Actor != "control-plane" || got.Kind != shared.EventStatus {
			t.Fatalf("got %+v ok=%v, want control-plane status event", got, ok)
		}
		if m, _ := got.Data.(map[string]any); m["budget_stopped"] != true {
			t.Fatalf("event data lost budget_stopped flag: %+v", got.Data)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for published event")
	}
}

func TestSubscribeFromExplicitStartSkipsEarlierEntries(t *testing.T) {
	// SubscribeFrom(startID) must deliver only entries AFTER startID and must not touch the
	// WS resume cursor (remember=false) — the always-on budget consumer relies on this.
	srv := newFakeRedis(t)
	b, err := Open(srv.redisURL())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	stream := shared.EventStream("scan-from")

	id1 := srv.pushEvent(stream, shared.Event{TS: "2026-12-25T00:00:00Z", Actor: "early", Kind: shared.EventProbe, ScanID: "scan-from", Data: map[string]any{}})

	out, cancel := b.SubscribeFrom(context.Background(), "scan-from", id1)
	defer cancel()
	waitFor(t, 2*time.Second, "subscribeFrom active", func() bool { return srv.xreadCount() >= 1 })

	srv.pushEvent(stream, shared.Event{TS: "2026-12-25T00:00:01Z", Actor: "later", Kind: shared.EventFinding, ScanID: "scan-from", Data: map[string]any{"type": "x"}})
	select {
	case got, ok := <-out:
		if !ok || got.Actor != "later" {
			t.Fatalf("SubscribeFrom delivered %+v ok=%v, want only the post-start 'later' event", got, ok)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for post-start event")
	}
	// remember=false: the WS resume cursor for this scan stays unset ("$").
	if got := b.startCursor("scan-from"); got != "$" {
		t.Fatalf("SubscribeFrom must not update the WS resume cursor; startCursor=%q, want \"$\"", got)
	}
}

func TestDispatchWritesExpectedStreamAndJobField(t *testing.T) {
	srv := newFakeRedis(t)
	b, err := Open(srv.redisURL())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	ctx := context.Background()
	job := shared.Job{
		ScanID:       "11111111-1111-4111-8111-111111111111",
		NodeID:       "node-42",
		Surface:      shared.Surface{Kind: "Endpoint", Value: "https://t.local/api", Tags: []string{"jwt"}},
		PlaybookHint: "jwt-alg-none",
		Budget:       shared.Budget{MaxRequests: 10, MaxSeconds: 60},
	}

	for squad, wantStream := range shared.JobStreams {
		gotStream, err := b.Dispatch(ctx, squad, job)
		if err != nil {
			t.Fatalf("Dispatch(%q): unexpected error %v", squad, err)
		}
		if gotStream != wantStream {
			t.Fatalf("Dispatch(%q) stream = %q, want %q", squad, gotStream, wantStream)
		}
		gotKey, fields := srv.lastXAdd()
		if gotKey != wantStream {
			t.Fatalf("fake Redis saw XADD on %q, want %q", gotKey, wantStream)
		}
		raw, ok := fields["job"]
		if !ok {
			t.Fatalf("XADD missing 'job' field: %v", fields)
		}
		// CRIT-02: every task-stream XADD must carry a MAXLEN cap so the stream is bounded.
		if gotMax := srv.lastXAddMax(); gotMax != 10_000 {
			t.Fatalf("Dispatch(%q) XADD MAXLEN = %d, want 10000 (stream must be bounded)", squad, gotMax)
		}
		var decoded shared.Job
		if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
			t.Fatalf("XADD job payload invalid JSON: %v (%s)", err, raw)
		}
		if decoded.ScanID != job.ScanID || decoded.NodeID != job.NodeID || decoded.PlaybookHint != job.PlaybookHint ||
			decoded.Budget.MaxRequests != job.Budget.MaxRequests || decoded.Surface.Kind != job.Surface.Kind {
			t.Fatalf("decoded job mismatch: got %+v want %+v", decoded, job)
		}
	}

	before := srv.xaddCnt.Load()
	gotStream, err := b.Dispatch(ctx, "DoesNotExist", job)
	if err == nil {
		t.Fatal("expected error for unknown squad")
	}
	if gotStream != "" {
		t.Fatalf("unknown squad returned non-empty stream %q", gotStream)
	}
	if srv.xaddCnt.Load() != before {
		t.Fatal("unknown squad sent an XADD command to Redis")
	}
}
