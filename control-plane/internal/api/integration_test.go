package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/redis/go-redis/v9"

	"redteam-swarm/control-plane/internal/bus"
	"redteam-swarm/control-plane/internal/hub"
	"redteam-swarm/control-plane/internal/store"
	"redteam-swarm/shared"
)

// Live integration test: needs the compose Redis+Postgres up. Opt in with RTS_IT=1.
func TestControlPlaneLive(t *testing.T) {
	if os.Getenv("RTS_IT") != "1" {
		t.Skip("set RTS_IT=1 (with Redis+Postgres up) to run the live integration test")
	}
	ctx := context.Background()
	pg := envOr("POSTGRES_URL", "postgres://rts:rts_postgres_dev_change_me@localhost:5433/redteam")
	rd := envOr("REDIS_URL", "redis://:rts_redis_dev_change_me@localhost:6380")

	st, err := store.Open(ctx, pg)
	if err != nil {
		t.Skipf("postgres not reachable: %v", err)
	}
	defer st.Close()
	b, err := bus.Open(rd)
	if err != nil {
		t.Skipf("redis open: %v", err)
	}
	if err := b.Ping(ctx); err != nil {
		b.Close()
		t.Skipf("redis not reachable: %v", err)
	}
	defer b.Close()

	h := hub.New(b)
	defer h.Close()
	apiSrv := New(st, b, h)
	apiSrv.SetWorkersEnabled(true) // enqueue path: this test asserts jobs land on streams
	srv := httptest.NewServer(apiSrv.Routes())
	defer srv.Close()

	opt, _ := redis.ParseURL(rd)
	rdb := redis.NewClient(opt)
	defer rdb.Close()

	// 0. Default (workers DISABLED) must be honest: no recon enqueue, scan stays 'created',
	//    and /dispatch reports 503 without flipping status to 'attacking' (CRIT-02).
	{
		offSrv := httptest.NewServer(New(st, b, h).Routes()) // workersEnabled defaults false
		defer offSrv.Close()
		beforeOff, _ := rdb.XLen(ctx, shared.JobStreams["Recon"]).Result()
		ob, _ := json.Marshal(map[string]any{"target": "http://localhost:3000", "authorized": true})
		oResp, oErr := http.Post(offSrv.URL+"/scans", "application/json", bytes.NewReader(ob))
		if oErr != nil {
			t.Fatal(oErr)
		}
		var offCreated map[string]any
		json.NewDecoder(oResp.Body).Decode(&offCreated)
		oResp.Body.Close()
		if oResp.StatusCode != 201 || offCreated["status"] != "created" ||
			offCreated["recon_queued"] != false || offCreated["workers_available"] != false {
			t.Fatalf("workers-disabled create: %d %v", oResp.StatusCode, offCreated)
		}
		if afterOff, _ := rdb.XLen(ctx, shared.JobStreams["Recon"]).Result(); afterOff != beforeOff {
			t.Fatalf("workers-disabled create enqueued a recon job: before=%d after=%d", beforeOff, afterOff)
		}
		offID, _ := offCreated["scan_id"].(string)
		dResp, dErr := http.Post(offSrv.URL+"/scans/"+offID+"/dispatch", "application/json", nil)
		if dErr != nil {
			t.Fatal(dErr)
		}
		var dBody map[string]any
		json.NewDecoder(dResp.Body).Decode(&dBody)
		dResp.Body.Close()
		if dResp.StatusCode != http.StatusServiceUnavailable || dBody["workers_available"] != false {
			t.Fatalf("workers-disabled dispatch: %d %v", dResp.StatusCode, dBody)
		}
		if sc, _ := st.GetScan(ctx, offID); sc.Status == "attacking" {
			t.Fatalf("workers-disabled dispatch flipped status to attacking")
		}
		_ = st.SetStatus(ctx, offID, "failed")
	}

	// 1. Create a scan -> 201 + id, and a recon job lands on tasks:recon (workers enabled).
	beforeLen, _ := rdb.XLen(ctx, shared.JobStreams["Recon"]).Result()

	body, _ := json.Marshal(map[string]any{"target": "http://localhost:3000", "authorized": true})
	resp, err := http.Post(srv.URL+"/scans", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var created map[string]any
	json.NewDecoder(resp.Body).Decode(&created)
	resp.Body.Close()
	scanID, _ := created["scan_id"].(string)
	if resp.StatusCode != 201 || scanID == "" {
		t.Fatalf("create scan failed: %d %v", resp.StatusCode, created)
	}

	afterLen, _ := rdb.XLen(ctx, shared.JobStreams["Recon"]).Result()
	if afterLen != beforeLen+1 {
		t.Fatalf("recon job not dispatched: before=%d after=%d", beforeLen, afterLen)
	}

	// 2. GET the scan back.
	gr, err := http.Get(srv.URL + "/scans/" + scanID)
	if err != nil {
		t.Fatal(err)
	}
	defer gr.Body.Close()
	if gr.StatusCode != 200 {
		t.Fatalf("get scan: %d", gr.StatusCode)
	}

	// 3. WebSocket fan-out: dial, publish an event, receive it.
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws/scan/" + scanID
	c, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	defer c.Close()
	time.Sleep(400 * time.Millisecond) // let the subscription's XREAD block

	ev := shared.Event{TS: time.Now().UTC().Format(time.RFC3339), Actor: "test",
		Kind: shared.EventProbe, ScanID: scanID, Data: map[string]any{"hello": "world"}}
	raw, _ := json.Marshal(ev)
	if err := rdb.XAdd(ctx, &redis.XAddArgs{Stream: shared.EventStream(scanID),
		Values: map[string]any{"event": raw}}).Err(); err != nil {
		t.Fatal(err)
	}

	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, msg, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("ws read: %v", err)
	}
	var got shared.Event
	if json.Unmarshal(msg, &got) != nil || got.Kind != shared.EventProbe || got.Actor != "test" {
		t.Fatalf("unexpected ws event: %s", msg)
	}

	// 4. Clean up the test stream + scan rows.
	rdb.Del(ctx, shared.EventStream(scanID))
	_ = st.SetStatus(ctx, scanID, "failed")
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
