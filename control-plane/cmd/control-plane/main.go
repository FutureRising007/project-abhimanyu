// control-plane — the Go orchestration backbone.
//
// Phase 3: scan lifecycle, surface-match dispatch to the per-squad Redis streams
// (tasks:<squad>), the in-memory attack graph + kill-chain BFS, token/time/request
// budgets with circuit breakers, and WebSocket fan-out of events:scan:{id}.
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"redteam-swarm/control-plane/internal/api"
	"redteam-swarm/control-plane/internal/bus"
	"redteam-swarm/control-plane/internal/hub"
	"redteam-swarm/control-plane/internal/store"
)

func main() {
	pgURL := env("POSTGRES_URL", "postgres://rts:rts_postgres_dev_change_me@localhost:5433/redteam")
	pgCtx, cancelPG := context.WithTimeout(context.Background(), 15*time.Second)
	st, err := store.Open(pgCtx, pgURL)
	cancelPG()
	if err != nil {
		log.Fatalf("control-plane: postgres: %v", err)
	}
	defer st.Close()

	redisURL := env("REDIS_URL", "redis://:rts_redis_dev_change_me@localhost:6380")
	b, err := bus.Open(redisURL)
	if err != nil {
		log.Fatalf("control-plane: %v", err)
	}
	defer b.Close()

	rdCtx, cancelRD := context.WithTimeout(context.Background(), 15*time.Second)
	pingErr := b.Ping(rdCtx)
	cancelRD()
	if pingErr != nil {
		log.Fatalf("control-plane: redis ping: %v", pingErr)
	}

	h := hub.New(b)
	srv := api.New(st, b, h)
	// Autonomous HTTP dispatch stays off unless real task workers are running; otherwise
	// POST /scans and /dispatch report honestly instead of enqueuing work nothing executes.
	srv.SetWorkersEnabled(env("RTS_WORKERS_ENABLED", "0") == "1")
	// Wire the scope proxy so POST /scans registers an approved target at the proxy's runtime
	// allow endpoint (no per-scan allowlist.yaml edit). Empty = dev/direct mode: the explicit
	// authorization gate on POST /scans still applies, but no proxy call is made.
	srv.SetScopeAuthorizer(env("SCOPE_PROXY_URL", ""), env("SCOPE_ADMIN_TOKEN", ""))

	addr := env("CONTROL_PLANE_ADDR", ":8080")
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           srv.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	serveErr := make(chan error, 1)
	go func() { serveErr <- httpSrv.ListenAndServe() }()
	log.Printf("control-plane listening on %s (pg=%s redis=%s)", addr, redactDSN(pgURL), redactDSN(redisURL))

	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("control-plane: http server: %v", err)
		}
	case <-ctx.Done():
		log.Printf("control-plane: shutdown signal received")
		// Stop per-scan budget consumers and close WS conns + cancel room subscriptions
		// before draining HTTP (and before the bus closes under them).
		srv.Close()
		h.Close()

		shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 15*time.Second)
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			log.Printf("control-plane: http shutdown: %v", err)
			_ = httpSrv.Close()
		}
		cancelShutdown()

		if err := <-serveErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("control-plane: http server: %v", err)
		}
		log.Printf("control-plane: shutdown complete")
	}
}

// redactDSN masks credentials in a URL DSN before logging; non-URL DSN strings
// are replaced by a generic placeholder so embedded passwords never reach logs.
func redactDSN(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return "<redacted dsn>"
	}
	if u.User != nil {
		u.User = url.UserPassword(u.User.Username(), "xxxxx")
	}
	q := u.Query()
	if q.Has("password") {
		q.Set("password", "xxxxx")
		u.RawQuery = q.Encode()
	}
	return u.String()
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
