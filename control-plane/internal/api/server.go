// Package api is the control-plane HTTP surface: scan lifecycle, the attack
// graph + kill-chains, findings, surface-match dispatch to the squad streams,
// and the WebSocket telemetry fan-out.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"

	"redteam-swarm/control-plane/internal/budget"
	"redteam-swarm/control-plane/internal/bus"
	"redteam-swarm/control-plane/internal/dispatch"
	"redteam-swarm/control-plane/internal/hub"
	"redteam-swarm/control-plane/internal/store"
	"redteam-swarm/control-plane/internal/synth"
	"redteam-swarm/shared"
)

const (
	maxCreateBodyBytes = 64 << 10 // 64 KiB
	maxURLLen          = 2048
	maxWSClients       = 200
	readCtxTimeout     = 20 * time.Second
	writeCtxTimeout    = 45 * time.Second
)

type Server struct {
	store          *store.Store
	bus            *bus.Bus
	hub            *hub.Hub
	rules          []dispatch.Rule
	budgets        *budget.Registry
	playbooksDir   string
	wsActive       atomic.Int32
	workersEnabled bool

	// Scope authorization: when set (from SCOPE_PROXY_URL + SCOPE_ADMIN_TOKEN), POST /scans
	// registers the approved target with the scope proxy's runtime allow endpoint so the swarm
	// can reach it without a per-scan allowlist.yaml edit. Empty scopeProxyURL = dev/direct mode
	// (no proxy to authorize against); the create still requires explicit operator authorization.
	scopeProxyURL   string
	scopeAdminToken string
	scopeClient     *http.Client

	// Budget metering runs in always-on per-scan consumers that tail the Redis event
	// stream directly (HIGH-05 Part C) — NOT off the hub's WS fan-out — so a headless run
	// with zero browser clients still meters tokens/requests. baseCtx bounds every consumer
	// goroutine to the server's lifetime; Close() cancels them all.
	baseCtx       context.Context
	baseCancel    context.CancelFunc
	budgetMu      sync.Mutex
	budgetCancels map[string]context.CancelFunc
}

func New(st *store.Store, b *bus.Bus, h *hub.Hub) *Server {
	baseCtx, baseCancel := context.WithCancel(context.Background())
	s := &Server{store: st, bus: b, hub: h, rules: dispatch.DefaultRules,
		budgets: budget.NewRegistry(), playbooksDir: synth.ResolvePlaybooksDir(),
		baseCtx: baseCtx, baseCancel: baseCancel, budgetCancels: map[string]context.CancelFunc{}}
	// NOTE: the budget breaker is fed by startBudgetConsumer (Redis stream), not by the hub
	// WS observer — feeding it from the hub metered nothing on headless runs and double-counted
	// when combined with a stream consumer. Hub.SetObserver stays available but unused here.
	return s
}

// Close stops all per-scan budget consumers. main.go calls it during graceful shutdown,
// before closing the bus.
func (s *Server) Close() {
	if s.baseCancel != nil {
		s.baseCancel()
	}
}

// startBudgetConsumer launches (at most once per scan) an always-on goroutine that tails the
// scan's telemetry stream and charges each event against the scan's budget meter, independent
// of any WebSocket client. On a breaker trip it emits a durable budget_stopped status event
// and records it in scans.meta, then stops. No-op when the bus is unconfigured.
func (s *Server) startBudgetConsumer(scanID string) {
	if s.bus == nil {
		return
	}
	s.budgetMu.Lock()
	if _, running := s.budgetCancels[scanID]; running {
		s.budgetMu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(s.baseCtx)
	s.budgetCancels[scanID] = cancel
	s.budgetMu.Unlock()

	ch, chCancel := s.bus.SubscribeFrom(ctx, scanID, "$")
	go func() {
		defer chCancel()
		defer func() {
			s.budgetMu.Lock()
			delete(s.budgetCancels, scanID)
			s.budgetMu.Unlock()
			cancel()
		}()
		// A metering panic must not kill the process.
		defer func() {
			if r := recover(); r != nil {
				log.Printf("control-plane: budget consumer for %s recovered from panic: %v", scanID, r)
			}
		}()
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-ch:
				if !ok {
					return
				}
				if okBudget, reason := s.budgets.ObserveFor(scanID, ev); !okBudget {
					s.onBudgetTripped(scanID, reason)
					return
				}
			}
		}
	}()
}

// onBudgetTripped records a breaker trip durably (stream event + scans.meta) so both the live
// ticker and a later report reflect it. Best-effort: failures are logged, never fatal.
func (s *Server) onBudgetTripped(scanID, reason string) {
	log.Printf("control-plane: budget breaker tripped for scan %s: %s", scanID, reason)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ev := shared.Event{
		TS: time.Now().UTC().Format(time.RFC3339Nano), Actor: "control-plane",
		Kind: shared.EventStatus, ScanID: scanID,
		Data: map[string]any{"phase": "budget_exceeded", "budget_stopped": true, "reason": reason},
	}
	if err := s.bus.PublishEvent(ctx, scanID, ev); err != nil {
		log.Printf("control-plane: publish budget-stop event for %s: %v", scanID, err)
	}
	if s.store != nil {
		if err := s.store.SetMetaKey(ctx, scanID, "budget", map[string]any{"stopped": true, "reason": reason}); err != nil {
			log.Printf("control-plane: record budget meta for %s: %v", scanID, err)
		}
	}
}

// SetWorkersEnabled governs whether HTTP endpoints enqueue autonomous task jobs. It is
// false by default: nothing in the repo consumes tasks:* yet, so POST /scans must not push
// a recon job it cannot execute and POST /dispatch must report 503 instead of counting
// XADD acks as "succeeded" and flipping the scan to 'attacking' while nothing runs (CRIT-02).
// main.go sets it from RTS_WORKERS_ENABLED=1; it does NOT affect the operator CLI flows.
func (s *Server) SetWorkersEnabled(v bool) { s.workersEnabled = v }

// SetScopeAuthorizer wires the scope proxy so an approved scan target is registered at
// POST /scans time. main.go sets it from SCOPE_PROXY_URL + SCOPE_ADMIN_TOKEN. With an empty
// url, authorization is skipped (dev/direct mode) but the explicit-authorization gate on
// POST /scans still applies.
func (s *Server) SetScopeAuthorizer(proxyURL, adminToken string) {
	s.scopeProxyURL = strings.TrimRight(strings.TrimSpace(proxyURL), "/")
	s.scopeAdminToken = strings.TrimSpace(adminToken)
	if s.scopeClient == nil {
		s.scopeClient = &http.Client{Timeout: 10 * time.Second,
			Transport: &http.Transport{Proxy: nil}} // never self-proxy the authorize call
	}
}

// authorizeTarget registers an operator-approved target host with the scope proxy's runtime
// allow endpoint. No-op (nil) when no proxy is configured (dev/direct mode). A configured
// proxy that refuses or errors returns an error so POST /scans fails closed rather than
// creating a scan the swarm cannot reach.
func (s *Server) authorizeTarget(ctx context.Context, target string) error {
	if s.scopeProxyURL == "" {
		log.Printf("control-plane: no scope proxy configured; skipping runtime authorization for %s", target)
		return nil
	}
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("target has no host to authorize")
	}
	port := 0
	if p := u.Port(); p != "" {
		if n, perr := strconv.Atoi(p); perr == nil {
			port = n
		}
	}
	payload, _ := json.Marshal(map[string]any{"host": u.Hostname(), "port": port})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		s.scopeProxyURL+"/__scope/allow", bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("build authorize request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+s.scopeAdminToken)
	resp, err := s.scopeClient.Do(req)
	if err != nil {
		return fmt.Errorf("scope proxy unreachable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<12))
		return fmt.Errorf("scope proxy refused target (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("POST /scans", s.createScan)
	mux.HandleFunc("GET /scans/{id}", s.getScan)
	mux.HandleFunc("GET /scans/{id}/graph", s.getGraph)
	mux.HandleFunc("GET /scans/{id}/chains", s.getChains)
	mux.HandleFunc("GET /scans/{id}/findings", s.getFindings)
	mux.HandleFunc("GET /scans/{id}/report", s.getReport)
	mux.HandleFunc("POST /scans/{id}/dispatch", s.dispatch)
	mux.HandleFunc("GET /ws/scan/{id}", s.ws)
	return withCORS(mux)
}

// withCORS lets the browser frontend (served from a different origin, e.g. :3001)
// read the JSON endpoints. Origin defaults to "*" (dev); set CORS_ALLOW_ORIGIN to
// lock it to the deployed frontend's origin. The WS path does its own origin check
// in the hub upgrader, so this is only about the fetch() endpoints.
func withCORS(next http.Handler) http.Handler {
	origin := os.Getenv("CORS_ALLOW_ORIGIN")
	if origin == "" {
		origin = "*"
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Comma-separated CORS_ALLOW_ORIGIN list: browsers reject a raw comma list in the
		// ACAO header, so reflect the caller's Origin only when it is in the allowlist.
		if strings.Contains(origin, ",") {
			reqOrigin := r.Header.Get("Origin")
			for _, cand := range strings.Split(origin, ",") {
				cand = strings.TrimSpace(cand)
				if cand == "" {
					continue
				}
				if cand == "*" {
					w.Header().Set("Access-Control-Allow-Origin", "*")
					break
				}
				if reqOrigin != "" && strings.EqualFold(reqOrigin, cand) {
					w.Header().Set("Access-Control-Allow-Origin", reqOrigin)
					break
				}
			}
		} else {
			w.Header().Set("Access-Control-Allow-Origin", origin)
		}
		w.Header().Set("Vary", "Origin")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Accept, Authorization")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{"service": "control-plane", "status": "ok",
		"ts": time.Now().UTC().Format(time.RFC3339), "squads": shared.Squads})
}

type createScanReq struct {
	Target      string `json:"target"`
	RepoURL     string `json:"repo_url"`
	Authorized  bool   `json:"authorized"`  // operator confirms they own / may test the target
	Attestation string `json:"attestation"` // optional free-text authorization note, recorded with the scan
}

const maxAttestationLen = 2048

func (s *Server) createScan(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxCreateBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	var in createScanReq
	if err := dec.Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body (max 64 KiB, fields: target, repo_url)"})
		return
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "request body must contain a single JSON object"})
		return
	}

	target := strings.TrimSpace(in.Target)
	repoURL := strings.TrimSpace(in.RepoURL)
	if !validHTTPURL(target) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "target must be a valid http or https URL (max 2048 chars)"})
		return
	}
	if repoURL != "" && !validHTTPURL(repoURL) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "repo_url must be a valid http or https URL (max 2048 chars)"})
		return
	}
	// Explicit, per-scan authorization is mandatory: the operator must confirm they own or are
	// authorized to test the target. This is the consent gate that replaces hand-editing the
	// allowlist, and it is required whether or not a scope proxy is wired.
	if !in.Authorized {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error": "authorization required: set \"authorized\": true to confirm you own or are " +
				"permitted to test this target"})
		return
	}
	attestation := strings.TrimSpace(in.Attestation)
	if len(attestation) > maxAttestationLen {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "attestation too long (max 2048 chars)"})
		return
	}

	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "store unavailable"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), writeCtxTimeout)
	defer cancel()

	// Authorize the target with the scope proxy BEFORE creating the scan, so a target the proxy
	// refuses (never-allow host, proxy down) never produces a scan the swarm cannot reach.
	if err := s.authorizeTarget(ctx, target); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error": "could not authorize target with the scope proxy: " + err.Error()})
		return
	}

	id, err := s.store.CreateScan(ctx, target, repoURL)
	if err != nil {
		writeErr(w, "create scan", err)
		return
	}
	// Record the operator's authorization with the scan (audit trail). Best-effort: a meta
	// write failure must not void an otherwise-created, authorized scan.
	if err := s.store.SetMetaKey(ctx, id, "consent", map[string]any{
		"authorized": true, "attestation": attestation, "target": target,
		"source_ip": clientIP(r), "ts": time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		log.Printf("control-plane: scan %s created but consent meta not recorded: %v", id, err)
	}
	// Start metering from scan creation so no pre-dispatch telemetry is missed and the meter
	// clock is anchored at creation, not at the first /dispatch (HIGH-05 Part C).
	s.startBudgetConsumer(id)

	if !s.workersEnabled {
		// Nothing consumes tasks:recon — do NOT enqueue a recon job (it would only grow the
		// stream) and do NOT claim recon has started. Leave the scan in 'created'. Operators
		// drive it with the scanner / run_scan CLIs (CRIT-02).
		writeJSON(w, http.StatusCreated, map[string]any{
			"scan_id": id, "status": "created",
			"recon_queued": false, "workers_available": false, "execution_available": false,
			"warning": "no autonomous task workers enabled; run the scanner/run_scan CLIs, " +
				"or set RTS_WORKERS_ENABLED=1 with task workers running",
		})
		return
	}

	if err := s.store.SetStatus(ctx, id, "recon"); err != nil {
		log.Printf("control-plane: scan %s created but failed to transition to recon: %v", id, err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error": "scan created but failed to start recon", "scan_id": id})
		return
	}

	// Kick recon: dispatch a seed job to the Recon squad's stream.
	resp := map[string]any{"scan_id": id, "status": "recon", "recon_queued": false,
		"workers_available": true}
	if s.bus == nil {
		log.Printf("control-plane: event bus not configured; recon job not queued for scan %s", id)
		resp["warning"] = "event bus not configured; recon job not queued"
	} else {
		stream, derr := s.bus.Dispatch(ctx, "Recon", shared.Job{
			ScanID:  id,
			Surface: shared.Surface{Kind: "Host", Value: target},
			Budget:  shared.Budget{MaxSeconds: 300},
		})
		if derr != nil {
			log.Printf("control-plane: recon dispatch for %s failed: %v", id, derr)
			resp["warning"] = "recon job could not be queued"
		} else {
			resp["recon_queued"] = true
			log.Printf("control-plane: scan %s created, recon seed -> %s", id, stream)
		}
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) getScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !isUUID(id) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid scan id"})
		return
	}
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "store unavailable"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), readCtxTimeout)
	defer cancel()
	sc, err := s.store.GetScan(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "scan not found"})
		} else {
			writeErr(w, "get scan", err)
		}
		return
	}
	writeJSON(w, 200, sc)
}

func (s *Server) getGraph(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.checkScan(w, r, id) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), readCtxTimeout)
	defer cancel()
	g, err := s.store.LoadGraph(ctx, id)
	if err != nil {
		writeErr(w, "load graph", err)
		return
	}
	n, e := g.Counts()
	writeJSON(w, 200, map[string]any{"nodes": g.Nodes(), "edges": g.Edges(),
		"node_count": n, "edge_count": e})
}

func (s *Server) getChains(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.checkScan(w, r, id) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), readCtxTimeout)
	defer cancel()
	g, err := s.store.LoadGraph(ctx, id)
	if err != nil {
		writeErr(w, "load graph", err)
		return
	}
	writeJSON(w, 200, map[string]any{"chains": g.KillChains(12)})
}

func (s *Server) getFindings(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.checkScan(w, r, id) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), readCtxTimeout)
	defer cancel()
	fs, err := s.store.Findings(ctx, id)
	if err != nil {
		writeErr(w, "findings", err)
		return
	}
	confirmed := 0
	for _, f := range fs {
		if f.Confidence == shared.ConfidenceConfirmed {
			confirmed++
		}
	}
	writeJSON(w, 200, map[string]any{"findings": fs, "total": len(fs), "confirmed": confirmed})
}

// getReport is the Phase-6 synthesis endpoint the frontend renders: deduped findings,
// assembled kill-chains, and the coverage scoreboard, in one payload.
func (s *Server) getReport(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !isUUID(id) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid scan id"})
		return
	}
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "store unavailable"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), readCtxTimeout)
	defer cancel()
	sc, err := s.store.GetScan(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "scan not found"})
		} else {
			writeErr(w, "get scan", err)
		}
		return
	}
	g, err := s.store.LoadGraph(ctx, id)
	if err != nil {
		writeErr(w, "load graph", err)
		return
	}
	fs, err := s.store.Findings(ctx, id)
	if err != nil {
		writeErr(w, "findings", err)
		return
	}
	catalog, err := synth.LoadPlaybookCatalog(s.playbooksDir)
	if err != nil {
		// Never silently serve a 200 report with an empty Swarm Hive when the playbook
		// catalog failed to load — surface the failure explicitly.
		log.Printf("control-plane: playbook catalog (%s): %v", s.playbooksDir, err)
		writeErr(w, "playbook catalog unavailable", err)
		return
	}
	// Latest per-playbook run outcomes let the scoreboard show CONTROL HELD vs DORMANT
	// (HIGH-09 Part B). A read failure here must not sink the whole report — fall back to
	// finding-only statuses.
	var runs map[string]synth.PlaybookRunInfo
	if raw, rerr := s.store.LatestPlaybookRuns(ctx, id); rerr != nil {
		log.Printf("control-plane: playbook runs for %s unavailable, using finding-only statuses: %v", id, rerr)
	} else {
		runs = make(map[string]synth.PlaybookRunInfo, len(raw))
		for pid, r := range raw {
			runs[pid] = synth.PlaybookRunInfo{Status: r.Status, Mode: r.Mode, OracleVerdict: r.OracleVerdict, Termination: r.Termination}
		}
	}
	writeJSON(w, 200, synth.BuildReportWithRuns(sc, fs, g.KillChains(12), catalog, runs))
}

// dispatch recomputes surface-matches from the current graph and pushes jobs to
// the squad streams. Returns what it dispatched.
func (s *Server) dispatch(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !isUUID(id) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid scan id"})
		return
	}
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "store unavailable"})
		return
	}
	if s.bus == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "dispatch unavailable: redis bus not configured"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), writeCtxTimeout)
	defer cancel()
	sc, err := s.store.GetScan(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "scan not found"})
		} else {
			writeErr(w, "get scan", err)
		}
		return
	}
	// Status state machine: never silently reset a terminal scan to 'attacking' (which
	// also clears finished_at in SetStatus) unless caller explicitly forces a re-run.
	if (sc.Status == "done" || sc.Status == "failed") && r.URL.Query().Get("force") != "true" {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": "scan is already " + sc.Status + " (pass ?force=true to dispatch another run)"})
		return
	}
	g, err := s.store.LoadGraph(ctx, id)
	if err != nil {
		writeErr(w, "load graph", err)
		return
	}
	// Lazily attach a budget consumer for scans created before this process started (or before
	// the consumer existed) — idempotent, so a scan created here just no-ops.
	s.startBudgetConsumer(id)
	jobs := dispatch.MatchGraph(id, g, s.rules)
	// Build (or reuse) this scan's budget breaker from the aggregated YAML caps the
	// matched jobs carry. When the breaker has tripped (telemetry pushed the scan past
	// its token/request/time budget), stop handing out new work — the whole point of
	// the circuit breaker.
	meter := s.budgets.Ensure(id, budget.AggregateJobs(jobs))

	if !s.workersEnabled {
		// No task workers consume tasks:* — report what WOULD match for transparency, but
		// enqueue nothing and leave the scan status untouched. 503, never a false
		// "succeeded"/"attacking" (CRIT-02).
		tok, req, elapsed, tripped := meter.Snapshot()
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"matched": len(jobs), "succeeded": 0, "workers_available": false,
			"dispatched": []map[string]any{},
			"budget": map[string]any{"tokens": tok, "requests": req,
				"elapsed_seconds": int(elapsed.Seconds()), "tripped": tripped},
			"error": "no autonomous task workers running; jobs not enqueued",
		})
		return
	}

	dispatched := []map[string]any{}
	succeeded := 0
	budgetStopped := false
	budgetReason := ""
	skipping := false // once true (budget tripped or ctx ended) every remaining job is accounted as skipped, never dropped
	for _, j := range jobs {
		squad := dispatch.SquadFor(j, s.rules)
		if !skipping {
			if ctx.Err() != nil {
				log.Printf("control-plane: dispatch for %s stopped early: %v", id, ctx.Err())
				skipping = true
			} else if ok, reason := meter.Check(); !ok {
				budgetStopped = true
				budgetReason = reason
				skipping = true
				log.Printf("control-plane: dispatch for %s halted by budget breaker: %s", id, reason)
			}
		}
		if skipping {
			why := "dispatch context ended before enqueue"
			if budgetStopped {
				why = "budget breaker tripped: " + budgetReason
			}
			dispatched = append(dispatched, map[string]any{
				"playbook": j.PlaybookHint, "squad": squad, "node": j.NodeID, "skipped": why})
			continue
		}
		stream, derr := s.bus.Dispatch(ctx, squad, j)
		if derr == nil {
			succeeded++
		}
		dispatched = append(dispatched, map[string]any{
			"playbook": j.PlaybookHint, "squad": squad, "node": j.NodeID,
			"stream": stream, "error": errString(derr)})
	}

	tok, req, elapsed, tripped := meter.Snapshot()
	budgetView := map[string]any{"tokens": tok, "requests": req,
		"elapsed_seconds": int(elapsed.Seconds()), "tripped": tripped}

	// Budget halt with nothing enqueued: 429 (rate/budget exhausted), never a silent 200,
	// and never flip the scan to 'attacking' (HIGH-05 Part D).
	if budgetStopped && succeeded == 0 {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"matched": len(jobs), "succeeded": 0, "budget_stopped": true,
			"dispatched": dispatched, "budget": budgetView,
			"error": "budget breaker tripped: " + budgetReason})
		return
	}
	if len(jobs) > 0 && succeeded == 0 && !budgetStopped {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"matched": len(jobs), "succeeded": succeeded, "dispatched": dispatched,
			"budget": budgetView, "error": "all matched jobs failed to enqueue"})
		return
	}
	if succeeded > 0 {
		if err := s.store.SetStatus(ctx, id, "attacking"); err != nil {
			writeErr(w, "update scan status", err)
			return
		}
	}
	resp := map[string]any{"matched": len(jobs), "succeeded": succeeded,
		"dispatched": dispatched, "budget": budgetView, "budget_stopped": budgetStopped}
	if budgetStopped && succeeded > 0 {
		resp["partial"] = true
		resp["error"] = fmt.Sprintf(
			"partial dispatch: budget breaker tripped after %d job(s) (%s)", succeeded, budgetReason)
	}
	writeJSON(w, 200, resp)
}

func (s *Server) ws(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !isUUID(id) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid scan id"})
		return
	}
	if s.hub == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "websocket hub unavailable"})
		return
	}
	// Verify scan exists BEFORE upgrading so random UUIDs cannot spawn rooms, dedicated
	// Redis subscriptions, and goroutines held open until disconnect.
	if !s.checkScan(w, r, id) {
		return
	}
	if s.wsActive.Add(1) > maxWSClients {
		s.wsActive.Add(-1)
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "too many concurrent websocket connections"})
		return
	}
	defer s.wsActive.Add(-1)
	s.hub.ServeWS(w, r, id)
}

// ---- helpers ---- //

// checkScan validates {id} syntax and existence before handlers read sub-resources.
func (s *Server) checkScan(w http.ResponseWriter, r *http.Request, id string) bool {
	if !isUUID(id) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid scan id"})
		return false
	}
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "store unavailable"})
		return false
	}
	ctx, cancel := context.WithTimeout(r.Context(), readCtxTimeout)
	defer cancel()
	if _, err := s.store.GetScan(ctx, id); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "scan not found"})
		} else {
			writeErr(w, "get scan", err)
		}
		return false
	}
	return true
}

// isUUID reports whether s is a standard 36-character hyphenated hexadecimal UUID.
func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch i {
		case 8, 13, 18, 23:
			if s[i] != '-' {
				return false
			}
		default:
			if !isHex(s[i]) {
				return false
			}
		}
	}
	return true
}

func isHex(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func validHTTPURL(raw string) bool {
	if raw == "" || len(raw) > maxURLLen {
		return false
	}
	if strings.IndexFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	return u.Hostname() != ""
}

// clientIP returns the caller's IP (host part of RemoteAddr) for the consent audit record.
// RemoteAddr is used rather than a client-supplied X-Forwarded-For so the recorded value
// cannot be spoofed by the request itself.
func clientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(v); err != nil {
		log.Printf("control-plane: encode JSON response: %v", err)
		code = http.StatusInternalServerError
		buf.Reset()
		_ = json.NewEncoder(&buf).Encode(map[string]any{"error": "internal error"})
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(buf.Bytes())
}

func writeErr(w http.ResponseWriter, what string, err error) {
	log.Printf("control-plane: %s: %v", what, err)
	writeJSON(w, http.StatusInternalServerError, map[string]any{"error": what + ": internal error"})
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
