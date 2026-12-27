package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// The browser frontend is served from a different origin, so the JSON endpoints
// must carry Access-Control-Allow-Origin and answer the OPTIONS preflight.
func TestCORSHeadersOnGet(t *testing.T) {
	t.Setenv("CORS_ALLOW_ORIGIN", "")
	h := New(nil, nil, nil).Routes() // healthz needs no store
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("healthz status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("ACAO = %q, want *", got)
	}
}

func TestCORSPreflight(t *testing.T) {
	t.Setenv("CORS_ALLOW_ORIGIN", "")
	h := New(nil, nil, nil).Routes()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodOptions, "/scans/abc/report", nil))

	if rec.Code != http.StatusNoContent {
		t.Fatalf("preflight status = %d, want 204", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("ACAO = %q, want *", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Methods"); got == "" {
		t.Fatal("missing Access-Control-Allow-Methods")
	}
}

func TestCORSCustomOrigin(t *testing.T) {
	t.Setenv("CORS_ALLOW_ORIGIN", "https://console.example.com")
	h := New(nil, nil, nil).Routes()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("healthz status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://console.example.com" {
		t.Fatalf("ACAO = %q, want https://console.example.com", got)
	}
}

func TestCORSCommaSeparatedAllowlist(t *testing.T) {
	t.Setenv("CORS_ALLOW_ORIGIN", "http://localhost:3001, https://demo.example.com")
	h := New(nil, nil, nil).Routes()

	// Listed origin is reflected individually (never a raw comma-separated ACAO header).
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("Origin", "https://demo.example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://demo.example.com" {
		t.Fatalf("ACAO for listed origin = %q, want https://demo.example.com", got)
	}

	// Unlisted origin gets NO Access-Control-Allow-Origin header.
	bad := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	bad.Header.Set("Origin", "https://evil.example.com")
	brec := httptest.NewRecorder()
	h.ServeHTTP(brec, bad)
	if got := brec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("ACAO for unlisted origin = %q, want empty", got)
	}
}

func TestCORSDemoLoopbackOrigins(t *testing.T) {
	t.Setenv("CORS_ALLOW_ORIGIN", "http://localhost:3001,http://127.0.0.1:3001")
	h := New(nil, nil, nil).Routes()
	for origin, want := range map[string]string{
		"http://localhost:3001": "http://localhost:3001",
		"http://127.0.0.1:3001": "http://127.0.0.1:3001",
		"http://127.0.0.1:3002": "",
	} {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != want {
			t.Errorf("origin %q: got %q, want %q", origin, got, want)
		}
	}
}
