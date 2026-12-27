package api

import (
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"redteam-swarm/control-plane/internal/bus"
	"redteam-swarm/control-plane/internal/hub"
)

const validTestUUID = "11111111-2222-4333-8444-555555555555"

func TestInvalidScanIDAcrossRoutes(t *testing.T) {
	t.Setenv("CORS_ALLOW_ORIGIN", "")
	h := New(nil, nil, hub.New(nil)).Routes()

	ids := []string{
		"not-a-uuid",
		"123",
		"11111111-1111-1111-1111-11111111111",   // 35 chars
		"11111111-1111-1111-1111-11111111111zz", // 38 chars
		"11111111_1111_1111_1111_111111111111",  // underscores instead of hyphens
		"g1111111-1111-1111-1111-111111111111",  // 36 chars, non-hex 'g'
	}

	routes := []struct{ method, tmpl string }{
		{http.MethodGet, "/scans/%s"},
		{http.MethodGet, "/scans/%s/graph"},
		{http.MethodGet, "/scans/%s/chains"},
		{http.MethodGet, "/scans/%s/findings"},
		{http.MethodGet, "/scans/%s/report"},
		{http.MethodPost, "/scans/%s/dispatch"},
		{http.MethodGet, "/ws/scan/%s"},
	}

	for _, id := range ids {
		if isUUID(id) {
			t.Fatalf("test bug: %q unexpectedly passes isUUID", id)
		}
		for _, rt := range routes {
			path := strings.ReplaceAll(rt.tmpl, "%s", id)
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(rt.method, path, nil)
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s %s: status = %d, want 400 (body=%s)", rt.method, path, rec.Code, rec.Body.String())
			}
			var body map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("%s: response is not valid JSON: %v", path, err)
			}
			if body["error"] != "invalid scan id" {
				t.Fatalf("%s: error = %v, want 'invalid scan id'", path, body["error"])
			}
		}
	}
}

func TestCreateScanValidationWithNilStore(t *testing.T) {
	t.Setenv("CORS_ALLOW_ORIGIN", "")
	h := New(nil, nil, nil).Routes()

	bigRepo := strings.Repeat("a", 70*1024) // pushes body over 64 KiB
	longTarget := "http://example.com/" + strings.Repeat("a", 2100)

	badBodies := map[string]string{
		"empty body":         "",
		"whitespace body":    "   \n\t ",
		"truncated json":     `{"target":`,
		"json array":         `[]`,
		"json string":        `"http://example.com"`,
		"json number":        `123`,
		"json null":          `null`,
		"trailing object":    `{"target":"http://example.com"} {"target":"http://other.com"}`,
		"trailing value":     `{"target":"http://example.com"} true`,
		"trailing garbage":   `{"target":"http://example.com"}xyz`,
		"oversized body":     `{"target":"http://example.com","repo_url":"` + bigRepo + `"}`,
		"spaces target":      `{"target":"   "}`,
		"empty target":       `{"target":""}`,
		"missing target":     `{"repo_url":"https://github.com/a/b"}`,
		"ftp target":         `{"target":"ftp://example.com"}`,
		"file target":        `{"target":"file:///etc/passwd"}`,
		"no scheme target":   `{"target":"example.com"}`,
		"hostless target":    `{"target":"http://"}`,
		"inner space target": `{"target":"http://exa mple.com"}`,
		"newline in target":  `{"target":"http://example.com\n.evil.test"}`,
		"too long target":    `{"target":"` + longTarget + `"}`,
		"bad repo_url":       `{"target":"http://example.com","repo_url":"ftp://x"}`,
		"unknown field":      `{"target":"http://example.com","remediation":"patch it"}`,
		"wrong type target":  `{"target":12345}`,
		"maxbytes trailing":  `{"target":"http://example.com"}` + strings.Repeat(" ", 70*1024),
	}

	for name, body := range badBodies {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/scans", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status = %d, want 400 (body=%s)", name, rec.Code, rec.Body.String())
		}
		var parsed map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
			t.Fatalf("%s: non-JSON 400 response: %v (%s)", name, err, rec.Body.String())
		}
		if _, ok := parsed["error"]; !ok {
			t.Fatalf("%s: 400 body missing error key: %v", name, parsed)
		}
	}

	// Valid, authorized bodies pass input validation + the consent gate, then hit the
	// nil-store 503 guard.
	for _, good := range []string{
		`{"target":"http://localhost:3000","authorized":true}`,
		`{"target":"  https://example.com/app?x=1  ","repo_url":"https://github.com/org/repo","authorized":true}`,
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/scans", strings.NewReader(good))
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("valid body %s with nil store: status = %d, want 503 (body=%s)", good, rec.Code, rec.Body.String())
		}
	}

	// A valid target WITHOUT explicit authorization is refused by the consent gate (403),
	// before the store is ever consulted.
	for _, name := range []string{
		`{"target":"http://localhost:3000"}`,
		`{"target":"http://localhost:3000","authorized":false}`,
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/scans", strings.NewReader(name))
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("unauthorized body %s: status = %d, want 403 (body=%s)", name, rec.Code, rec.Body.String())
		}
	}
}

func TestNilDependenciesReturnClean503NoPanic(t *testing.T) {
	t.Setenv("CORS_ALLOW_ORIGIN", "")

	// Store nil, bus non-nil (lazy client that is never dialed) -> dispatch hits store/bus guard cleanly.
	lazyBus, err := bus.Open("redis://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	defer lazyBus.Close()

	cases := []struct {
		name string
		srv  *Server
		meth string
		path string
		want int
	}{
		{"dispatch both nil", New(nil, nil, nil), http.MethodPost, "/scans/" + validTestUUID + "/dispatch", 503},
		{"dispatch nil store nonnil bus", New(nil, lazyBus, nil), http.MethodPost, "/scans/" + validTestUUID + "/dispatch", 503},
		{"get scan nil store", New(nil, nil, nil), http.MethodGet, "/scans/" + validTestUUID, 503},
		{"graph nil store", New(nil, nil, nil), http.MethodGet, "/scans/" + validTestUUID + "/graph", 503},
		{"chains nil store", New(nil, nil, nil), http.MethodGet, "/scans/" + validTestUUID + "/chains", 503},
		{"findings nil store", New(nil, nil, nil), http.MethodGet, "/scans/" + validTestUUID + "/findings", 503},
		{"report nil store", New(nil, nil, nil), http.MethodGet, "/scans/" + validTestUUID + "/report", 503},
		{"ws valid uuid nil hub", New(nil, nil, nil), http.MethodGet, "/ws/scan/" + validTestUUID, 503},
		{"healthz always live", New(nil, nil, nil), http.MethodGet, "/healthz", 200},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			tc.srv.Routes().ServeHTTP(rec, httptest.NewRequest(tc.meth, tc.path, nil))
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d (body=%s)", rec.Code, tc.want, rec.Body.String())
			}
			var body map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("response not valid JSON: %v (%s)", err, rec.Body.String())
			}
			if tc.want == 503 {
				if _, ok := body["error"]; !ok {
					t.Fatalf("503 body missing error field: %v", body)
				}
			}
		})
	}

	// healthz payload keeps its documented keys even with nil store/bus.
	rec := httptest.NewRecorder()
	New(nil, nil, nil).Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	var hz map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &hz)
	for _, k := range []string{"service", "status", "ts", "squads"} {
		if _, ok := hz[k]; !ok {
			t.Fatalf("healthz missing %q key: %v", k, hz)
		}
	}
}

func TestWriteJSONMarshalErrorReturns500JSON(t *testing.T) {
	for _, badVal := range []any{math.NaN(), math.Inf(1)} {
		rec := httptest.NewRecorder()
		writeJSON(rec, 200, map[string]any{"value": badVal})
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("NaN encode: status = %d, want 500", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("Content-Type = %q, want application/json", ct)
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("500 body is not valid JSON: %v (%q)", err, rec.Body.String())
		}
		if body["error"] == nil {
			t.Fatalf("500 body missing error: %v", body)
		}
	}

	// Happy path status code and JSON body are preserved.
	rec := httptest.NewRecorder()
	writeJSON(rec, 201, map[string]any{"scan_id": validTestUUID, "status": "recon"})
	if rec.Code != 201 {
		t.Fatalf("happy path status = %d, want 201", rec.Code)
	}
	var ok map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &ok); err != nil || ok["scan_id"] != validTestUUID {
		t.Fatalf("unexpected happy body: %v %v", ok, err)
	}
}

func TestWriteErrDoesNotLeakInternalErrorText(t *testing.T) {
	rec := httptest.NewRecorder()
	secretDetail := `pq: password authentication failed for user "rts" at 10.0.0.5`
	writeErr(rec, "get scan", errors.New(secretDetail))

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "password") || strings.Contains(rec.Body.String(), "10.0.0.5") {
		t.Fatalf("writeErr leaked driver details to client: %s", rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["error"] == nil {
		t.Fatalf("writeErr body invalid: %v (%s)", err, rec.Body.String())
	}
}

func TestIsUUID(t *testing.T) {
	valid := []string{
		"11111111-2222-4333-8444-555555555555",
		"00000000-0000-0000-0000-000000000000",
		"ABCDEF12-3456-7890-ABCD-EF1234567890",
	}
	for _, s := range valid {
		if !isUUID(s) {
			t.Fatalf("expected %q to be a UUID", s)
		}
	}
	invalid := []string{
		"",
		"not-a-uuid",
		"11111111-2222-4333-8444-55555555555",   // 35
		"11111111-2222-4333-8444-5555555555555", // 37
		"11111111-2222-4333-8444-55555555555g",  // non-hex g
		"111111112222-4333-8444-555555555555",   // missing hyphen
	}
	for _, s := range invalid {
		if isUUID(s) {
			t.Fatalf("expected %q to be invalid", s)
		}
	}
}
