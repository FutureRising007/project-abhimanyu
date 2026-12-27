package hub

import (
	"net/http/httptest"
	"testing"
)

func TestCheckOriginCommaSeparatedAllowlist(t *testing.T) {
	cases := []struct {
		name   string
		env    string
		origin string
		want   bool
	}{
		{"empty env allows any", "", "https://anything.example.com", true},
		{"wildcard allows any", "*", "https://anything.example.com", true},
		{"single match", "https://console.example.com", "https://console.example.com", true},
		{"single mismatch", "https://console.example.com", "https://evil.example.com", false},
		{"list matches first", "http://localhost:3001,https://demo.example.com", "http://localhost:3001", true},
		{"list matches second", "http://localhost:3001,https://demo.example.com", "https://demo.example.com", true},
		{"list with spaces matches", "http://localhost:3001,  https://demo.example.com ", "https://demo.example.com", true},
		{"list rejects unlisted origin", "http://localhost:3001,https://demo.example.com", "https://evil.example.com", false},
		{"demo accepts IPv4 loopback", "http://localhost:3001,http://127.0.0.1:3001", "http://127.0.0.1:3001", true},
		{"demo rejects another loopback port", "http://localhost:3001,http://127.0.0.1:3001", "http://127.0.0.1:3002", false},
		{"no Origin header allowed (CLI client)", "http://localhost:3001", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CORS_ALLOW_ORIGIN", tc.env)
			r := httptest.NewRequest("GET", "/ws/scan/x", nil)
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			if got := checkOrigin(r); got != tc.want {
				t.Fatalf("checkOrigin(env=%q, origin=%q) = %v, want %v", tc.env, tc.origin, got, tc.want)
			}
		})
	}
}
