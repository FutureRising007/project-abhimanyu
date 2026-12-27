package main

import (
	"strings"
	"testing"
)

func TestRedactDSN(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		secrets []string
		wantSub string
	}{
		{
			name:    "postgres url with password",
			in:      "postgres://rts:supersecretpw@localhost:5433/redteam",
			secrets: []string{"supersecretpw"},
			wantSub: "rts:xxxxx@localhost:5433/redteam",
		},
		{
			name:    "redis url with password only",
			in:      "redis://:redispw123@127.0.0.1:6380/0",
			secrets: []string{"redispw123"},
			wantSub: ":xxxxx@127.0.0.1:6380/0",
		},
		{
			name:    "url encoded password",
			in:      "postgres://u:p%40ss%3Aword@db:5432/app",
			secrets: []string{"p%40ss", "ss:word", "p@ss"},
			wantSub: "u:xxxxx@db:5432/app",
		},
		{
			name:    "password query parameter",
			in:      "postgres://localhost:5432/db?user=rts&password=qsecret",
			secrets: []string{"qsecret"},
			wantSub: "password=xxxxx",
		},
		{
			name:    "keyword dsn fallback",
			in:      "host=localhost user=rts password=kwSecret99 dbname=redteam",
			secrets: []string{"kwSecret99"},
			wantSub: "redacted",
		},
		{
			name:    "unparseable string",
			in:      "://bad url with pass=leakme",
			secrets: []string{"leakme"},
			wantSub: "redacted",
		},
		{
			name:    "url without credentials unchanged",
			in:      "redis://localhost:6380",
			secrets: nil,
			wantSub: "redis://localhost:6380",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := redactDSN(tc.in)
			if got == "" {
				t.Fatal("redactDSN returned empty string")
			}
			for _, s := range tc.secrets {
				if strings.Contains(got, s) {
					t.Fatalf("redactDSN(%q) leaked secret %q: %s", tc.in, s, got)
				}
			}
			if !strings.Contains(got, tc.wantSub) {
				t.Fatalf("redactDSN(%q) = %q, want substring %q", tc.in, got, tc.wantSub)
			}
		})
	}
}
