package synth

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParsePlaybookMetaEscapedQuotesAndComments(t *testing.T) {
	raw := []byte("id: 'custom-1'\nsquad: WebExploit\nowasp_ref: 'A01''s Injection: note' # trailing\n")
	m := ParsePlaybookMeta(raw)
	if m.ID != "custom-1" || m.OWASPRef != "A01's Injection: note" {
		t.Fatalf("yaml.v3 scalar parse mismatch: %+v", m)
	}
	if bad := ParsePlaybookMeta([]byte("id: [unclosed")); bad.ID != "" {
		t.Fatalf("malformed YAML must return empty meta, got %+v", bad)
	}
}

func TestLoadPlaybookCatalogDedupAndSquadValidation(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "a.yaml"), []byte("id: same\nsquad: WebExploit\n"), 0o644)
	os.WriteFile(filepath.Join(d, "b.yaml"), []byte("id: same\nsquad: Identity\n"), 0o644)
	os.WriteFile(filepath.Join(d, "c.yaml"), []byte("id: badsquad\nsquad: NotASquad\n"), 0o644)
	cat, err := LoadPlaybookCatalog(d)
	if err != nil {
		t.Fatal(err)
	}
	if len(cat) != 1 || cat[0].ID != "same" || cat[0].Squad != "WebExploit" {
		t.Fatalf("expected 1 deduped valid-squad entry, got %+v", cat)
	}

	// Non-empty YAML directory where all files fail must return an error, not silent [].
	badDir := t.TempDir()
	os.WriteFile(filepath.Join(badDir, "x.yaml"), []byte("nope: ["), 0o644)
	if _, err := LoadPlaybookCatalog(badDir); err == nil {
		t.Fatal("expected error when all YAML files fail to parse")
	}
}

func TestResolvePlaybooksDirFindsFromNestedWorkingDir(t *testing.T) {
	t.Setenv("RTS_PLAYBOOKS_DIR", "")
	// t.Chdir into a nested subdir of a temp repo layout containing playbooks/
	root := t.TempDir()
	pdir := filepath.Join(root, "playbooks")
	if err := os.MkdirAll(pdir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "control-plane", "cmd", "control-plane"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pdir, "p.yaml"), []byte("id: p\nsquad: Identity\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(filepath.Join(root, "control-plane", "cmd", "control-plane"))

	got := ResolvePlaybooksDir()
	absWant, _ := filepath.Abs(pdir)
	if got != absWant {
		t.Fatalf("ResolvePlaybooksDir = %q, want %q", got, absWant)
	}
}
