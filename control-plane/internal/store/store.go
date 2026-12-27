// Package store is the Postgres access layer (pgx) for the control plane. The
// Python side writes scans/nodes/edges/findings; the control plane reads the
// graph for path-finding + surface-match and serves findings to the frontend.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"redteam-swarm/control-plane/internal/graph"
	"redteam-swarm/shared"
)

// ErrInvalidStatus is returned by SetStatus for a status outside the schema CHECK set.
var ErrInvalidStatus = errors.New("store: invalid scan status")

var allowedStatuses = map[string]bool{
	"created":      true,
	"recon":        true,
	"attacking":    true,
	"synthesizing": true,
	"done":         true,
	"failed":       true,
}

type Store struct{ pool *pgxpool.Pool }

func Open(ctx context.Context, url string) (*Store, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("store: connect: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("store: ping: %w", err)
	}
	return &Store{pool: pool}, nil
}

func (s *Store) Close() { s.pool.Close() }

// Scan is a row of the scans table.
type Scan struct {
	ID      string `json:"id"`
	Target  string `json:"target"`
	RepoURL string `json:"repo_url,omitempty"`
	Status  string `json:"status"`
}

func (s *Store) CreateScan(ctx context.Context, target, repoURL string) (string, error) {
	var id string
	err := s.pool.QueryRow(ctx,
		`INSERT INTO scans (target, repo_url, status) VALUES ($1, NULLIF($2,''), 'created') RETURNING id::text`,
		target, repoURL).Scan(&id)
	return id, err
}

func (s *Store) SetStatus(ctx context.Context, id, status string) error {
	if !allowedStatuses[status] {
		return fmt.Errorf("%w: %q", ErrInvalidStatus, status)
	}
	tag, err := s.pool.Exec(ctx, `UPDATE scans SET status=$2,
		finished_at = CASE WHEN $2 IN ('done','failed') THEN now() ELSE NULL END
		WHERE id=$1`, id, status)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

// SetMetaKey merges one key into scans.meta (JSONB) without touching status or other keys.
// Used to record out-of-band facts such as a budget breaker tripping (HIGH-05 Part C).
func (s *Store) SetMetaKey(ctx context.Context, id, key string, val any) error {
	raw, err := json.Marshal(val)
	if err != nil {
		return fmt.Errorf("store: marshal meta %q: %w", key, err)
	}
	_, err = s.pool.Exec(ctx,
		`UPDATE scans SET meta = jsonb_set(COALESCE(meta,'{}'::jsonb), ARRAY[$2], $3::jsonb, true) WHERE id=$1`,
		id, key, string(raw))
	return err
}

func (s *Store) GetScan(ctx context.Context, id string) (Scan, error) {
	var sc Scan
	var repo *string
	err := s.pool.QueryRow(ctx,
		`SELECT id::text, target, repo_url, status FROM scans WHERE id=$1`, id).
		Scan(&sc.ID, &sc.Target, &repo, &sc.Status)
	if repo != nil {
		sc.RepoURL = *repo
	}
	return sc, err
}

// InsertNode adds a node and returns its generated UUID.
func (s *Store) InsertNode(ctx context.Context, scanID string, n graph.Node) (string, error) {
	attrs, _ := json.Marshal(n.Attrs)
	if len(attrs) == 0 {
		attrs = []byte("{}")
	}
	var id string
	err := s.pool.QueryRow(ctx,
		`INSERT INTO nodes (scan_id, kind, value, attrs) VALUES ($1,$2,$3,$4) RETURNING id::text`,
		scanID, n.Kind, n.Value, attrs).Scan(&id)
	return id, err
}

func (s *Store) InsertEdge(ctx context.Context, scanID, src, dst, relation string) error {
	_, err := s.pool.Exec(ctx,
		`INSERT INTO edges (scan_id, src, dst, relation) VALUES ($1,$2,$3,$4)`,
		scanID, src, dst, relation)
	return err
}

// LoadGraph builds the in-memory graph for a scan from Postgres.
func (s *Store) LoadGraph(ctx context.Context, scanID string) (*graph.Graph, error) {
	g := graph.New()
	rows, err := s.pool.Query(ctx, `SELECT id::text, kind, COALESCE(value,''), attrs FROM nodes WHERE scan_id=$1 ORDER BY id`, scanID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var n graph.Node
		var attrs []byte
		if err := rows.Scan(&n.ID, &n.Kind, &n.Value, &attrs); err != nil {
			rows.Close()
			return nil, err
		}
		_ = json.Unmarshal(attrs, &n.Attrs)
		g.AddNode(n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	erows, err := s.pool.Query(ctx, `SELECT id::text, src::text, dst::text, relation, attrs FROM edges WHERE scan_id=$1 ORDER BY id`, scanID)
	if err != nil {
		return nil, err
	}
	defer erows.Close()
	for erows.Next() {
		var e graph.Edge
		var eattrs []byte
		if err := erows.Scan(&e.ID, &e.Src, &e.Dst, &e.Relation, &eattrs); err != nil {
			return nil, err
		}
		if len(eattrs) > 0 {
			if err := json.Unmarshal(eattrs, &e.Attrs); err != nil {
				log.Printf("store: edge %s invalid attrs JSONB: %v", e.ID, err)
			}
		}
		g.AddEdge(e)
	}
	return g, erows.Err()
}

// Findings returns all findings for a scan (newest first, deterministic id tie-break).
func (s *Store) Findings(ctx context.Context, scanID string) ([]shared.Finding, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id::text, type, squad, confidence, location, evidence, oracle_result, owasp_ref, created_at, chain_id::text
		 FROM findings WHERE scan_id=$1 ORDER BY created_at DESC, id DESC`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []shared.Finding{} // non-nil: /findings and /report emit [] not null
	for rows.Next() {
		var f shared.Finding
		var loc, ev, oracle []byte
		var owasp, chainID *string
		var createdAt time.Time
		if err := rows.Scan(&f.ID, &f.Type, &f.Squad, &f.Confidence, &loc, &ev, &oracle, &owasp, &createdAt, &chainID); err != nil {
			return nil, err
		}
		f.ScanID = scanID
		f.CreatedAt = createdAt.UTC().Format(time.RFC3339Nano)
		if chainID != nil {
			f.ChainID = *chainID
		}
		if err := json.Unmarshal(loc, &f.Location); err != nil {
			log.Printf("store: finding %s (scan %s): invalid location JSONB, using zero value: %v", f.ID, scanID, err)
			f.Location = shared.Location{}
		}
		f.Evidence = redactEvidence(unmarshalEvidence(ev, f.ID))
		if len(oracle) > 0 && string(oracle) != "null" {
			if err := json.Unmarshal(oracle, &f.OracleResult); err != nil {
				log.Printf("store: finding %s (scan %s): invalid oracle_result JSONB, ignoring oracle result: %v", f.ID, scanID, err)
				f.OracleResult = nil
			}
		}
		if owasp != nil {
			f.OWASPRef = *owasp
		}
		// Legacy rows admitted before constraint validation (NOT VALID migration) must not
		// be reported as 'confirmed' without a real passing oracle — demote on the returned
		// copy only (never rewrite historical DB rows silently or discard evidence).
		if f.Confidence == shared.ConfidenceConfirmed {
			if err := f.Validate(); err != nil {
				log.Printf("store: finding %s (scan %s): demoting legacy invalid 'confirmed' on read: %v", f.ID, scanID, err)
				f.Confidence = shared.ConfidencePotential
			}
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// PlaybookRunStatus is the latest recorded outcome of one playbook for a scan.
type PlaybookRunStatus struct {
	PlaybookID    string
	Status        string // started | completed | error | budget_stopped
	Mode          string
	OracleVerdict *string // pass | fail | inconclusive | nil
	Termination   string
}

// LatestPlaybookRuns returns the most recent run per playbook for a scan, so the scoreboard
// can show CONTROL HELD / ERROR / BUDGET HALT instead of inferring coverage from missing
// findings (HIGH-09 Part B). If the playbook_runs table does not exist yet (a Postgres volume
// created before this migration), it degrades to an empty map so /report never 500s.
func (s *Store) LatestPlaybookRuns(ctx context.Context, scanID string) (map[string]PlaybookRunStatus, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT DISTINCT ON (playbook_id) playbook_id, status, mode, oracle_verdict, COALESCE(detail, '')
		 FROM playbook_runs WHERE scan_id=$1
		 ORDER BY playbook_id, started_at DESC, id DESC`, scanID)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "42P01" { // undefined_table
			log.Printf("store: playbook_runs table not present yet (scan %s) — scoreboard falls back to finding-only statuses", scanID)
			return map[string]PlaybookRunStatus{}, nil
		}
		return nil, err
	}
	defer rows.Close()
	out := map[string]PlaybookRunStatus{}
	for rows.Next() {
		var r PlaybookRunStatus
		var detail string
		if err := rows.Scan(&r.PlaybookID, &r.Status, &r.Mode, &r.OracleVerdict, &detail); err != nil {
			return nil, err
		}
		var outcome struct {
			Termination string `json:"termination"`
		}
		if json.Unmarshal([]byte(detail), &outcome) == nil {
			r.Termination = outcome.Termination
		}
		out[r.PlaybookID] = r
	}
	return out, rows.Err()
}

// unmarshalEvidence decodes evidence field-by-field when possible so one wrongly-typed
// field never wipes out otherwise-valid evidence fields (request/response/snippet/notes).
func unmarshalEvidence(raw []byte, findingID string) shared.Evidence {
	var out shared.Evidence
	if len(raw) == 0 {
		return out
	}
	if err := json.Unmarshal(raw, &out); err == nil {
		return out
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		log.Printf("store: finding %s: invalid evidence JSONB, using zero value: %v", findingID, err)
		return out
	}
	_ = json.Unmarshal(fields["request"], &out.Request)
	_ = json.Unmarshal(fields["response"], &out.Response)
	_ = json.Unmarshal(fields["snippet"], &out.Snippet)
	_ = json.Unmarshal(fields["notes"], &out.Notes)
	log.Printf("store: finding %s: partially decoded evidence JSONB (one or more fields had unexpected types)", findingID)
	return out
}

var (
	sensitiveEvidenceHeader = regexp.MustCompile(`(?im)^((?:proxy-)?authorization|(?:set-)?cookie|x-api-key|x-auth-token|api-key):[^\r\n]*`)
	sensitiveEvidenceField  = regexp.MustCompile(`(?i)(\b[\w.-]*(?:password|passwd|token|secret|api[_-]?key|credential|session[_-]?id)[\w.-]*["']?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|'[^']*'|[^\s&,;}<]+)`)
	sensitiveEvidenceAuth   = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[^\s"',;}<]+`)
)

// Protect older stored exchanges too. Preserve their original records in Postgres.
func redactEvidence(e shared.Evidence) shared.Evidence {
	mask := func(value string) string {
		value = sensitiveEvidenceHeader.ReplaceAllString(value, "$1: <redacted>")
		value = sensitiveEvidenceAuth.ReplaceAllString(value, "$1 <redacted>")
		return sensitiveEvidenceField.ReplaceAllString(value, "${1}<redacted>")
	}
	e.Request = mask(e.Request)
	e.Response = mask(e.Response)
	e.Snippet = mask(e.Snippet)
	e.Notes = mask(e.Notes)
	return e
}
