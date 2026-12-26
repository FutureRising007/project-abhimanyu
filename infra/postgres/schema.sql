-- AI Red-Team Swarm — Postgres schema.
-- Loaded by docker-entrypoint-initdb.d on first boot of the postgres container.
-- Tables: scans, nodes, edges, findings. The `findings` row IS the /shared Finding contract.

CREATE EXTENSION IF NOT EXISTS "pgcrypto";   -- gen_random_uuid()

-- ---------------------------------------------------------------------------
-- scans: one row per target assessment.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS scans (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target      TEXT        NOT NULL,                 -- primary host/URL under test
    repo_url    TEXT,                                 -- optional GitHub repo for white-box
    status      TEXT        NOT NULL DEFAULT 'created'
                CHECK (status IN ('created','recon','attacking','synthesizing','done','failed')),
    started_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ,
    meta        JSONB       NOT NULL DEFAULT '{}'::jsonb
);

-- ---------------------------------------------------------------------------
-- nodes: the attack-surface graph. Kinds mirror /shared constants.node_kinds.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS nodes (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id    UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL
               CHECK (kind IN ('Host','Endpoint','CodeFile','CodeSink','AuthIdentity','Secret','AIEndpoint','Finding')),
    value      TEXT,                                  -- the url / path / identifier
    attrs      JSONB NOT NULL DEFAULT '{}'::jsonb,    -- tech stack, tags, surface flags
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_nodes_scan ON nodes(scan_id);
CREATE INDEX IF NOT EXISTS idx_nodes_scan_kind ON nodes(scan_id, kind);

-- ---------------------------------------------------------------------------
-- edges: directed relationships for kill-chain path-finding.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS edges (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id    UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    src        UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    dst        UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    relation   TEXT NOT NULL,                         -- e.g. 'routes_to','leaks','pivots_into','unlocks'
    attrs      JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_edges_scan ON edges(scan_id);
CREATE INDEX IF NOT EXISTS idx_edges_src ON edges(src);
CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(dst);

-- ---------------------------------------------------------------------------
-- findings: the report unit. Matches /shared/finding.schema.json.
-- NOTE: discovery & proof only — there is deliberately NO remediation column.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS findings (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id       UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    type          TEXT NOT NULL,                      -- playbook id / attack type
    squad         TEXT NOT NULL
                  CHECK (squad IN ('Recon','WebExploit','Identity','SaaSLogic','AIGauntlet','SupplyChain','Synthesis','Exposure')),
    confidence    TEXT NOT NULL
                  CHECK (confidence IN ('confirmed','potential')),
    location      JSONB NOT NULL DEFAULT '{}'::jsonb, -- {host,endpoint,file,line}
    evidence      JSONB NOT NULL DEFAULT '{}'::jsonb, -- {request,response,snippet,notes}
    oracle_result JSONB,                              -- {oracle,verdict,detail}
    chain_id      UUID REFERENCES nodes(id),          -- UUID of this finding's Finding graph node (nodes.id) anchoring its kill-chain
    owasp_ref     TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Ground rule #2: a 'confirmed' row MUST carry a passing oracle verdict. Mirrors
    -- the Pydantic invariant so a false 'confirmed' cannot be persisted by any writer.
    -- COALESCE prevents SQL three-valued-logic UNKNOWN from passing the CHECK when
    -- oracle_result is JSONB 'null' or lacks a 'verdict' key (->>'verdict' is SQL NULL).
    CONSTRAINT confirmed_requires_passing_oracle CHECK (
        confidence <> 'confirmed'
        OR (COALESCE(oracle_result->>'verdict', '') = 'pass'
            AND COALESCE(oracle_result->>'oracle', '') <> '')
    )
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_scan_conf ON findings(scan_id, confidence);
CREATE INDEX IF NOT EXISTS idx_findings_squad ON findings(squad);

-- ---------------------------------------------------------------------------
-- playbook_runs: one row per playbook attempt, so the scoreboard can tell
-- "ran and the control HELD" (oracle fail) apart from "never fired" (DORMANT),
-- and surface run errors / budget stops — instead of inferring coverage from the
-- mere absence of a finding row (HIGH-09 Part B).
-- NOTE: discovery & proof only — deliberately NO fix/patch/remediation column.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS playbook_runs (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id        UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    playbook_id    TEXT NOT NULL,
    squad          TEXT NOT NULL
                   CHECK (squad IN ('Recon','WebExploit','Identity','SaaSLogic','AIGauntlet','SupplyChain','Synthesis','Exposure')),
    mode           TEXT NOT NULL DEFAULT 'direct',
    status         TEXT NOT NULL
                   CHECK (status IN ('started','completed','error','budget_stopped')),
    oracle_verdict TEXT CHECK (oracle_verdict IN ('pass','fail','inconclusive')),
    finding_id     UUID REFERENCES findings(id) ON DELETE SET NULL,
    detail         TEXT,
    started_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at    TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_playbook_runs_scan ON playbook_runs(scan_id);

-- ---------------------------------------------------------------------------
-- Idempotent migration for PRE-EXISTING Postgres volumes (MED-04). On an existing
-- volume `CREATE TABLE IF NOT EXISTS findings` above is skipped, so DROP IF EXISTS +
-- ADD ... NOT VALID updates both missing constraints AND older expressions that only
-- checked `verdict` (without non-empty `oracle`). Running schema.sql repeatedly always
-- converges to exactly ONE constraint with this exact definition.
--
-- Why NOT VALID: PostgreSQL enforces a NOT VALID CHECK constraint on ALL new
-- INSERTs and UPDATEs immediately, while skipping validation of rows that were
-- already stored before this migration. A plain ADD CONSTRAINT ... CHECK would
-- scan existing rows and FAIL on legacy 'confirmed' rows with NULL oracle_result,
-- aborting schema init/re-run. After reconciling legacy rows to `potential`
-- (never deleting them — see AUDIT_REMEDIATION_GUIDE.md Appendix A), run
-- ALTER TABLE findings VALIDATE CONSTRAINT confirmed_requires_passing_oracle;
-- ---------------------------------------------------------------------------
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'confirmed_requires_passing_oracle'
          AND conrelid = 'findings'::regclass
          -- pg_get_constraintdef renders ->>'oracle' with single-quoted 'oracle' literal
          -- (whereas bare identifier oracle_result is unquoted), so this matches ONLY the
          -- updated definition and leaves an already-upgraded constraint untouched (VALID
          -- on fresh DBs; idempotent no-op on subsequent runs).
          AND pg_get_constraintdef(oid) LIKE '%''oracle''%'
    ) THEN
        ALTER TABLE findings DROP CONSTRAINT IF EXISTS confirmed_requires_passing_oracle;
        ALTER TABLE findings ADD CONSTRAINT confirmed_requires_passing_oracle
            CHECK (
                confidence <> 'confirmed'
                OR (COALESCE(oracle_result->>'verdict', '') = 'pass'
                    AND COALESCE(oracle_result->>'oracle', '') <> '')
            ) NOT VALID;
    END IF;
END $$;

-- ---------------------------------------------------------------------------
-- Squad CHECK widening for the Exposure breadth squad. Both findings.squad and
-- playbook_runs.squad gain 'Exposure'. On an existing volume the older auto-named
-- `<table>_squad_check` constraints still list only 7 squads, so they must be
-- replaced or Postgres would reject Exposure finding / playbook_runs rows.
-- Idempotent: skipped when already updated; VALIDATE runs on every apply and is a
-- no-op on VALID constraints (all existing squads are a strict subset).
-- ---------------------------------------------------------------------------
DO $$
DECLARE
    tbl text;
    cname text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY['findings', 'playbook_runs'] LOOP
        cname := tbl || '_squad_check';
        IF NOT EXISTS (
            SELECT 1 FROM pg_constraint
             WHERE conname = cname
               AND conrelid = to_regclass(tbl)
               AND pg_get_constraintdef(oid) LIKE '%Exposure%'
        ) THEN
            EXECUTE format('ALTER TABLE %I DROP CONSTRAINT IF EXISTS %I', tbl, cname);
            EXECUTE format(
                'ALTER TABLE %I ADD CONSTRAINT %I CHECK (squad IN (''Recon'',''WebExploit'',''Identity'',''SaaSLogic'',''AIGauntlet'',''SupplyChain'',''Synthesis'',''Exposure'')) NOT VALID',
                tbl, cname);
        END IF;
        EXECUTE format('ALTER TABLE %I VALIDATE CONSTRAINT %I', tbl, cname);
    END LOOP;
END $$;
