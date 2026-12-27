# Audit Remediation Guide — AI Red-Team Swarm

> **Purpose:** Step-by-step, non-breaking instructions to resolve every bug, vulnerability, contract mismatch, and reliability issue found in the full codebase audit — without changing the intended architecture or breaking existing flows.
>
> **Baseline audited:** `HEAD` commit `c4b392e` (`harden: liveness, concurrency, scope-proxy and fail-closed clients`) plus the uncommitted working-tree changes on top of it (43 modified tracked files and 9 new untracked files at audit time) and committed docs from `39670bd`.
>
> **Verification baseline at audit time (all offline):**
> - `agents` pytest: **161 passed**
> - `scanner` pytest: **43 passed**
> - Go (`shared`, `control-plane`, `exploit-engine`): `go vet ./...` and `go test -race ./...` **all pass**
> - Frontend: `npx tsc --noEmit` and `npm run build` **pass**
> - All **18 playbooks** load cleanly; `ORACLES` keys equal `constants.json` `oracle_ids` (**19/19**); all 18 `DefaultRules` hints/squads/triggers match YAMLs.
>
> **Why green tests are not enough:** many existing tests mock away the broken boundary (fake DBs that ignore SQL, fake Redis that never hangs, `exchanges=[]` passed alongside non-None `ex_index`, hardcoded Host `tags:["host"]` that real scanner never emits). See `LOW-05` for the exact test upgrades that close those blind spots.
>
> **Audit constraints honored:** zero live LLM API calls were made (all LLM key env vars explicitly blanked during test runs); Docker Desktop daemon was stopped, so live Postgres/Redis/container E2E could not be executed during audit. Everything below that touches live containers includes exact Docker E2E steps for once Docker Desktop is running.

---

## How to use this document

1. Read **Section 1 (Non-negotiable invariants)** and **Section 2 (Rules for fixing without breaking flow)** before touching code.
2. Follow the **Batch Roadmap (Section 3)** in dependency order. Do not jump to new features before proof-integrity and scope-safety fixes land.
3. Every issue has:
   - **Origin**: `[new]` introduced in uncommitted changes on `c4b392e` · `[partial]` fix attempted in those changes, incomplete · `[pre]` pre-existing · `[docs]` committed documentation/config drift.
   - **Where**: file paths and line numbers at audit time (if lines shift, search the named symbol).
   - **Problem & proof**: exact failure mechanism and trigger.
   - **Exact fix**: concrete code changes, snippets, config blocks, and all call sites that must change together.
   - **Flow-preservation guardrail**: explicit list of behaviors/signatures/tests that MUST keep working so the overall flow is not broken.
   - **Verify**: exact tests that prove the fix works and does not regress existing flows.
4. Apply database changes to existing volumes using **Appendix A** (`docker-entrypoint-initdb.d` scripts never re-run on an existing volume).
5. Run **Appendix B verification gates** after every batch.

---

## Master issue index

| ID | Severity | Origin | Issue | Primary files |
|---|---|---|---|---|
| **CRIT-01** | Critical | pre | LLM-chosen markers forge `confirmed` LFI and XSS | `agents/src/squads/webexploit.py`, `agents/src/harness/oracles.py`, `playbooks/path-traversal.yaml`, `playbooks/xss-reflected.yaml` |
| **CRIT-02** | Critical | pre + new fan-out | `tasks:*` jobs have zero consumers; API reports false success and sets `attacking`; unbounded Redis `XADD` | `control-plane/internal/bus/bus.go`, `internal/api/server.go`, `internal/dispatch/matcher.go`, Dockerfiles, `infra/docker-compose.yml` |
| **CRIT-03** | Critical | pre | Stores/proxy/CP bound to `0.0.0.0` without auth on flat network with target -> scope bypass & forged DB rows | `infra/docker-compose.yml`, `infra/scope/allowlist.yaml`, `docs/RUNBOOK.md`, `docs/DEPLOYMENT.md` |
| **CRIT-04** | Critical | pre + docs | `--env-file ../.env` sets `DEMO_TARGET_HOST=localhost:3000` in containers; `demo-run.sh` hides failures and prints `Done.` | `.env.example`, `infra/docker-compose.yml`, `infra/demo-run.sh`, `agents/src/run_scan.py`, `docs/RUNBOOK.md` |
| **HIGH-01** | High | pre | Unexecuted/failed probes emit `potential` with empty location and `None` evidence; `build_finding` index & `exchanges[-1]` fallback bugs | `agents/src/harness/oracles.py`, `emitter.py`, `models.py`, `agents/src/squads/supplychain.py` |
| **HIGH-02** | High | partial | Uncaught response-shape exceptions in `llm.py` bypass `LLMError` and fail scans | `agents/src/llm.py`, `agents/src/run_scan.py` |
| **HIGH-03** | High | pre + partial | Truncated/malformed tool JSON executes `{}` defaults; `stop_reason` ignored; loop off-by-one & unbounded parallel tools; non-string `narrative` crash | `agents/src/llm.py`, `agents/src/harness/core.py`, `emitter.py` |
| **HIGH-04** | High | pre + partial | `_run_direct` aborts on first tool error skipping `verify()`; mid-run `LLMError` fallback repeats side effects & mixes logs; `ScopeProxyRequiredError` swallowed | `agents/src/harness/core.py`, `agents/src/run_scan.py`, `agents/src/recon.py`, `agents/src/squads/supplychain.py` |
| **HIGH-05** | High | new + pre | Budget/circuit-breaker stack blind to tokens, viewer-gated, never stops work, locks zero limits, returns HTTP 200 on halt | `control-plane/internal/budget/registry.go`, `budget.go`, `internal/hub/hub.go`, `internal/api/server.go`, `agents/src/harness/core.py` |
| **HIGH-06** | High | partial + new | Canary unreachable in Docker; `encoded_jailbreak` baseline false neg/pos; canary marker collision, blind sleep, missing callback evidence | `agents/src/harness/canary.py`, `agents/src/squads/aigauntlet.py`, `agents/src/harness/oracles.py`, `infra/docker-compose.yml` |
| **HIGH-07** | High | new + pre | Scanner `Finding` rows/nodes cannot link to chains; `chain_id` inconsistent; agent `chain_id` NULL; chains reference dropped findings | `scanner/src/graph_sink.py`, `agents/src/harness/graphbridge.py`, `agents/src/db.py`, `agents/src/harness/emitter.py`, `frontend/src/api.ts`, `Swimlane.tsx`, `shared/finding.schema.json`, `control-plane/internal/synth/synth.go` |
| **HIGH-08** | High | pre + partial | Kill-chain topology disconnected: `normalize_endpoint` mismatch, arbitrary Host, pseudo-Endpooints, whitebox islands, farthest-Host root, nondeterminism | `agents/src/harness/graphbridge.py`, `scanner/src/whitebox/populate.py`, `control-plane/internal/graph/graph.go`, `internal/store/store.go`, `frontend/src/components/Swimlane.tsx` |
| **HIGH-09** | High | new + pre | `Dedup` discards evidence; scoreboard `0 armed` vs findings total; `DORMANT` conflates failed runs; sink snippet is function name only | `control-plane/internal/synth/synth.go`, `internal/store/store.go`, `scanner/src/whitebox/populate.py`, `extract.py`, `agents/src/run_scan.py`, `infra/postgres/schema.sql` |
| **HIGH-10** | High | new + pre | Dispatch matcher ignores node kinds, targets `file:line` CodeSinks/AuthIdentity, misses `host`/`jwt`/slice-recon triggers, random fan-out | `control-plane/internal/dispatch/matcher.go`, `scanner/src/recon/pipeline.py`, `whitebox/extract.py`, `populate.py`, `agents/src/recon.py` |
| **HIGH-11** | High | pre | Katana subprocess bypasses Go scope proxy (rule #3), blocks event loop up to 120s, ignores exit codes and origin | `scanner/src/recon/pipeline.py`, `scanner/src/recon/tools.py` |
| **HIGH-12** | High | partial + pre | Reachability check bypassed by 502/proxy-403; `_is_proxy_block` 600-char truncation; symlink escape; stuck `recon` status; scanner `probe` off-origin; `--repo` URL ignored | `scanner/src/recon/pipeline.py`, `httpc.py`, `scan_target.py`, `whitebox/extract.py`, `secrets/scanner.py`, `exploit-engine/internal/scope/proxy.go` |
| **HIGH-13** | High | pre + partial | Remaining oracle/tool soundness: JWT status-only 200 & IndexError, shallow GraphQL `pass`, single-slot blackboard overwrite, SupplyChain false positives, `double-spend`/`race_burst` unsound | `agents/src/squads/identity.py`, `saaslogic.py`, `supplychain.py`, `webexploit.py`, `agents/src/harness/oracles.py`, `shared/constants.json` |
| **HIGH-14** | High | partial | Live UI never updates Hive/Swimlane/Findings on WS; `LIVE` badge lies when WS down; `$` loses reconnect events | `frontend/src/App.tsx`, `frontend/src/api.ts`, `control-plane/internal/bus/bus.go`, `frontend/src/theme.css`, `EventTicker.tsx` |
| **MED-01** | Medium | pre + new | LLM routing/config/env drift: dead `LLM_CHEAP_MODEL`, key fallback gaps, `auto`/`has_llm` mismatch, gateway override mismatch, compose env omissions | `agents/src/config.py`, `routing.py`, `llm.py`, `infra/docker-compose.yml`, `.env.example` |
| **MED-02** | Medium | pre | LLM message formatting & env binding timing (`annotations`, `refusal`, import-time env constants, `start()` docstring) | `agents/src/llm.py` |
| **MED-03** | Medium | new + pre | Loader cache staleness, empty-dir caching, unvalidated `Playbook` fields/tools, dead `confidence_rule`/`default_confidence`, 0-step sequences | `agents/src/harness/loader.py`, `models.py`, `harness/__init__.py`, `agents/src/run_scan.py` |
| **MED-04** | Medium | pre + partial | `oracle` free string everywhere; stale `"forged_token_accept"` tests; `Event.data` schema drift; missing `extra="allow"`; Go event/store leniency | `shared/finding.schema.json`, `shared/py/rts_contracts/__init__.py`, `shared/contracts.go`, `control-plane/internal/bus/bus.go`, `store.go` |
| **MED-05** | Medium | pre + partial | DB lifecycle/persistence: non-transactional finding+graph writes, `finished_at` missing, multi-playbook status clobber, non-idempotent re-scan, `allow_nan` | `agents/src/db.py`, `harness/emitter.py`, `run_scan.py`, `scanner/src/graph_sink.py`, `infra/postgres/schema.sql` |
| **MED-06** | Medium | new + pre | Whitebox/secrets quality: `supabase-service` alignment, same-line collapse, public URL/`.p12` findings, HTTP verb loss, sink regex FPs/FNs, no size cap & O(N*size) line counting | `scanner/src/secrets/patterns.py`, `scanner.py`, `whitebox/extract.py`, `populate.py` |
| **MED-07** | Medium | new + pre | Scanner crawl URL hygiene (`_LINK` `&amp;`, case/default port, target path prefix duplication) | `scanner/src/recon/pipeline.py` |
| **MED-08** | Medium | new + pre | Go misc: `ResolvePlaybooksDir` & silent empty scoreboard, hand-rolled YAML parser, shallow `cloneAttrs`, nil-map zero values, `asInt`/duration overflow, `/ws` scan check, handler timeouts, status transitions, legacy `NOT VALID` rows | `control-plane/internal/synth/synth.go`, `graph/graph.go`, `budget/registry.go`, `budget.go`, `api/server.go`, `store/store.go` |
| **MED-09** | Medium | pre | Docker/build security hygiene: missing `.dockerignore` (Windows `node_modules`, `.env` context), root containers, `allowlist.yaml` proxy ports, scanner repo mount | `frontend/Dockerfile`, `*/Dockerfile`, `.dockerignore` (new), `infra/scope/allowlist.yaml` |
| **MED-10** | Medium | docs | `docs/DEPLOYMENT.md` live topology & Tier 2 broken (private CP unreachable, `/api` not stripped/proxied, public proxy advice, no schema init, hardcoded DSNs) | `docs/DEPLOYMENT.md`, `frontend/nginx.conf`, `frontend/Dockerfile`, `frontend/src/api.ts`, `infra/docker-compose.yml` |
| **LOW-01** | Low | new + docs | Stale authoring/README examples rejected by strict `Playbook` schema; READMEs say Next.js / Re-Fire / sequential `go run`; `RUNBOOK.md` `cd` chain | `playbooks/README.md`, `BUILD.md`, `README.md`, `frontend/README.md`, `docs/RUNBOOK.md`, `docs/EXECUTION_PLAN.md` |
| **LOW-02** | Low | pre | Go graph zero-value/`KillChains` doc mismatch & Swimlane lane mapping (`Secret` in LIVE SURFACE) | `control-plane/internal/graph/graph.go`, `frontend/src/components/Swimlane.tsx` |
| **LOW-03** | Low | new + pre | Frontend defensive & typecheck hygiene (`strict:false`, no `tsc` in build, relative WS URL, `onmessage` catch, `report.scan`/`location` chains, `SCAN_ID` static) | `frontend/tsconfig.json`, `package.json`, `src/api.ts`, `Header.tsx`, `FindingsList.tsx`, `App.tsx` |
| **LOW-04** | Low | new | Brittle test count (`len==18`), global `ORACLES` mutation at import in `test_harness.py`, missing subprocess timeout in `test_constants_sync.py` | `agents/tests/test_loader_models.py`, `test_harness.py`, `test_constants_sync.py` |
| **LOW-05** | Low | new + pre | Tests that mock away real bugs (and exact stronger doubles to replace them) | `agents/tests/*`, `scanner/tests/*`, `control-plane/internal/dispatch/matcher_test.go` |
| **LOW-06** | Low | new + pre | Canary `conn_timeout` unused; `job_stream` unhashable input; `models.py` comment claims `extra="forbid"` prevents 0-step runs | `agents/src/harness/canary.py`, `shared/py/rts_contracts/__init__.py`, `agents/src/harness/models.py` |

**Appendices:**
- **Appendix A** — Applying schema & password migrations to an existing Postgres volume (PowerShell-safe).
- **Appendix B** — Non-regression verification gates (offline and live Docker).
- **Appendix C** — Autonomous `tasks:*` worker implementation blueprint (for `CRIT-02` Track 2).
- **Appendix D** — Local multi-tenant stub & safe flagship `confirmed` enablement blueprint.

---

## 1. Non-negotiable invariants (must stay true after every fix)

1. **Discovery and proof only — NEVER remediation.** Do not add fix/patch/remediation/mitigation/recommendation fields, DB columns, JSON keys, tool outputs, or UI text advising fixes anywhere. (`_FORBID` and `additionalProperties: false` deliberately reject stray keys; only negation disclaimers like "no fix/patch/remediation is produced" may appear.)
2. **`confirmed` iff a non-LLM oracle returned `verdict == "pass"`.** LLM claims/narratives, static scanner regexes, and HTTP status guesses never yield `confirmed`. Keep DB `CHECK confirmed_requires_passing_oracle`, Python `Finding` validator, Go `Finding.Validate()`, and JSON Schema `allOf` consistent.
3. **Report everything in full; never discard distinct findings or their evidence.** `potential` is a first-class label (`CONTEXT.md`: *located + evidenced, not yet exploited*). The **6 detection-only playbooks** (`default_confidence: potential`) MUST keep producing `potential` findings when their probe runs and detects a signal:
   - `baas-keyleak` -> oracle `baas-exposure`
   - `dependency-confusion` -> oracle `manifest-confusion`
   - `dependency-vuln` -> oracle `version-match`
   - `nhi-pivot` -> oracle `nhi-token`
   - `mcp-tool-poisoning` -> oracle `tool-desc-injection`
   - `subdomain-takeover` -> oracle `dangling-claim`
4. **ALL target/attack traffic goes through the Go scope proxy (`exploit-engine`). No exceptions.**
   - Exception to *what counts as target traffic*: LLM API calls to Anthropic/OpenAI/OpenRouter/Groq/etc. go to the LLM provider directly (expected — do NOT route LLM API calls into the target proxy).
   - Every target HTTP request — scanner `probe`, katana crawling, `ScopedClient`, BOLA/JWT/credential probes, and `/x/race` bursts — must traverse `exploit-engine` so allowlist, port allowlist, denylist, method-override denial, registry-write blocks, rate limit, and concurrency limits all apply.
   - Never introduce a bypass flag on the proxy or `fire()` to skip rate/scope/deny checks.
5. **Locked safety limits stay locked:** no real DoS floods (`fuzz` capped at 500, `race` count bounded, proxy rate/concurrency enforced), no live MFA phishing, dependency-confusion stays detection-only (never register/publish a package or claim a subdomain), no live C2, external SaaS credentials NEVER sent off-box, IAM/K8s live-credential pivots stay roadmap-only. Live RLS/cross-tenant/pivot checks may ONLY be enabled against explicitly allowlisted **local stub** hosts (Appendix D).
6. **Architecture (Path B) stays locked:** Go control-plane + Go `exploit-engine` scope proxy, Python harness/squads + Python scanner, React + Vite + TypeScript frontend served by nginx, Postgres for graph/findings (no Neo4j), Redis streams for telemetry (and jobs once workers exist).

---

## 2. Rules for fixing WITHOUT breaking application flow & logic

### Rule 2.1 — Contracts change atomically across all layers

Any change to a JSON contract must update all of these in the **same** commit:

1. JSON Schema: `shared/finding.schema.json`, `shared/job.schema.json`, `shared/event.schema.json`.
2. Pydantic: `shared/py/rts_contracts/__init__.py` and/or `agents/src/harness/models.py`.
3. Go structs and `Validate()`: `shared/contracts.go`.
4. DB & writers/readers: `infra/postgres/schema.sql`, `agents/src/db.py`, `agents/src/harness/emitter.py`, `scanner/src/graph_sink.py`, `control-plane/internal/store/store.go`, `control-plane/internal/bus/bus.go`, `control-plane/internal/api/server.go`.
5. Frontend: `frontend/src/types.ts` and any component reading the field.

**Strict-model traps:**
- `Finding`, `Location`, `Budget`, `Job`, `Event` have `extra="forbid"` (`_FORBID`) in Python and `additionalProperties: false` in JSON Schema. **Never pass an extra kwarg** to those constructors in source or tests, and never add a field to the Python model without adding it to the matching JSON Schema (and Go struct if serialized there).
- `Evidence`, `OracleResult`, `Surface` have `additionalProperties: true` (or unspecified) in JSON Schema — see `MED-04` (`extra="allow"`) before relying on extra sub-keys surviving round-trips.

### Rule 2.2 — Never add a 4th oracle verdict

`OracleResult.verdict` is `"pass" | "fail" | "inconclusive"` in schema, Python `Literal`, and Go. Do **not** add `"error"`/`"skipped"`.
- `verdict="fail"` = control held OR probe never ran / transport or setup failed -> `confidence_for` returns `None` -> **no finding row**, `run_scan` returns exit `1` (clean no-finding).
- `verdict="inconclusive"` = probe **ran and recorded evidence**, result ambiguous or detection-only -> `potential`.
- Operational outcomes (`started`, `completed_clean`, `error`, `budget_skipped`) belong in run lifecycle tracking (`HIGH-09` `playbook_runs` / status events), never in `OracleResult.verdict`.

### Rule 2.3 — Keep public signatures and wire envelopes backward compatible

- Add Python function parameters as **optional keyword-only defaults**. Example for `GenericHarness.run`:
  `async def run(self, playbook, client, *, mode="agent", scan_id=None, sink=None, role=None, llm_client=None, max_steps=10, budget: Optional[Budget] = None, surface: Optional[Surface] = None)`
  Existing callers (`run_scan.py`, every test calling `run(pb, client, mode=..., ...)`) keep working without edits.
- Keep `Hub.SetObserver(fn func(shared.Event))` and other exported Go methods available so existing tests compile; stop using them for budget metering in `server.go` rather than deleting them (`HIGH-05`).
- Keep Redis wire envelopes:
  - Events: `XADD events:scan:<id> * event <json-string-of-shared.Event>` (field `"event"`, string value; `MAXLEN ~ 10000`).
  - Jobs: `XADD tasks:<squad> * job <json-string-of-shared.Job>` (field `"job"`, `MAXLEN ~ 10000` once `CRIT-02` applied).
  - Redis hashes only accept string/bytes/int/float field-values — never pass a Python `dict`/`list` directly as an XADD value (raises `redis.exceptions.DataError`). Always `json.dumps`.

### Rule 2.4 — Keep `ex_index` aligned with `result.exchanges` (critical invariant)

Tools record `ex_index = len(ctx.client.log) - 1` — an **absolute index into `ctx.client.log`**.
Both `build_finding` (`result.exchanges[idx]`) and `_loc_from_exchange(ctx, idx)` (`ctx.exchanges[idx]`) index `result.exchanges` by that number.
- Therefore `HarnessResult.exchanges` **MUST remain `ctx.client.log` (starting at index 0)**.
- **NEVER slice `res.exchanges = client.log[start:]`** to isolate a sub-run — that shifts indices and silently attaches the WRONG request/response evidence to a finding.
- To isolate a fresh run/fallback so its evidence doesn't mix with an aborted attempt, create a **fresh `ScopedClient` instance** (fresh `.log` list starting at 0) and pass it to `harness.run`. (See `HIGH-04`.)

### Rule 2.5 — Playbook tool/oracle changes update 4 places together

For any tool or oracle change (`CRIT-01`, `HIGH-06`, `HIGH-13`, `HIGH-01`), update in one commit:
1. Tool code + tool JSON schema (`agents/src/squads/<squad>.py`).
2. Oracle code (`agents/src/harness/oracles.py`).
3. Playbook YAML (`playbooks/<id>.yaml`: `direct_sequence` args if changed + `pass_condition`/`confidence_rule` text so prose matches reality).
4. Tests — and make them run through `build_finding` with real `Exchange` objects, not just `OracleOutcome` assertions.

### Rule 2.6 — `schema.sql` stays idempotent and is re-applied explicitly

`schema.sql` is mounted to `/docker-entrypoint-initdb.d/`, which Postgres executes **only on a brand-new empty `pg-data` volume**. Restarting containers never applies schema edits to an existing volume.
- Keep all statements idempotent (`CREATE TABLE IF NOT EXISTS`, `CREATE INDEX IF NOT EXISTS`, `ADD COLUMN IF NOT EXISTS`, `DO $$ ... IF NOT EXISTS (pg_constraint) ... $$`). Current `schema.sql` already follows this.
- Apply updates to an existing volume via `psql` (Appendix A). Do not recommend `docker compose down -v` as a migration (it wipes findings).
- Dedupe existing rows before adding any `UNIQUE` constraint on existing tables or `ADD CONSTRAINT` will abort on duplicates.

### Rule 2.7 — Tests must never call live LLM APIs

`config.py` calls `load_dotenv` on import, and local `.env` holds an `ANTHROPIC_API_KEY`. Pre-setting an env var to **`""` (empty string)** prevents `load_dotenv(override=False)` from loading the real key and makes `cfg.has_llm` false.
Prefix all PowerShell test runs with:

```powershell
$env:ANTHROPIC_API_KEY=""; $env:OPENAI_API_KEY=""; $env:GEMINI_API_KEY=""
$env:GOOGLE_API_KEY=""; $env:OPENROUTER_API_KEY=""
```

Agent-mode logic tests inject a fake `llm_client` (`llm_client=FakeLLM([...])` via `harness.run(..., llm_client=fake)`) — never rely on real provider calls in tests.

---

## 3. Batch roadmap (respect dependencies)

| Batch | Items | Docker needed? | LLM keys needed? | Exit gate before next batch |
|---|---|---|---|---|
| **Batch 1 — Proof & agent loop integrity** | `CRIT-01`, `HIGH-01`, `HIGH-02`, `HIGH-03`, `HIGH-04`, `HIGH-13` (code parts), `MED-02`, `MED-03`, `MED-04` (contract parts), `LOW-04`, `LOW-06` | No | **No** (mock LLMs only) | Offline exploit reproductions now fail closed; 6 detection-only `potential` playbooks still emit located+evidenced `potential`; `agents` pytest green; Python/Go/JSON schema agree |
| **Batch 2 — Canary, scanner, demo path** | `CRIT-04`, `HIGH-06`, `HIGH-11`, `HIGH-12`, `MED-06`, `MED-07` | Yes (restart Docker Desktop) | **No** (`--mode direct`) | `demo-run.sh` live against Juice Shop through scope proxy produces real `confirmed` findings; failed runs exit non-zero with printed errors; canary bind+advertise test passes in containers |
| **Batch 3 — Graph identity, kill-chains, scoreboard, dispatch matching** | `HIGH-07`, `HIGH-08`, `HIGH-09`, `HIGH-10`, `LOW-02`, `MED-05`, `MED-08` (synth/graph parts) | Yes | No | Scanner Endpoints reused (no duplicate `"GET ..."` nodes); every `report.findings` item maps to its exact clickable chain; `KillChains` identical across repeated requests; Hive/Header/Findings counts consistent |
| **Batch 4 — Scope/security isolation & deployment topology** | `CRIT-03`, `MED-09`, `MED-10`, `MED-01` (compose/env parts), `LOW-01` | Yes | No | Target cannot reach Postgres/Redis; scanner/agents cannot reach target except via `exploit-engine`; canary callbacks still arrive; loopback-only host ports; remote judge topology works |
| **Batch 5 — Live UI, budgets & autonomous workers** | `HIGH-14`, `HIGH-05`, `MED-08` (API/ws parts), `CRIT-02` (Track 1 now; Track 2 via Appendix C), `MED-05` (idempotency), `LOW-03`, `LOW-05` | Yes | Only for final manual agent-mode smoke test | Headless run (no WS viewer open) meters tokens/requests and enforces budgets; workers run jobs (or API returns honest `503` `workers_available:false`); Hive/Swimlane update live without manual refresh |

---

# CRITICAL ISSUES

## CRIT-01 — Agent mode can fabricate `confirmed` LFI and XSS on ordinary public pages

- **Origin:** `[pre]`
- **Where:**
  - `agents/src/squads/webexploit.py:24-39` (`_SEARCH_SCHEMA`, `_FETCH_SCHEMA`), `:74-89` (`search_probe`), `:97-106` (`fetch_path`)
  - `agents/src/harness/oracles.py:160-191` (`_reflection`), `:254-270` (`_file_marker`)
  - `playbooks/path-traversal.yaml:22-28`, `playbooks/xss-reflected.yaml` (`direct_sequence`, `pass_condition`)
- **Problem & proof (reproduced offline by audit):**
  - `fetch_path` stores LLM `args.get("file_marker")` verbatim as `blackboard["file_marker"]`; `_file_marker` passes when `marker in body and status == 200` -> `confirmed`. Reproduced `file_marker="<html>"` against `<html><body>Welcome...</body></html>` (`200`) -> **`pass` -> `confirmed`**.
  - Direct mode also weak: `path-traversal.yaml:24` uses `file_marker: "dependencies"` — any HTML/JS page containing the word `"dependencies"` matches.
  - `search_probe` sets `xss_payload = q` (LLM input); `_reflection` passes when `q` has `<` and `>` and `q in body`. Reproduced `q="<div>"`, `marker="<div>"` on static `<html><div>Welcome</div></html>` -> **`pass` -> `confirmed`** (`<div>` is not executable XSS).

- **Exact fix:**

  **Step A — Tool controls nonce & baseline, never trusts LLM marker strings.**
  In `agents/src/squads/webexploit.py`:
  - Add `import secrets`.
  - Keep `marker` and `file_marker` in `_SEARCH_SCHEMA`/`_FETCH_SCHEMA` **optional** (so existing schemas/tests calling without them don't break), but update descriptions: `"optional caller label; the tool generates its own nonce and verifies structure"`. Never use the LLM `marker`/`file_marker` value as the oracle pass key.
  - Maintain backward-compatible single-slot blackboard keys (`probe_body`, `probe_status`, `probe_ex_index`, `xss_payload`, `marker`/`file_marker` cleared when not set so `sqli-error-based` `_error_signature` keeps working unchanged), **and** append structured records to `bb.setdefault("web_probes", [])`:
    - `search_probe`:
      - Generate `nonce = secrets.token_hex(8)`.
      - First send a baseline control request to the same endpoint: `base_r, _ = await ctx.client.get(f"/rest/products/search?q=rtsbase{nonce}")` -> `base_idx = len(ctx.client.log) - 1` (guard for exceptions on baseline by recording `baseline_status: None, baseline_body: ""`).
      - Build a tool-controlled XSS verification vector containing `nonce` in an executable-handler tag. Use a small ordered list of context variants to handle attribute/tag contexts:
        `vectors = [f'<img src=x data-rts="{nonce}" onerror="void(0)">', f'"><img src=x data-rts="{nonce}" onerror="void(0)">']`
        (or caller's `args["q"]` sent first as a `kind:"search"` record for `sqli-error-based`, then for XSS verification run the nonce vectors — keep it simple: send caller `args["q"]` probe once and record it as usual for `probe_body`/`_error_signature`; then run the nonce XSS vector probe(s) and record them as `kind: "xss"` in `web_probes` with `{ "kind": "xss", "body": r.text, "status": r.status_code, "ex_index": idx, "payload": vec, "marker": nonce, "baseline_body": base_r.text, "baseline_status": base_r.status_code }`. Return `{status, length, reflected: ...}` as today so LLM-facing return shape is unchanged).
      - Cost note: `search_probe` makes 2–3 HTTP requests instead of 1 — all go through `ctx.client` (scope proxy + `client.log` + budget request counting via `len(client.log)` all automatically cover them).
    - `fetch_path`:
      - Fetch `args["path"]` via `ctx.client.get(path)` -> `r`, `idx = len(ctx.client.log) - 1`.
      - Make a **non-traversal baseline** request to the same target resource without traversal encoding, to prove the file isn't already public without traversal: derive `base_path` by stripping traversal sequences from `path` (`re.sub(r"(?:%2e|\.){2,}(?:%2f|/|\\)?", "", path, flags=re.I)` — e.g. `/ftp/package.json.bak%2500.md` baseline should check direct `/ftp/package.json.bak` or path without `%2500` segment so normal server access rules apply: use `base_path = path.replace("%2500", "").replace("%00", "")` for null-byte bypasses, plus strip `../` / `..%2f` segments for `../` payloads — record `base_r` safely).
      - Append `{"kind": "traversal", "path": path, "body": body, "status": r.status_code, "ex_index": idx, "baseline_body": base_r.text, "baseline_status": base_r.status_code}` to `web_probes`, and keep setting `probe_body`/`probe_status`/`probe_ex_index` (used by `error-signature`) and `file_marker` (set to `None` if not provided to avoid stale state).

  **Step B — Oracles verify structure + unencoded executable nonce vector + baseline absence.**
  In `agents/src/harness/oracles.py`:
  - `_reflection` (`oracles.py:160-191`, id `"reflection"`):
    - Build candidate list from `bb.get("web_probes", [])` where `p.get("kind") == "xss"`; if empty, support legacy single-slot blackboard (for existing direct unit tests) but wrap legacy entries into the same strict checks and require nonce to be non-trivial (at least 12 hex/random chars, not `"a"` or generic text).
    - For each candidate:
      - Skip unless `status == 200` and `ev_idx = _valid_ex_index(ctx, p.get("ex_index"))` is not None.
      - `payload`, `nonce` (`p.get("marker")`), `body` from candidate.
      - Executable-vector check on the **reflected payload itself**: must match `re.search(r"<(img|svg|script|iframe|body)\b[^>]*\b(onerror|onload)\s*=", payload, re.I)` **and** contain `nonce` (so the reflected executable markup is specifically our nonce-stamped vector — `<div>` or `<img>` without handler never passes).
      - Require `payload in body` (verbatim unencoded reflection of full payload).
      - Baseline absence: if `baseline_status == 200` and `nonce in baseline_body`, skip (page already emits that nonce without payload — only possible if non-nonce baseline, nonce is random so won't happen). Require `nonce not in (baseline_body or "")` when baseline recorded.
      - On match -> return `OracleOutcome(OracleResult(oracle="reflection", verdict="pass", detail=f"executable nonce-bearing vector reflected UNENCODED and absent from baseline"), evidence_index=ev_idx, location=_loc_from_exchange(ctx, ev_idx))`.
    - If candidates exist (`web_probes` non-empty or legacy probe ran): none passed -> return `OracleOutcome(OracleResult(oracle="reflection", verdict="fail", detail="no unencoded executable nonce payload reflected (control held or escaped)"))` (do NOT return `inconclusive` on plain non-reflection — return `fail`). Use `inconclusive` (`potential`) ONLY if a nonce-bearing payload partially reflected in an ambiguous context with valid `ev_idx` and `location` attached (optional — returning `fail` on all non-pass XSS attempts is cleanest and never false-confirms).
    - If no probe ever ran (`not candidates`): return `fail` `"no probe recorded"` (per `HIGH-01`).
  - `_file_marker` (`oracles.py:254-270`, id `"file-marker"`):
    - Build candidates from `web_probes` `kind == "traversal"` (plus legacy fallback mapping `probe_body`/`probe_status`/`file_marker` for unit tests — run through same structural verifier).
    - Structural verifier function `_sensitive_file_content(body: str, path: str) -> Optional[str]`:
      - If `"passwd"` in `path`: require `re.search(r"(?m)^root:[x*]:0:0:", body)` -> return `"unix /etc/passwd root entry"`.
      - If path indicates `package.json` (`.json` in `path` or `package.json` in `path`): try `obj = json.loads(body)`; require `isinstance(obj, dict)` and `len({"name","version","dependencies","scripts"} & set(obj.keys())) >= 2` -> return `"package.json fields"`.
      - Any other path: return `None` (do NOT confirm arbitrary unknown files by substring; return `fail`/`inconclusive` unsupported signature — never pass on generic `file_marker`).
    - For each candidate with `status == 200`, valid `ev_idx`, and `sig = _sensitive_file_content(body, path)`:
      - Check baseline not already exposing same content: if `baseline_status == 200 and _sensitive_file_content(baseline_body, path)` -> skip with reason "file already public without traversal".
      - On pass -> `verdict="pass"`, `evidence_index=ev_idx`, `location=_loc_from_exchange(ctx, ev_idx)`.
    - If traversal probes ran and none passed -> `fail` with detail (never `inconclusive` for failed LFI).

  **Step C — Update playbooks.**
  - `playbooks/path-traversal.yaml`:
    - `direct_sequence`: `args: { path: "/ftp/package.json.bak%2500.md" }` (remove `file_marker: "dependencies"`).
    - `pass_condition`: `"package.json JSON structure returned via traversal path with HTTP 200 and not publicly readable in non-traversal baseline"`.
    - Update `objective` to mention tool/oracle verify package.json structure automatically.
  - `playbooks/xss-reflected.yaml`:
    - `direct_sequence` step (check current file): ensure `search_probe` args work with updated `search_probe` (e.g. `q` optional defaulting to `"rtsx"` if you make `q` optional in `_SEARCH_SCHEMA` `required: []` — keeping `q` required and passing a benign `q` in YAML is safer so no schema change needed; tool runs nonce XSS vectors regardless of `q`).
    - Update `pass_condition` to `"tool-generated nonce-bearing executable HTML vector reflected unencoded and absent from baseline"`.

- **Flow-preservation guardrail:**
  - Do **not** remove `search_probe` or `fetch_path` or rename them — `sqli-error-based.yaml` also uses `search_probe` and `_error_signature` reads `probe_body`/`probe_status` (`oracles.py:233-234`). Keep setting `probe_body`/`probe_status`/`probe_ex_index` on every probe.
  - Keep tool return keys (`status`, `length`, etc.) unchanged.
  - Update tests that previously asserted `pass` for arbitrary `file_marker` (`agents/tests/test_tightening.py`, `test_harness_oracles.py`, `test_harness.py`) — replace with real structural fixtures (`root:x:0:0:root:/root:/bin/bash` or JSON `{"name":"pkg","dependencies":{}}`) and add explicit negative tests for `<html>`/`dependencies`/`<div>` false-confirm cases.

- **Verify:**
  - Offline unit tests:
    - `file_marker="<html>"` / `"a"` / `"dependencies"` on HTML 200 -> `fail`, `build_finding` is `None`.
    - `q="<div>"` on static `<div>Welcome</div>` -> never `pass`.
    - Encoded `&lt;img...&gt;` reflection -> `fail`.
    - Unencoded exact nonce payload absent from baseline -> `pass` -> `confirmed` with non-None `evidence.request`/`response`.
  - Live (Batch 2, Docker running, no LLM): `run_scan --mode direct --playbook path-traversal` and `--playbook xss-reflected` against Juice Shop -> verify oracle verdicts against real Juice Shop responses (`package.json.bak` parse + `/rest/products/search` reflection behavior).

---

## CRIT-02 — Autonomous `tasks:*` execution path is write-only; API reports false success; unbounded job streams

- **Origin:** `[pre]` architecture gap, amplified by `[new]` 18-rule `DefaultRules` fan-out
- **Where:**
  - `control-plane/internal/bus/bus.go:69-85` (`Dispatch` `XAdd` on `b.rdb`, no `MaxLen`)
  - `control-plane/internal/api/server.go:138-164` (`createScan` recon seed), `:275-355` (`dispatch`)
  - `control-plane/internal/dispatch/matcher.go:25-49,84-90` (`DefaultRules`, `MatchGraph`)
  - `agents/Dockerfile:8-9`, `scanner/Dockerfile:9-10` (`time.sleep(31536000)` `CMD`)
  - `infra/docker-compose.yml:90-131` (`agents`, `scanner` — no `command` override)
- **Problem & proof:**
  - Zero consumers of `tasks:recon`, `tasks:webexploit`, `tasks:identity`, `tasks:saas_logic`, `tasks:ai_redteam`, `tasks:supply_chain` exist anywhere in Go or Python. `job_stream()` in Python has zero production callers.
  - `POST /scans` `XAdd`s to `tasks:recon` with `node_id: ""` (`server.go:151-155` omits `NodeID`), returns `"recon_queued": true`, leaves scan `recon` forever.
  - `POST /scans/{id}/dispatch` counts `XAdd` acks as `succeeded` and sets `status='attacking'` (`server.go:328-351`) while **nothing executes**.
  - `bus.go:81-84` `XAdd` has no `MaxLen`/`Approx` (unlike Python `RedisEventSink` which got `MAXLEN=10_000`). Redis has `--appendonly yes`. Repeated `/dispatch` re-enqueues all matched jobs (no idempotency), growing RAM and AOF disk unboundedly — remotely triggerable on unauthenticated `0.0.0.0:8080`.
  - Fan-out multiplies jobs (`ai_endpoint` x4 playbooks per node, `file_param` x3) while playbooks' `direct_sequence` hardcodes paths and ignores `Job.surface`.

- **Exact fix:**

  **Track 1 — Honest API + bounded streams (implement immediately, even before workers exist):**
  1. `control-plane/internal/bus/bus.go` `Dispatch` (`:81-84`): add `MaxLen` and `Approx` to `redis.XAddArgs`:
     ```go
     return stream, b.rdb.XAdd(ctx, &redis.XAddArgs{
         Stream: stream,
         MaxLen: 10_000, Approx: true,
         Values: map[string]any{"job": string(payload)}, // string (or []byte) — both accepted by go-redis
     }).Err()
     ```
  2. `control-plane/internal/dispatch/matcher.go`:
     - In `Match` (see also `HIGH-10` for kind filtering): set `Surface.Value` to canonical route/path and populate `Job.NodeID`.
     - In `MatchGraph`: collect jobs, sort deterministically by `(PlaybookHint, Surface.Kind, Surface.Value, NodeID)` using `sort.SliceStable`, and deduplicate repeated identical jobs (`PlaybookHint + "|" + Surface.Value`) so calling `/dispatch` or matching 10 identical route nodes doesn't enqueue 10 identical fixed-sequence runs. Return non-nil `[]shared.Job{}` when empty.
  3. `control-plane/internal/api/server.go`:
     - Add `workersEnabled bool` to `Server` config, set from env `RTS_WORKERS_ENABLED == "1"` in `cmd/control-plane/main.go` (or option on `New` — check `server.go` constructor signature `New(...)` and add it via variadic option or setter `SetWorkersEnabled(bool)` so existing `New(...)` test calls compile unchanged!). **Recommended:** add method `func (s *Server) SetWorkersEnabled(v bool)` and call it in `main.go` from env. Tests that exercise enqueue behavior call `srv.SetWorkersEnabled(true)`.
     - Additive response fields only — never remove/rename `recon_queued`, `matched`, `succeeded`, `dispatched`, `budget`:
     - In `createScan` (`:145-164`): if `!s.workersEnabled`, **do not** push recon job to `tasks:recon`, leave `scans.status` as `'created'`, and include in 201 JSON:
       `"recon_queued": false, "workers_available": false, "execution_available": false, "warning": "no autonomous task workers enabled; run scanner/run_scan CLIs or set RTS_WORKERS_ENABLED=1 with workers running"`.
       (If you prefer still enqueuing for external workers started later, set `recon_queued` to actual enqueue result and `workers_available: false` + `warning` — but **do not** enqueue by default when nothing consumes, to avoid stream buildup.)
     - In `dispatch` (`:305-355`): if `!s.workersEnabled`, **do not** call `s.bus.Dispatch` and **do not** call `SetStatus(..., "attacking")`. Still compute `jobs` (matched count) for transparency and return HTTP `503`:
       `{"matched": len(jobs), "succeeded": 0, "workers_available": false, "dispatched": []map[string]any{}, "error": "no autonomous task workers running; jobs not enqueued"}` (plus `budget` snapshot if meter exists).
       When `s.workersEnabled` IS true, keep existing enqueue behavior (updated by `HIGH-05` budget rules and bounded `MatchGraph`).
     - Update `control-plane/internal/api/server_test.go` and `integration_test.go`: tests expecting enqueue/`attacking` must enable workers via `srv.SetWorkersEnabled(true)`; add a test for default `workersEnabled=false` asserting `503` and status unchanged.

  **Track 2 — Real Python workers so autonomous dispatch executes (implement per Appendix C):**
  - Use **Appendix C** verbatim blueprint: consumer groups (`XGROUP CREATE ... MKSTREAM`), `XREADGROUP`, `"job"` field parse -> `Job.model_validate`, run `GenericHarness` with `job.budget` and `job.surface`, write `playbook_runs` status, `XACK` on completion, `XAUTOCLAIM` recovery, graceful SIGTERM.
  - Update `agents/Dockerfile` `CMD` to run worker with `/app/agents/.venv/bin/python -m src.worker` (and recon worker or scanner `command` to consume `tasks:recon` — Appendix C explains recon job handling via `agents/src/recon.py` or scanner pipeline).
  - Set `RTS_WORKERS_ENABLED=1` on `control-plane` in `infra/docker-compose.yml` **only when** worker containers actually run that `command`.

- **Flow-preservation guardrail:**
  - Do NOT rename `tasks:*` streams, `shared.JobStreams`, or `"job"` stream field — contracts already agree.
  - Keep operator-driven CLI flows (`scan_target`, `run_scan`, `demo-run.sh`) **100% independent** of `workersEnabled` — `workersEnabled` only governs HTTP queue dispatch.
  - Adding JSON keys to `POST /scans` and `/dispatch` responses is backward compatible with `frontend` (frontend does not call `POST /dispatch` today — grep confirmed only reads — verify `frontend/src` before changing any response key names).

- **Verify:**
  - Go unit (`bus_test.go` fake RESP server): assert `XADD` args include `MAXLEN`.
  - Go unit (`server_test.go`): `workersEnabled=false` -> `POST /scans/{id}/dispatch` returns `503`, `workers_available:false`, no `SetStatus("attacking")`, zero `XAdd`; `workersEnabled=true` with fake bus -> enqueues and returns `succeeded`.
  - Track 2 integration (with Docker Redis, `RTS_IT=1`): enqueue one `Job` -> worker runs deterministic playbook once -> row in `playbook_runs`, stream entry `XACK`d (XPENDING count returns to 0), no duplicate execution after restart.

---

## CRIT-03 — Stores/proxy/CP exposed on `0.0.0.0` without auth on flat network with target -> scope bypass and forged findings

- **Origin:** `[pre]`
- **Where:**
  - `infra/docker-compose.yml:9-156` (ports, credentials, networks, CORS)
  - `infra/scope/allowlist.yaml` (`allowed_ports` currently `[80, 443, 3000, 3001, 8080, 8081]`)
  - `docs/RUNBOOK.md:120` (`EXPLOIT_ENGINE_ADDR = ":8081"`), `docs/DEPLOYMENT.md:94` (relies on host firewall only)
- **Problem & proof:**
  - `docker compose --profile apps config` (verified offline) shows published ports `6380`, `5433`, `8080`, `8081`, `3000`, `3001` with **no `host_ip`** -> Docker binds them on all host interfaces (`0.0.0.0`).
  - Redis has no password (`command: ["redis-server", "--appendonly", "yes"]`); Postgres defaults to `rts:rts`; control-plane has `CORS_ALLOW_ORIGIN: *` and no auth; `exploit-engine` exposes an unauthenticated forward proxy plus `/x/race`, `/x/fuzz` and `/__scope/log` (`proxy.go:318-330`).
  - `juice-shop` shares the single flat L2 bridge `rts` with `postgres` and `redis`. Juice Shop has intentional SSRF/RCE flaws (and is what we attack). Target SSRF/RCE or a compromised target can connect **directly** to `postgres:5432` / `redis:6379` bypassing the Go scope proxy (rule #3):
    - Direct SQL `INSERT INTO findings (... confidence='confirmed', oracle_result='{"oracle":"x","verdict":"pass"}')` passes `schema.sql` CHECK (CHECK only inspects the JSONB string — it cannot prove an oracle function ran).
    - `XADD` fake `finding`/`probe` events to `events:scan:*` -> hub fans them to browsers and budget meters them; `XADD` fake jobs to `tasks:*`.
  - On hackathon Wi-Fi/LAN, peers can relay traffic through `:8081` (and host `:8081` binds `0.0.0.0` with `localhost` allowlisted on ports `80,443,3000,3001,8080,8081` -> loopback SSRF into your own dev machine from LAN!), call `/x/fuzz`, read `/__scope/log`, or CSRF POST to `:8080/scans`.

- **Exact fix:**

  **Step 1 — Publish host ports on loopback only (`infra/docker-compose.yml`):**
  - `redis` ports: `["127.0.0.1:6380:6379"]`
  - `postgres` ports: `["127.0.0.1:5433:5432"]`
  - `juice-shop` ports: `["127.0.0.1:3000:3000"]` (unless external exposure of the target itself is deliberately wanted)
  - `control-plane` ports: `["127.0.0.1:8080:8080"]` (see `MED-10` for remote-judge same-origin nginx `/api` proxy so judges never need `:8080` exposed publicly)
  - `exploit-engine` ports: `["127.0.0.1:8081:8081"]`
  - `frontend` ports: `["127.0.0.1:3001:80"]` for local dev (change only deliberately for demos; front with Caddy/Tunnel for remote judges).

  **Step 2 — Require passwords on Redis and Postgres:**
  - Redis `command`:
    `["redis-server", "--appendonly", "yes", "--requirepass", "${REDIS_PASSWORD:-rts_redis_dev_change_me}"]`
  - Redis `environment`: add `REDISCLI_AUTH: ${REDIS_PASSWORD:-rts_redis_dev_change_me}` (so `redis-cli` healthcheck authenticates cleanly without putting password on command line argv warnings):
    `healthcheck.test: ["CMD", "redis-cli", "ping"]` (with `REDISCLI_AUTH` env set, `redis-cli ping` works; or use `["CMD-SHELL", "redis-cli -a \"$REDISCLI_AUTH\" ping | grep PONG"]`).
  - Update `REDIS_URL` in compose for `control-plane` (`:60`), `exploit-engine` (`:80`), `agents` (`:97`) to:
    `redis://:${REDIS_PASSWORD:-rts_redis_dev_change_me}@redis:6379`
    and `.env.example` `REDIS_URL=redis://:rts_redis_dev_change_me@localhost:6380`, `agents/src/config.py:72` default `"redis://:rts_redis_dev_change_me@localhost:6380"`. (Check `exploit-engine` Go code if it uses `REDIS_URL` — grep `REDIS_URL` in `exploit-engine`: if unused or only logged, `redactDSN` covers passwords; `go-redis` `ParseURL` handles `redis://:pass@host:port` natively.)
  - Postgres: set strong non-default password via `${POSTGRES_PASSWORD:-rts_postgres_dev_change_me}` consistently across compose `POSTGRES_PASSWORD`, all `POSTGRES_URL` strings, and `.env.example`. Use URL-safe alphanumeric passwords in DSNs (or percent-encode `@`/`:`) so URLs never break parsing.
  - **Existing-volume caveat (critical):** changing `POSTGRES_PASSWORD` or Redis `requirepass` in compose on an **already-initialized** `pg-data` volume does NOT change the existing `rts` role password! Run `ALTER USER rts WITH PASSWORD '...';` via `psql` (Appendix A step 4) before restarting stack with the new env, or fresh volumes initialize cleanly. Redis `requirepass` applies immediately on container restart.

  **Step 3 — Split Docker networks so target traffic MUST cross `exploit-engine` and target cannot reach stores, while preserving canary callbacks:**

  Define three user-defined bridges at the bottom of `infra/docker-compose.yml`:
  ```yaml
  networks:
    backend-net:    # internal: postgres, redis, control-plane, frontend, exploit-engine, agents, scanner
    target-net:     # ONLY exploit-engine and juice-shop
    callback-net:   # ONLY agents and juice-shop (target agent can reach OOB canary listener)
  ```
  Assign `networks:` on each service:
  - `postgres`: `[backend-net]` (remove `rts`)
  - `redis`: `[backend-net]`
  - `control-plane`: `[backend-net]`
  - `frontend`: `[backend-net]` (can reach `http://control-plane:8080` for nginx `/api/` proxy in `MED-10`)
  - `exploit-engine`: `[backend-net, target-net]`
  - `scanner`: `[backend-net]` (**only** `backend-net` — scanner cannot reach `juice-shop` directly; it MUST send target requests through `exploit-engine` at `http://exploit-engine:8081`)
  - `agents`: `[backend-net, callback-net]`
  - `juice-shop`: `[target-net, callback-net]` (**not** `backend-net` — `juice-shop` cannot resolve or connect to `postgres` or `redis`)

  Remove old `networks: rts:` definition if nothing references `rts` anymore.

  **Why this is safe and does not break flow (network namespace facts):**
  - Docker bridge isolation is per-container NIC membership. `postgres` and `redis` have interfaces **only** on `backend-net`. `juice-shop` is not on `backend-net` -> cannot open TCP connections to Postgres/Redis.
  - `juice-shop` IS on `callback-net` with `agents` so target agent can fetch canary URLs. Could `juice-shop` route packets *through* `agents` to reach `backend-net`? No: container `net.ipv4.ip_forward` defaults to `0`, so `agents` does not route/forward packets between `callback-net` and `backend-net`.
  - `agents` and `scanner` have no interface on `target-net` -> their only network path to `juice-shop` is HTTP requests addressed to `http://exploit-engine:8081` (on `backend-net`) which `exploit-engine` forwards from `target-net`. **Network-level enforcement of Rule #3** even if a bug in code tried to connect directly.
  - `demo-run.sh` scanner `--target http://juice-shop:3000` still works when scanner is on `backend-net`: verify `scanner/src/httpc.py` proxy behavior — `httpx.AsyncClient(base_url=target, proxy=proxy_url)` sends requests **to the proxy socket** (`exploit-engine:8081`), with `http://juice-shop:3000/...` as absolute-form request URL for HTTP proxying. `exploit-engine` resolves `juice-shop` on `target-net` (it IS on `target-net`) and dials it. Confirm `scanner/tests/test_httpc.py` + a live check pass.
  - **Do NOT** put `internal: true` on `backend-net` — `agents` needs internet egress for LLM provider API calls (OpenRouter/Groq/Anthropic). NIC membership isolation is what protects Postgres/Redis, not `internal: true`. `target-net` can be `internal: true` if Juice Shop needs no outbound internet (Juice Shop is self-contained locally; leave non-internal if unsure).

  **Step 4 — Tighten `allowlist.yaml`, CORS, and host bind docs:**
  - `infra/scope/allowlist.yaml`: set `allowed_ports: [80, 443, 3000, 3001]` (drop `8080` and `8081` so proxy cannot relay to itself on loopback 8081 or to CP loopback 8080).
  - `docker-compose.yml` `control-plane` `CORS_ALLOW_ORIGIN: ${CORS_ALLOW_ORIGIN:-http://localhost:3001}` instead of `*` (with `MED-10` same-origin nginx proxy, CORS isn't even needed for same-origin browser calls, and WS `CheckOrigin` in `hub.go` matches `http://localhost:3001`).
  - `docs/RUNBOOK.md`: host proxy/CP listen addresses `EXPLOIT_ENGINE_ADDR="127.0.0.1:8081"` and `CONTROL_PLANE_ADDR="127.0.0.1:8080"`. Note: inside compose containers `exploit-engine`/`control-plane` must keep listening on `:8081`/`:8080` (`0.0.0.0` inside container) so other containers can reach them — host loopback publishing restricts external exposure.

- **Flow-preservation guardrail:**
  - Do not move `postgres`/`redis` off `backend-net` or remove `agents` from `backend-net` — `agents` needs DB and Redis for findings and telemetry.
  - Keep `exploit-engine` on `backend-net` so `agents`, `scanner`, and (if needed) `control-plane` can reach `http://exploit-engine:8081`.
  - Apply `HIGH-06` canary `bind_host` (`0.0.0.0`) + `advertise_host` (`agents`) fix alongside Step 3 — with `callback-net` in place, `agents` service name resolves for `juice-shop` on `callback-net` (compose service name `agents` resolves on every user-defined bridge network attached to service `agents`).
  - Host-run tests/tools keep working via `127.0.0.1` published ports (`localhost:5433`, `localhost:6380`, `localhost:8081`, `localhost:8080`).

- **Verify (Docker Desktop running):**
  - `docker exec rts-postgres psql -U rts -d redteam -c "select 1"` via host works with new password; unauthenticated Redis `redis-cli -p 6380 ping` from host returns `NOAUTH`.
  - `docker exec juice-shop node -e "const net=require('net'); for (const h of ['postgres','redis']) { const s=net.connect(h==='postgres'?5432:6379,h); s.on('connect',()=>{console.log('UNEXPECTED OPEN',h);process.exit(1)}); s.on('error',()=>{console.log('blocked/unresolvable:',h)}) } setTimeout(()=>{},3000)"` -> both unreachable/unresolvable.
  - From `agents` container: direct `socket.create_connection(("juice-shop",3000),2)` -> fails (no route); `httpx.get("http://juice-shop:3000/...")` with proxy `http://exploit-engine:8081` -> `200`.
  - Windows `netstat -an | findstr "5433 6380 8080 8081"` -> all `127.0.0.1` bound.

---

## CRIT-04 — Documented compose flow breaks all targets; `demo-run.sh` swallows errors and prints `Done.`

- **Origin:** `[pre]` config/script + committed docs `[docs]` (`RUNBOOK.md`, `DEPLOYMENT.md` in `39670bd`)
- **Where:**
  - `.env.example:26` (`DEMO_TARGET_HOST=localhost:3000`), local untracked `.env` (`DEMO_TARGET_HOST=localhost:3000`, missing `SCOPE_PROXY_URL`)
  - `infra/docker-compose.yml:100` (`DEMO_TARGET_HOST: ${DEMO_TARGET_HOST:-juice-shop:3000}`)
  - `infra/demo-run.sh:9-34`
  - `agents/src/run_scan.py:57-156`, `agents/src/config.py:67-68`
  - `docs/RUNBOOK.md:33,45-47,78-86`, `docs/DEPLOYMENT.md:74-77`
- **Problem & proof:**
  - Docs instruct `cp .env.example .env` then `docker compose --env-file ../.env --profile apps up -d --build` (`RUNBOOK.md:46`). `.env` has `DEMO_TARGET_HOST=localhost:3000` -> compose interpolates `agents` `DEMO_TARGET_HOST` to `localhost:3000` (verified via `docker compose config`). `demo-run.sh` scanner scans `http://juice-shop:3000`, then `run_scan` attacks `http://localhost:3000` — proxy resolves `localhost` inside `exploit-engine` container where nothing listens on `:3000` -> all HTTP 502s.
  - `run_scan.py:78` only checks `SELECT 1 FROM scans WHERE id=$1`, never reads `scans.target`, and CLI has no `--target` (`:150-155`). Multi-target or differing env attacks target B while writing findings/graph under target A's `scan_id`.
  - `demo-run.sh:15` `OUT=$($DC exec ...)` under `set -euo pipefail` exits immediately when `scan_target` returns 2 -> `echo "$OUT"` (`:16`) never runs -> operator sees no scanner error text (scanner prints diagnostics to stdout).
  - `demo-run.sh:23` redirects `run_scan` to `>/dev/null 2>&1`, maps exit `1` (clean no-finding) and exit `2` (crash) both to `(skipped $PB)`, then prints `Done.` and exits `0` with 0 findings.
  - `RUNBOOK.md:78-86` 18-sweep pipeline `OUT=$(... | grep -oE 'SCAN ...' | awk '{print $2}')` lacks `pipefail`: scanner failure produces `SCAN=""` with exit 0 from `awk` -> `run_scan.py:73` `if scan_id:` sees `""` falsy -> creates **18 separate scans** and ends at `?scan=` -> `api.ts:20` `!scanId` renders bundled `DEMO` fixture as if it were the sweep!
  - `demo-run.sh` and Dockerfiles use `uv run python` without `--no-sync` (`agents/Dockerfile:7-9`, `scanner/Dockerfile:7-10`): image ran `uv sync --no-dev` (`WORKDIR /app/agents` -> venv `/app/agents/.venv`; `WORKDIR /app/scanner` -> venv `/app/scanner/.venv`). At runtime `uv run` tries to sync **dev** dependency groups (`pytest`, `pytest-asyncio`) from PyPI -> offline VM/container startup fails immediately; online `exec` re-mutates `.venv` on every run.

- **Exact fix:**

  **Step 1 — Isolate compose target config from host `.env` target config.**
  - `infra/docker-compose.yml` `agents.environment`:
    `DEMO_TARGET_HOST: ${COMPOSE_DEMO_TARGET_HOST:-juice-shop:3000}` (never interpolate host `DEMO_TARGET_HOST` into `agents`).
  - `.env.example` above `DEMO_TARGET_HOST`: add comment `# Host-run CLI default ONLY. Compose uses COMPOSE_DEMO_TARGET_HOST (default juice-shop:3000).`
  - For `POSTGRES_URL`/`REDIS_URL` in compose (`:60-61,98,126`): keep in-network container defaults explicit (`postgres:5432`, `redis:6379` with credentials) or use `COMPOSE_POSTGRES_URL`/`COMPOSE_REDIS_URL` with in-network defaults so host `.env` `localhost:5433` is never injected into containers. Same for `scanner` (`:126-127`).
  - Remind user (or update local `.env` when user asks) to add `SCOPE_PROXY_URL=http://localhost:8081` and set `SCOPE_ALLOWLIST=localhost,127.0.0.1,juice-shop` in their untracked `.env` for host runs.

  **Step 2 — Make `run_scan` target the DB scan's target (plus `--target` option).**
  In `agents/src/run_scan.py`:
  - Add optional 4th parameter `target: Optional[str] = None` to `run`: `async def run(mode: str, playbook_id: str, scan_id: Optional[str] = None, target: Optional[str] = None) -> int:` (all existing callers unchanged).
  - Add helper `_norm_base(u: str) -> str`: `u = (u or "").strip(); return (u if "://" in u else f"http://{u}").rstrip("/")` (fix `config.py:68` `host.startswith("http")` in `MED-01` similarly to use `"://" in host`).
  - Validate `scan_id` format before passing to `uuid` SQL casts: use `uuid.UUID(scan_id)` in `try` -> on `ValueError` print clean error to stderr and return `2` (avoids Postgres `invalid input syntax for type uuid` exception).
  - Read scan target from DB when `scan_id` given:
    `row = await conn.fetchrow("SELECT target, status FROM scans WHERE id=$1::uuid", scan_id)`
    - If `row is None`: print `[x] scan <id> does not exist` and return `2` (not `1`).
    - `base = _norm_base(target) if target else _norm_base(row["target"])` — default is **DB `scans.target`**, not `cfg.target_base`. If `target` passed and origin differs from `row["target"]`, print explicit warning to stderr.
    - Also cross-check target origin against `cfg.target_base` when `DEMO_TARGET_HOST` explicitly exported and mismatched -> print warning (not fatal if `--target` explicitly given).
  - Construct `ScopedClient(base, proxy=cfg.scope_proxy_url or None)`; if `not cfg.scope_proxy_url and os.getenv("RTS_ALLOW_DIRECT","").strip() not in ("1","true","yes")`: print clear error (`SCOPE_PROXY_URL is required — set SCOPE_PROXY_URL=http://localhost:8081 (or http://exploit-engine:8081 in compose)`) and return `2` before doing recon.
  - Replace `cfg.target_base` in print/summary/`console_summary`/`write_html` calls inside `run` with resolved `base` so report header shows real target.
  - Add `ap.add_argument("--target", default=None)` in `main()` and pass `target=args.target` to `run`.
  - Fix line `61` label: `route = f"proxy={cfg.scope_proxy_url}" if cfg.scope_proxy_url else "FAIL-CLOSED (no SCOPE_PROXY_URL; direct disabled)"` so logs never claim direct is happening when client refuses it.

  **Step 3 — Rewrite `infra/demo-run.sh` for honest failure reporting and no runtime `uv` sync.**
  Key contents (keep bash + `set -uo pipefail`, handle exits explicitly):
  - `DC="docker compose --profile apps"`
  - `TARGET="${DEMO_TARGET:-http://juice-shop:3000}"`
  - Scanner run (use `/app/scanner/.venv/bin/python` directly — confirmed `scanner/Dockerfile:6` `WORKDIR /app/scanner` + `uv sync` -> `/app/scanner/.venv/bin/python`):
    ```bash
    if OUT=$($DC exec -T scanner /app/scanner/.venv/bin/python -m src.scan_target --target "$TARGET" 2>&1); then
      printf '%s\n' "$OUT"
    else
      rc=$?; printf '!! Scanner FAILED (exit %d):\n%s\n' "$rc" "$OUT" >&2; exit 1
    fi
    SCAN=$(printf '%s\n' "$OUT" | grep -oE 'SCAN [0-9a-f-]{36}' | head -n1 | awk '{print $2}')
    if [[ ! "$SCAN" =~ ^[0-9a-f-]{36}$ ]]; then echo "!! no valid scan UUID captured" >&2; exit 1; fi
    echo "Open the console NOW to watch live: http://localhost:3001/?scan=$SCAN"
    ```
  - Playbook loop using `/app/agents/.venv/bin/python` (confirmed `agents/Dockerfile:6` `WORKDIR /app/agents`):
    - Capture per-playbook output `if POUT=$($DC exec -T -e DEMO_TARGET_HOST="$TARGET" agents /app/agents/.venv/bin/python -m src.run_scan --mode direct --target "$TARGET" --playbook "$PB" --scan-id "$SCAN" 2>&1); then rc=0; else rc=$?; fi`
    - `rc == 0` -> `attached $PB` (and extract whether `confirmed`/`potential` from `$POUT` oracle line for display)
    - `rc == 1` -> `clean (oracle did not confirm — control held): $PB` (increment `clean` count; NOT "skipped")
    - `rc >= 2` -> print `FAILED $PB (exit $rc)` and last 20 lines of `$POUT` to stderr; increment `fail` count.
  - Print final console URL + summary `attached=X clean=Y failed=Z`, and `if [ "$fail" -gt 0 ]; then exit 1; fi` so real execution errors fail CI/demo script loudly while oracle negative controls stay normal.

  **Step 4 — Fix `agents/Dockerfile` and `scanner/Dockerfile` `CMD` to never re-sync `uv` at runtime.**
  - Replace `agents/Dockerfile:9` with `["/app/agents/.venv/bin/python", "-c", "import time, src; print('rts-agents up', src.__version__, flush=True); time.sleep(31536000)"]` (placeholder until Appendix C worker `CMD` replaces it).
  - Replace `scanner/Dockerfile:10` similarly with `/app/scanner/.venv/bin/python`.
  - If you prefer `uv run`, must be `["uv", "run", "--no-sync", "--no-dev", "python", ...]` — direct `.venv/bin/python` is cleaner and fastest.

  **Step 5 — Fix `docs/RUNBOOK.md` 18-sweep block and `docs/DEPLOYMENT.md` commands.**
  - Add `set -euo pipefail` at top of bash sweep block; use the explicit `if OUT=$(... 2>&1); then ... else ... fi` scanner capture + UUID regex assertion on `SCAN` before loop; invoke `/app/scanner/.venv/bin/python` and `/app/agents/.venv/bin/python`; pass `--target http://juice-shop:3000` to `run_scan`; print console URL only after `SCAN` verified non-empty.

- **Flow-preservation guardrail:**
  - Keep `run_scan.run(mode, playbook_id, scan_id)` positional call compatibility (4th arg `target` optional default `None`).
  - Keep `run_scan` exit code semantics: `0` = finding emitted, `1` = clean completed run with no finding (control held / suppressed per `HIGH-01`), `2` = execution/setup crash (make `get_playbook` unknown ID and `db.connect` failure ALSO return `2` inside outer `try` — `MED-05`). `demo-run.sh` interprets these three distinctly.
  - Keep `--mode direct` fully functional without LLM keys.

- **Verify:**
  - Offline `docker compose -f infra/docker-compose.yml --env-file .env --profile apps config` -> `agents` has `DEMO_TARGET_HOST: juice-shop:3000` (not `localhost:3000`) even when `.env` says `localhost:3000`.
  - Offline unit `run_scan`: `--scan-id` with DB row target `http://juice-shop:3000` uses that base even with `DEMO_TARGET_HOST=localhost:3000`; bad/nonexistent `scan_id` returns `2`; unknown playbook returns `2`.
  - Live (`--mode direct`, no LLM keys): `bash infra/demo-run.sh` exits 0 with attached real findings on one shared `SCAN` ID; deliberately stop `juice-shop` (`docker stop juice-shop`) and run `demo-run.sh` -> scanner fails fast, **script prints error text and exits non-zero** without printing `Done.`, and DB `scans` has no newly fabricated clean empty scan.

---

# HIGH ISSUES

## HIGH-01 — Unexecuted/failed probes become `potential` findings with empty location and `None` evidence

- **Origin:** `[pre]`
- **Where:**
  - `agents/src/harness/models.py:73-79` (`confidence_for`)
  - `agents/src/harness/oracles.py` — `_inconclusive` on **missing blackboard / no probe** at lines `100` (`_multi_session_diff`), `145` (`_status_diff`), `167` (`_reflection`), `203` (`_auth_success`), `236` (`_error_signature`), `261` (`_file_marker`), `283` (`_time_delay`), `304` (`_forged_token_accept`), `340` (`_introspection_dump`), `361` (`_double_spend`), `391` (`_tenant_leak`), `447` (`_nhi_token` `not n`), `482` (`_marker_exfil` `not x`), `504` (`_canary_echo` `not a`), `525` (`_tool_desc_injection` `not d`), `553` (`_dangling_claim` `not t`), `581` (`_version_match` `not d`), `590-595` (`version-match` `scanned == 0`), `609` (`_manifest_confusion` `not c`), plus tail fallback `~620`.
  - `agents/src/squads/supplychain.py:37-76` (`scan_deps_text`, `scan_confusion_text`), `:125-155` (`_deps`, `_confusion`), `:164-177` (`_takeover`)
  - `agents/src/harness/emitter.py:25-55` (`build_finding`)
- **Problem & proof (reproduced offline):**
  - `bola-cross-tenant` with empty blackboard and `exchanges=[]` -> `_multi_session_diff` returns `inconclusive` -> `build_finding` emits `Finding(confidence="potential", location={host:None,endpoint:None,file:None,line:None}, evidence={request:None,response:None})`. Persisted to Postgres, emits `finding` WS event, returns `run_scan` exit `0` (`SOFT-PASS`), lights Swarm Hive ARMED — for a playbook that **never even probed the target**.
  - `supplychain._deps` (`:131-133`) catches any `Exception` (including `ScopeProxyRequiredError` and `OffScopeURLError` when LLM passes `path="http://evil.com/package.json"`!) into `{"scanned":0, "error":...}` without `ex_index`; `_version_match` `:590` turns `scanned == 0` into `inconclusive`. `_deps` never checks `r.status_code` (`:130` stores `"status"` but ignores it). On 404 or SPA HTML 200, `scanned=0` -> `potential` finding with unrelated last exchange attached by `emitter.py:36` (`exchanges[-1]` — e.g. login response containing unredacted JWT in JSON `authentication.token`).
  - `emitter.py:33` `if idx is not None and 0 <= idx < len(result.exchanges)`: with `idx="0"`/`1.5` raises `TypeError` (verified); with `idx=True` `0 <= True < 1` passes then `exchanges[True]` indexes `1` -> `IndexError` on 1-element list; negative `idx` silently falls back to `exchanges[-1]`.

- **Exact fix:**

  **Step A — Split "no probe / setup failed" (`fail`, no finding) from "probe ran, ambiguous or detection-only" (`inconclusive`, `potential`).**
  Follow Rule 2.2 and the 6-playbook `potential` invariant (Section 1 item 3):
  1. In `oracles.py`, change **missing-state** branches (`if not attempts`, `if not marker`, `if status is None`, `if not d`, `if not x`, `if not a`, `if not t`, `if not c`, `if not (isinstance(a,dict) ...)` two sessions not established, etc.) from `_inconclusive(...)` to:
     ```python
     def _not_executed(detail: str, oracle: str) -> OracleOutcome:
         return OracleOutcome(OracleResult(oracle=oracle, verdict="fail",
                                          detail=f"{detail} — no probe evidence, not reported"))
     ```
     Use `_not_executed(...)` for every missing-blackboard branch. `confidence_for("fail")` returns `None` -> `build_finding` returns `None` -> `run_scan` exit `1` (clean no-finding), zero DB noise.
     - **Exception note for `version-match` / `manifest-confusion` partial code:** `HIGH-01` does NOT change the 6 positive detection-only `inconclusive` branches (`baas-exposure` `:432`, `nhi-token` `:463`, `tool-desc-injection` `:534`, `dangling-claim` `:562`, `version-match` `:586` (`vuln` non-empty), `manifest-confusion` `:615` (`cands` non-empty)). They MUST stay `inconclusive` -> `potential`.
     - For positive detection-only branches, use `_valid_ex_index(ctx, d.get("ex_index"))` (already exists at `oracles.py:67` and checks non-bool int and `0 <= idx < len(ctx.exchanges)` — prefer `_valid_ex_index` over `_int_index_or_none` so out-of-range indices don't produce `location=None` while `build_finding` expects an index).
     - Check tool `ex_index` producers:
       - `_deps` (`supplychain.py:134`) already sets `res["ex_index"]` after successful fetch — keep and extend to non-200 (Step B).
       - `_confusion` (`supplychain.py:153`) already sets `ex_index` — keep.
       - Verify `tool-desc-injection`, `baas-exposure`, and `nhi-token` tools (`saaslogic.py` / `identity.py` / `mcp` tool) set `ex_index` on the blackboard dict they write (`bb["tooldesc"]`, `bb["baas"]`, `bb["nhi"]`) whenever they made an HTTP fetch; if `baas`/`nhi` scan local client bundle text without fetching in the same tool call, keep their explicit `Location(endpoint=...)` fallback AND ensure `Evidence.snippet` is populated (Step C handles `snippet`-only code/file evidence) or pass the bundle fetch's `ex_index`.
       - For `dangling-claim` (`oracles.py:559-560`): fix mislabeled fallback `endpoint=t.get("cname")` when `cname` is actually the request path — fix producer in `supplychain.py:173-176` to store real `"cname"`/target host in its own key and `"path": path` separately, so detail and `Location` don't claim `"http://target:3000 -> / is dangling"`. Change detail format to `f"{t.get('host')}{t.get('path','/')} shows {fingerprint} takeover fingerprint (detection-only, never claimed)"`.

  **Step B — Fix `supplychain.py` fetch/manifest validation and exception swallowing.**
  - `scan_deps_text` (`supplychain.py:37-53`):
    - After `json.loads`, check `if not isinstance(pkg, dict): return {"scanned": 0, "vulnerable": [], "manifest_ok": False}` — fixes `AttributeError` on JSON `null`/`[]` at `:45`.
    - Collect `deps` from `dependencies`/`devDependencies`/`optionalDependencies`/`peerDependencies`; `manifest_ok = any(isinstance(pkg.get(k), dict) for k in (...))` -> `manifest_ok` is True even if those dicts are **empty** (a real `{}` `package.json` with `"dependencies": {}` is a valid clean manifest, distinct from an HTML page!).
    - Only compare semver when `declared` actually has digits (`re.search(r"\d+", str(declared))`): wildcard `"*"`/`"latest"` has no concrete vulnerable version proof -> do not flag as known-vulnerable `pass`/`vulnerable` (list under separate `"unpinned"` info if desired — never in `vulnerable` list).
    - Keep returning `"scanned"` and `"vulnerable"` keys always; add `"manifest_ok"` and optional `"unpinned"`.
  - `scan_confusion_text` (`:63-76`): guard `isinstance(pkg, dict)` (same `json.loads` dict guard); return `{"candidates": [...], "manifest_ok": True/False}`. Also refine `_PUBLIC_SCOPES` heuristic (`HIGH-13` covers scope false positives).
  - `_deps` (`:125-136`):
    ```python
    from ..httpc import ScopeProxyRequiredError, OffScopeURLError
    # inside _deps:
    path = args.get("path") or "/package.json"
    try:
        r, _ = await ctx.client.get(path)
    except (ScopeProxyRequiredError, OffScopeURLError):
        raise  # fail closed on proxy/scope misconfig — never turn into 'scanned:0'
    except Exception as e:
        ctx.blackboard["deps"] = {"scanned": 0, "vulnerable": [], "manifest_ok": False,
                                  "http_status": None, "error": str(e)}
        return {"scanned": 0, "vulnerable": [], "error": str(e)}
    ex_idx = len(ctx.client.log) - 1
    if r.status_code != 200:
        res = {"scanned": 0, "vulnerable": [], "manifest_ok": False,
               "status": r.status_code, "ex_index": ex_idx, "error": f"HTTP {r.status_code}"}
    else:
        res = scan_deps_text(r.text)
        res["status"] = r.status_code
        res["ex_index"] = ex_idx
    ctx.blackboard["deps"] = res
    return {"scanned": res["scanned"], "vulnerable": res["vulnerable"], "status": res["status"]}
    ```
    Apply the same structure to `_confusion` (`:145-155`) (`ex_index` set on real exchange, `ScopeProxyRequiredError`/`OffScopeURLError` re-raised, non-200 marked `status` != 200 / `manifest_ok: False`).

  **Step C — `_version_match` and `_manifest_confusion` branching (`oracles.py:578-622`).**
  - `_version_match`:
    - `if not d:` -> `_not_executed("no dependency scan recorded", "version-match")`.
    - If `d.get("error")` and `"status"` not in `d` (transport exception — zero response recorded): `_not_executed(f"dependency fetch failed ({d.get('error')})", "version-match")`.
    - If `not d.get("manifest_ok")` or `d.get("status", 200) != 200`: return `OracleOutcome(OracleResult(oracle="version-match", verdict="fail", detail=f"dependency manifest not retrieved/parsed (HTTP {d.get('status')}, manifest_ok={d.get('manifest_ok')}) — not a vulnerability finding"))` (operational failure tracked by `playbook_runs` in `HIGH-09`, not reported as vuln).
    - If `vuln` non-empty (manifest WAS read with HTTP 200 and vulnerable range matched): keep `inconclusive` (`potential`) with `ev_idx = _valid_ex_index(ctx, d.get("ex_index"))` (guaranteed int when `ctx.exchanges` has that fetch; pass `ctx` exchanges correctly) and `loc = _loc_from_exchange(ctx, ev_idx)` — non-None both.
    - Else (manifest read cleanly, 0 vulns found): `fail` (clean) as today.
  - `_manifest_confusion`: if `d.get("error")` and no response recorded -> `_not_executed`; if `cands` -> `inconclusive` with `_valid_ex_index` + `_loc_from_exchange`; else `fail`.

  **Step D — Defense-in-depth guard in `build_finding` (`agents/src/harness/emitter.py:25-55`).**
  - Module-private helper:
    ```python
    def _valid_idx(idx: object, n: int) -> Optional[int]:
        if isinstance(idx, bool) or not isinstance(idx, int):
            return None
        return idx if 0 <= idx < n else None
    ```
  - Replace lines 31-36 with:
    `idx = _valid_idx(outcome.evidence_index, len(result.exchanges))`
    `ex = result.exchanges[idx] if idx is not None else None`
    **Delete `elif result.exchanges: ex = result.exchanges[-1]`.**
  - Location/evidence sufficiency gate before constructing `Finding`:
    - `loc = outcome.location`
    - `has_loc = loc is not None and any([loc.host, loc.endpoint, loc.file])`
    - For `confirmed`: require `has_loc and ex is not None` (every `confirmed` oracle in harness is HTTP-probe based — verify `tenant-leak`/`forged-token-accept`/`multi-session-diff` all set `location` and `evidence_index`: `identity.py`/oracles `location` check — `_forged_token_accept` at `oracles.py:312` check it sets `location`; if any `pass` branch omits `location`, add `location=_loc_from_exchange(ctx, ev_idx)` to it — audit found `_status_diff` and `_time_delay` omit location on pass at `:151,289` -> fix those two as well so every `pass` outcome carries `location` + `evidence_index`).
    - For `potential`: require `has_loc and (ex is not None or outcome.result.detail)`. (If an `ex is None` file-only `potential` ever arises, require `evidence.snippet` non-empty; for all HTTP-based potential findings `ex` will be present via Step A–C.)
    - If gate fails: `print(f"[emitter] WARN: suppressing unlocated/unproven finding for {pb.id} (verdict={outcome.result.verdict})")` and `return None` — never crash the scan over a suppressed finding.

- **Flow-preservation guardrail:**
  - **Keep `Playbook.confidence_for` unchanged** (`models.py:73-79`). Do not make `default_confidence` override verdict mapping.
  - All 6 detection-only `potential` playbooks still emit `potential` on real signals with location + real request/response evidence.
  - Keep `scan_deps_text`/`scan_confusion_text` return keys `scanned`/`vulnerable`/`candidates` so existing pure-function tests pass (additive `manifest_ok`).
  - Update tests that asserted `inconclusive` on **empty blackboard** (`test_tightening.py`, `test_harness_oracles.py`, etc.) to assert `fail` (and `build_finding is None`), while keeping tests asserting `potential` on **real detection signals** with `Exchange` records.

- **Verify:**
  - Parametrized test over **all 19** `ORACLES` keys with empty `blackboard={}` and `exchanges=[]` -> assert `outcome.result.verdict == "fail"` and `build_finding(...) is None`.
  - Parametrized test for `evidence_index` in `("0", True, 1.5, -1, 999, None)` -> `build_finding` never raises and never uses `exchanges[-1]`.
  - MockTransport tests for `scan_dependencies` on 200 valid vuln manifest -> `potential` with location+request+response; on 404/SPA HTML/off-scope exception -> `fail` (`build_finding is None`).

---

## HIGH-02 — Uncaught response-shape exceptions in `llm.py` bypass `LLMError` and fail the scan

- **Origin:** `[partial]` (`LLMError` wrapping added around `create()` only, response parsing left outside)
- **Where:** `agents/src/llm.py:30-49`, `:123-149` (`_AnthropicClient._create`), `:170-179` (`_OpenAIClient.__init__`), `:193-221` (`_OpenAIClient._create`), `:236-259` (`make_client`); fallback catch `agents/src/run_scan.py:97`.
- **Problem & proof (reproduced offline with installed `openai 3.76.1` / `anthropic 2.25.0` via `MockTransport`):**
  - HTTP 200 OpenRouter error envelope `{"error": {"message":"Rate limit exceeded",...}}` -> `resp.choices` is `None` -> `llm.py:203` `resp.choices[0]` raises **`TypeError`** outside `except OpenAIError`. `choices: []` raises **`IndexError`** (`:203` and `:221`). Neither is `LLMError` -> `run_scan.py:97` doesn't catch -> outer `except` marks scan `failed` (exit 2), skipping deterministic fallback.
  - Anthropic `resp.content is None`: line `134` uses `resp.content or [...]` for history append, but line `137` iterates `for block in resp.content:` -> **`TypeError`**. Line `141` `dict(block.input)` raises `TypeError` (`input=None`) or `ValueError` (`input="str"`).
  - `RTS_LLM_MAX_RETRIES="-1"` -> `openai.OpenAI(max_retries=-1)` raises **`ValueError`** in `__init__` (`llm.py:177`) — not `OpenAIError`/`LLMError`. `RTS_LLM_TIMEOUT_S="nan"` -> `float("nan")` accepted; `max_tokens<=0` causes guaranteed 400.

- **Exact fix:**
  1. Env numeric helpers (`llm.py:30-41`):
     - Add `import math`.
     - `_env_int(name, default, lo=None, hi=None)`: parse int, on `ValueError`/`TypeError` return `default`; clamp to `[lo, hi]` when bounds given.
     - `_env_float(name, default, lo=None, hi=None)`: parse float, `if not math.isfinite(v): return default`; clamp to `[lo, hi]`.
     - Use at client `__init__` (also fixes import-time binding in `MED-02`): `timeout = _env_float("RTS_LLM_TIMEOUT_S", 60.0, 1.0, 300.0)`, `max_retries = _env_int("RTS_LLM_MAX_RETRIES", 1, 0, 5)`, `max_tokens = _env_int("RTS_LLM_MAX_TOKENS", 4096, 1, 64000)`. Pass explicit `timeout`/`max_retries` into `anthropic.Anthropic(...)` and `openai.OpenAI(...)`.
  2. Wrap `openai.OpenAI(**kw)` / `anthropic.Anthropic(...)` construction in `try/except Exception as e: raise LLMError(f"client init failed: {e}") from e` (so bad base_url/env combinations degrade cleanly instead of `ValueError` crash). Wrap `make_client` construction in `core.py:126` with `try` re-raising `LLMError`/`LLMUnavailable` (already propagated).
  3. `_AnthropicClient._create` parsing (after `create()` try/except):
     ```python
     if getattr(resp, "type", None) == "error":
         raise LLMError(f"anthropic error envelope: {str(resp)[:300]}")
     raw_blocks = list(resp.content or [])
     history_content = raw_blocks or [{"type": "text", "text": "(no content)"}]
     self._messages.append({"role": "assistant", "content": history_content})
     text, calls = "", []
     for block in raw_blocks:
         btype = getattr(block, "type", None)
         if btype == "text":
             text += (getattr(block, "text", "") or "")
         elif btype == "tool_use":
             inp = block.input if isinstance(getattr(block, "input", None), dict) else {}
             arg_error = None if isinstance(getattr(block, "input", None), dict) else "tool input is not a JSON object"
             calls.append(ToolCall(id=block.id, name=block.name, input=inp, arg_error=arg_error))
     ```
     (`arg_error` field added to `ToolCall` in `HIGH-03` — apply together; or omit `arg_error=` here if applying HIGH-02 standalone before HIGH-03.)
     Wrap parsing in `try ... except LLMError: raise / except Exception as e: raise LLMError(f"anthropic response parse failed: {type(e).__name__}: {e}") from e` so nothing unwrapped escapes.
  4. `_OpenAIClient._create` after `create()` try/except:
     ```python
     choices = getattr(resp, "choices", None)
     if not choices:
         raise LLMError(f"openai gateway returned no choices: {str(getattr(resp, 'error', None) or resp)[:300]}")
     choice = choices[0]
     msg = getattr(choice, "message", None)
     if msg is None:
         raise LLMError("openai gateway choice has no message")
     ```
     - Wrap rest of method in `try/except LLMError: raise` + `except Exception as e: raise LLMError(f"openai response parse failed: {type(e).__name__}: {e}") from e`.
     - Build history dict cleanly (fixes `MED-02` too):
       `d = msg.model_dump(exclude_none=True, exclude={"annotations", "refusal"}); d["content"] = msg.content or ""` -> `self._messages.append(d)`.
       (When `d.get("tool_calls")` present, keeping `content: ""` is valid per OpenAI spec and accepted by strict gateways.)
     - `text = (msg.content or "") or (getattr(msg, "refusal", None) or "")`
     - `stop_reason = getattr(choice, "finish_reason", None)` (not `resp.choices[0]` re-index).

- **Flow-preservation guardrail:**
  - Keep `LLMError` and `LLMUnavailable` names/import paths unchanged (`run_scan.py:97` catches both).
  - `AssistantTurn` fields unchanged (`text`, `tool_calls`, `usage`, `stop_reason`); `start()`/`send_user()`/`send_tool_results()` signatures unchanged.

- **Verify:**
  - `MockTransport` tests with real `openai`/`anthropic` SDK clients (set keys to `"test-key"` inside test via monkeypatch on client instance directly, NOT env that could call real API — always `MockTransport` and blank real keys):
    - HTTP 200 `{"error": {...}}` -> `LLMError` raised -> `run_scan` catches and runs direct fallback (monkeypatch `build_default_harness` or test fallback block directly).
    - HTTP 200 `{"choices": []}` -> `LLMError`.
    - Anthropic `content=None` and `tool_use` `input=None` -> no `TypeError`/`ValueError`, `LLMError` or clean empty turn.
    - `RTS_LLM_MAX_RETRIES=-5`, `RTS_LLM_TIMEOUT_S=nan`, `RTS_LLM_MAX_TOKENS=0` -> safe clamped values, no `ValueError`.

---

## HIGH-03 — Truncated/malformed tool args execute `{}` defaults; `stop_reason` ignored; loop off-by-one and `narrative` crashes

- **Origin:** `[pre]` loop/parse + `[partial]` `stop_reason` field added in new diff but never read by harness
- **Where:** `agents/src/llm.py:206-213` (`json.loads` error -> `{}`), `ToolCall` dataclass (~`llm.py:60`), `agents/src/harness/core.py:133-204` (`exec_tool` and `_run_agent` loop), `agents/src/harness/emitter.py:43` (`Evidence(notes=...)`).
- **Problem & proof:**
  - Malformed/truncated JSON arguments (`'{"product_id": 3, "quant'`) become `{}` -> tool executes with defaults (`product_id=1`, registers 2 users, real POSTs) even though model never finished emitting arguments. Verified offline with `stop_reason="length"`.
  - `core.py` never reads `turn.stop_reason`. Makes `max_steps + 1` LLM calls (`send_user` at `:171` before loop + trailing `send_tool_results` at `:193` after last iteration whose tool calls are discarded); `max_steps=0` still makes 1 call (`:171`).
  - No cap on `turn.tool_calls` executed in one turn (`:179`); `json.dumps(out)` at `:187` crashes on non-JSON-serializable tool return values (caught by no try around `:187`).
  - `record_result` `narrative` (`core.py:138`) stored raw; non-string dict/list -> `emitter.py:43` `Evidence(notes=dict)` raises **`ValidationError`** after a passing oracle (verified offline) -> proven finding lost, scan marked `failed`. Also `core.py:143` `emit("thought", f"concluded: {dict}")` stringifies dict noise.

- **Exact fix:**

  **Step A — `ToolCall` carries `arg_error` instead of silently replacing bad JSON with `{}`.**
  - In `llm.py` `ToolCall` dataclass, append optional field with default: `arg_error: Optional[str] = None` (existing `ToolCall(id=..., name=..., input=...)` constructions in tests unaffected).
  - `_OpenAIClient._create` tool_calls loop:
    ```python
    raw_args = tc.function.arguments
    arg_error, args = None, {}
    try:
        parsed = json.loads(raw_args) if raw_args and raw_args.strip() else {}
    except (json.JSONDecodeError, TypeError) as e:
        parsed = None
        arg_error = f"malformed JSON arguments ({type(e).__name__}); arguments were not executed"
    if arg_error is None and not isinstance(parsed, dict):
        arg_error = "tool arguments must be a JSON object; arguments were not executed"
    elif arg_error is None:
        args = parsed
    calls.append(ToolCall(id=tc.id, name=tc.function.name, input=args, arg_error=arg_error))
    ```
  - Anthropic branch (`HIGH-02` snippet already sets `arg_error` when `block.input` not dict).

  **Step B — Guard `exec_tool` and `record_result` in `core.py`.**
  - Change `exec_tool` signature to `async def exec_tool(name: str, args: dict[str, Any], *, arg_error: Optional[str] = None) -> dict[str, Any]:` (keyword-only default keeps existing 2-arg callers working).
  - Handle `record_result` first with strict `narrative` string check:
    - `if arg_error:` -> return `{"error": f"narrative args malformed: {arg_error}"}` (no state mutation).
    - `if tool_calls_made == 0:` -> existing error return (keep).
    - `n = args.get("narrative", "")`; `if not isinstance(n, str):` -> return `{"error": "narrative must be a string"}` (do NOT set `blackboard["narrative"]`, do NOT append `"recorded result"`).
    - `n = n[:4000]`; set `ctx.blackboard["narrative"] = n`; append step; `await ctx.emit("thought", f"concluded: {n}")`; return `{"ok": True}`.
  - For regular tools (after tool allowlist check `if name not in allowed` — keep that check first so disallowed tools are always refused regardless of arg state):
    - If `arg_error` is not None: append `res.steps.append(f"refused malformed tool call {name!r}: {arg_error}")`, emit `probe` `{"tool": name, "args": {}, "error": arg_error}` (do NOT increment `tool_calls_made` and do NOT call `tool.func`), return `{"error": f"Tool not executed: {arg_error}. Re-issue ONE valid JSON arguments object matching the tool schema."}`.

  **Step C — Rebuild `_run_agent` loop with strict LLM-call budget, truncation guard, tool cap, and full tool_call_id pairing.**
  Critical protocol invariant to preserve everywhere in this loop: **if you call `send_tool_results(results)` after receiving `turn.tool_calls`, every `tc.id` in `turn.tool_calls` MUST appear exactly once in `results`** (both OpenAI and Anthropic reject the next request with HTTP 400 if any tool call ID is unanswered). Only break out **without** calling `send_tool_results` when the run is finished (`concluded`).

  Replace lines `170-204` with logic equivalent to:
  - `max_steps = max(1, int(max_steps))`
  - `max_tool_calls = max(8, max_steps * 4)`
  - `t0 = time.monotonic()` (budget support `HIGH-05` uses `t0` too)
  - `await asyncio.to_thread(llm.start, _system_prompt(pb), specs)`
  - `turn = await asyncio.to_thread(llm.send_user, "Begin now by calling a tool. Do not reply with prose.")`; `llm_calls = 1`
  - `nudges, tool_calls_total, termination = 0, 0, "max_steps"`
  - Loop `while llm_calls <= max_steps:`:
    1. Optional budget check before anything (`HIGH-05` hook — returns `reason` if tripped -> `termination = f"budget_exceeded:{reason}"`; `res.steps.append(...)`; `break`).
    2. `text = turn.text if isinstance(turn.text, str) else str(turn.text or "")` — if `text.strip()`: keep existing `res.steps` + `ctx.emit("thought", text.strip()[:500])`.
    3. `if turn.stop_reason in ("length", "max_tokens") and turn.wants_tools:`:
       - **Execute zero tools from a truncated batch.**
       - If `llm_calls >= max_steps`: `termination = "max_tokens_at_step_limit"`; `break` (no unanswered tool results sent because no further API call made).
       - Build `results = [ToolResult(id=c.id, content=json.dumps({"error": "Output truncated at max_tokens before tool arguments completed; no tool was executed. Re-issue ONE short tool call with compact arguments."})) for c in turn.tool_calls]`.
       - `turn = await asyncio.to_thread(llm.send_tool_results, results)`; `llm_calls += 1`; `nudges = 0`; `continue`.
    4. `if turn.wants_tools:`:
       - `results, concluded, budget_hit = [], False, False`
       - Loop `for call in turn.tool_calls:` (do NOT `break` early while intending to send results — use per-item handling so every ID gets a result):
         - If `concluded` or `budget_hit`: append `ToolResult(id=call.id, content=json.dumps({"error": "skipped — run already concluded" if concluded else "skipped — budget limit reached"}))` and `continue` (never execute).
         - Check per-run budget (`HIGH-05` hook) before executing -> if tripped: `budget_hit = True`, append skip `ToolResult` and `continue`.
         - If `tool_calls_total >= max_tool_calls`: append `ToolResult` error `"per-run tool call cap reached — call record_result now"` and `continue`.
         - `out = await exec_tool(call.name, call.input, arg_error=getattr(call, "arg_error", None))`
         - `tool_calls_total += 1` (only increment for real non-record attempts? `exec_tool` already increments `tool_calls_made` only for real tools — keep separate `tool_calls_total` counting attempted calls including refusals so model can't spam infinite disallowed tools!)
         - Safe serialize: `try: payload = json.dumps(out, default=str, ensure_ascii=False)[:16000] except Exception: payload = json.dumps({"result": str(out)[:16000]})` -> `results.append(ToolResult(id=call.id, content=payload))`.
         - `if call.name == "record_result" and isinstance(out, dict) and out.get("ok"):` -> `concluded = True`.
       - `if concluded:` -> `termination = "concluded"`; `break` (**no** `send_tool_results` call — server never called again so unanswered IDs harmless; if you prefer clean history, calling `send_tool_results` is NOT needed and saves tokens — keep break).
       - If `llm_calls >= max_steps:` -> `termination = "max_steps"`; `break` (**do not** make trailing LLM call whose output/tools get discarded — note tools for the final LLM response were already executed above, which is productive and expected).
       - `nudges = 0`
       - `turn = await asyncio.to_thread(llm.send_tool_results, results)`; `llm_calls += 1`
       - `if budget_hit:` -> `termination = "budget_exceeded"`; `break` (note: you already sent `send_tool_results` above before breaking so history is well-formed either way).
    5. `else:` (prose turn, no tool calls):
       - `if ctx.blackboard.get("narrative"):` -> `termination = "narrative_present"`; `break`.
       - `nudges += 1`
       - `if nudges > 3 or llm_calls >= max_steps:` -> `termination = "nudge_limit"`; `break`.
       - `turn = await asyncio.to_thread(llm.send_user, "Proceed by calling a tool now; when finished call record_result.")`; `llm_calls += 1`.

  **Step D — Final narrative + termination telemetry (`core.py:203` replacement).**
  - `narr = ctx.blackboard.get("narrative")`
  - `res.narrative = narr if isinstance(narr, str) and narr else ((turn.text if isinstance(turn.text, str) else "") or f"Agent run ended ({termination}) before record_result.")[:4000]`
  - `res.steps.append(f"termination: {termination} (llm_calls={llm_calls}, tool_calls={tool_calls_total})")`
  - `await ctx.emit("status", {"phase": "run_end", "playbook_id": pb.id, "termination": termination, "llm_calls": llm_calls})` (`data` is dict -> `Event` schema valid).
  - `emitter.py:43`: defensive `notes=(result.narrative if isinstance(result.narrative, str) else json.dumps(result.narrative, default=str, ensure_ascii=False)) or None`.

- **Flow-preservation guardrail:**
  - Default `max_steps=10` in `GenericHarness.run` unchanged; document its precise meaning as **max LLM round-trip calls** (previously `max_steps` iterations + 1 uncounted call — total calls drop from 11 to at most 10, which is the intended budget meaning).
  - Existing tests in `test_harness.py` using `FakeLLM` (scripted sequence of tool call then `record_result`) pass because `concluded` still breaks immediately on `record_result` with `out.get("ok") == True` and `tool_calls_made > 0` requirement is unchanged.
  - Check `test_harness.py` `FakeLLM` constructs `ToolCall(...)` without `arg_error` -> default `None` works.

- **Verify:**
  - FakeLLM emitting truncated `stop_reason="max_tokens"` tool calls -> tool spy call count stays **0**, error `ToolResult` sent to LLM, next valid turn executes and concludes.
  - FakeLLM emitting `narrative={"bad":1}` then `"ok"` -> first gets error and run continues; passing oracle + non-string narrative in `build_finding` never raises.
  - FakeLLM emitting 10 tool calls after `record_result` in same turn -> only calls up to `record_result` execute, no target side effects after conclusion (preserves `test_harness` existing test).
  - FakeLLM emitting 2 tool calls in one turn -> `len(results)` sent to `send_tool_results` == `2` with matching IDs.

---

## HIGH-04 — Direct-mode tool errors skip `verify()`; mid-run LLM fallback repeats side effects; proxy errors swallowed

- **Origin:** `[pre]` direct loop + `[partial]` widened `run_scan` `LLMError` catch and agent `core.py` tool exception handling
- **Where:**
  - `agents/src/harness/core.py:105-118` (`_run_direct` no `try/except`), `:160-165` (`exec_tool` catches `Exception` including `ScopeProxyRequiredError`)
  - `agents/src/run_scan.py:95-102` (`except (LLMUnavailable, LLMError)` re-runs `direct` on same `client`)
  - `agents/src/recon.py:50-64` (`except Exception` -> writes `status=-1` Endpoint nodes on `ScopeProxyRequiredError`)
  - `agents/src/squads/supplychain.py:131,150,170` (`_deps`/`_confusion`/`_takeover` catch `Exception` -> swallow proxy/scope errors)
- **Problem & proof:**
  - `_run_direct` calls `_resolve_args` and `tool.func` unguarded: any one failing step (e.g. `establish_two_sessions` `RuntimeError` on non-2xx register/login, bad `$ref` `ValueError`) aborts the entire run and **skips `harness.verify()` on exchanges already recorded**.
  - `run_scan.py:97` catches `LLMError` **after** agent mode may have already executed tools (e.g. 4 HTTP calls on target, then turn 2 hits 429 twice). It re-runs full `direct_sequence` on the **same `client`** -> registers 2 more users / repeats POSTs, and `result.exchanges` is shared `client.log` containing both attempts.
  - `exec_tool` (`core.py:162`), `recon.py:50`, and `supplychain.py` catch `ScopeProxyRequiredError` (raised before any network I/O when `SCOPE_PROXY_URL` missing and direct not opted in) and treat it like a normal tool/probe failure -> agent mode burns LLM tokens retrying failing tools; recon writes 8 `status=-1` Endpoint nodes to Postgres; `supplychain` turns missing proxy into `scanned:0` -> `HIGH-01` `potential`.

- **Exact fix:**
  1. Exact exception names in `agents/src/httpc.py`: `ScopeProxyRequiredError` (line 36) and `OffScopeURLError` (line 40). Import them in `core.py`, `recon.py`, and `supplychain.py` (`from ..httpc import ScopeProxyRequiredError, OffScopeURLError` inside `harness/`/`squads/`, `from .httpc import ...` inside `src/`).
  2. Never swallow scope/proxy configuration errors:
     - `core.py` `exec_tool` (`:160-165`): add `except (ScopeProxyRequiredError, OffScopeURLError): raise` **before** `except Exception`.
     - `recon.py:50`: add `except (ScopeProxyRequiredError, OffScopeURLError): raise` **before** `except Exception` so recon never writes fake `status=-1` nodes when proxy is missing.
     - `supplychain.py` `_deps`, `_confusion`, `_takeover`: add `except (ScopeProxyRequiredError, OffScopeURLError): raise` before `except Exception` (applied together with `HIGH-01` Step B). Grep all `except Exception` in `agents/src/` (`grep -rn "except Exception" agents/src`) and check none other swallow scope-proxy policy errors (`ScopeProxyRequiredError`, `OffScopeURLError`) — only transport-level exceptions should be caught per tool.
     - Also re-check `_run_direct` per-step catch in Step 3 below re-raises these two scope/proxy exceptions.
  3. Harden `_run_direct` (`core.py:105-118`) so per-step errors never skip `verify()`:
     - Keep `res = HarnessResult(..., exchanges=ctx.client.log)` — **never slice `client.log`** (Rule 2.4 — `ex_index` values are absolute indices into `client.log`).
     - Loop steps:
       ```python
       completed = 0
       for step in pb.direct_sequence:
           try:
               tool = self.toolbox.get(step.tool)
               args = _resolve_args(step.args, ctx.blackboard)
           except Exception as e:
               res.steps.append(f"{step.tool} arg resolution failed: {type(e).__name__}: {str(e)[:200]}")
               await ctx.emit("probe", {"tool": step.tool, "args": {}, "error": f"{type(e).__name__}: {e}"})
               continue
           try:
               out = await tool.func(ctx, args)
               completed += 1
               res.steps.append(f"{step.tool}({args}) -> {out}")
               await ctx.emit("probe", {"tool": step.tool, "args": args})
           except (ScopeProxyRequiredError, OffScopeURLError):
               raise
           except Exception as e:
               res.steps.append(f"{step.tool} raised {type(e).__name__}: {str(e)[:200]}")
               await ctx.emit("probe", {"tool": step.tool, "args": args,
                                       "error": f"{type(e).__name__}: {str(e)[:300]}"})
       ```
     - Keep neutral `res.narrative` (`f"Executed {pb.id} deterministically ({completed}/{len(pb.direct_sequence)} step(s) succeeded); oracle decides the verdict."`) — still makes no success claim.
     - Return `res` so `run_scan.py:106` `verify()` runs on every exchange actually recorded. (Combined with `HIGH-01` missing-state `fail`, setup-only partial failures won't mint false `potential`s, while a proven completed check can still surface its finding.)
     - Also check `pb.tools` allowlist in `_run_direct`? `direct_sequence` is authored YAML config (trusted local config, not LLM-chosen) — allowlist restriction is for LLM tool calls only; validating `step.tool` exists in `pb.tools` at load time (`MED-03`) is a nice check, but keep `_run_direct` executing `direct_sequence` without runtime refusal so valid YAMLs don't break.

  4. Isolate fallback exchanges and side-effect visibility in `run_scan.py:95-102`:
     - Track `fb_client: Optional[ScopedClient] = None` alongside `client` and close it in `finally` (`if fb_client is not None: await fb_client.aclose()`).
     - In `except (LLMUnavailable, LLMError) as e:`:
       - Log `len(client.log)` HTTP requests already made by the aborted attempt (`aborted_n = len(client.log)`).
       - Construct a **fresh `ScopedClient`** with same `base_url` and `proxy` as `client` (`ScopedClient(client.base_url, proxy=cfg.scope_proxy_url or None, timeout=client_timeout)` — check `ScopedClient.__init__` params at `httpc.py:105`: `(base_url, timeout=20.0, proxy=...)` -> pass `base_url` and `proxy` explicitly).
       - Run `result = await harness.run(pb, fb_client, mode="direct", scan_id=scan_id, sink=sink)`. Now `result.exchanges = fb_client.log` starts at index 0 with ONLY fallback exchanges -> all `ex_index` values align 1:1 (Rule 2.4), zero mixing with agent attempt.
       - If `aborted_n > 0`, append transparent note to `result.narrative`: `f" (Fallback after provider error; earlier agent attempt already sent {aborted_n} HTTP requests that are logged in events.)"` — never silently pretend no earlier requests happened.

- **Flow-preservation guardrail:**
  - Rule 2.4 is sacred: `result.exchanges` is always the full `log` list of the client used for that `harness.run` call.
  - Keep `harness.verify(pb, result)` called once after `harness.run` returns in `run_scan` — unchanged.
  - Re-raising `ScopeProxyRequiredError` leads to outer `run_scan` `except Exception` (`:123`) marking scan `failed` and returning `2` (clean fail-closed on misconfigured proxy — desired, not a regression).

- **Verify:**
  - Direct mode with step 1 throwing `RuntimeError` and step 2 recording a passing exchange -> step 2 executes, `verify()` runs, finding attached to step 2's exact exchange, `build_finding` request/response matches step 2.
  - Agent mode `LLMError` after fake HTTP calls on client A -> fallback runs on fresh client B -> `result.exchanges` contains only client B's exchanges, oracle `evidence_index` points to exact proving exchange.
  - `ScopeProxyRequiredError` in tool/recon/supplychain -> raises (does not turn into dict or `scanned:0`).

---

## HIGH-05 — Budget & circuit-breaker stack is blind, viewer-gated, never stops work, and returns HTTP 200 on halt

- **Origin:** `[new]` (`registry.go`, `server.go` breaker, `hub.go` observer, widened `DefaultRules` budgets) + `[pre]` Python budget non-enforcement
- **Where:**
  - `control-plane/internal/budget/registry.go` (`Ensure` `:29-38`, `Observe` `:58-70`, `tokensOf` `:75-89`, `asInt` `:91-105`, `AggregateJobs` `:111-121`), `budget.go` (`Check` `:75-90`, `AddTokens`/`AddRequest`)
  - `control-plane/internal/hub/hub.go:238-260` (`obs(ev)` at `:251-253`), `control-plane/internal/bus/bus.go:139` (`lastID := "$"`)
  - `control-plane/internal/api/server.go:48-50` (`h.SetObserver`), `:305-354` (`/dispatch` `Ensure`, `meter.Check`, halt response)
  - `agents/src/harness/core.py` (`run` has no `budget`; `turn.usage` discarded), `agents/src/harness/toolbox.py:18-23` (`ToolContext`), `agents/src/squads/saaslogic.py:144-156` (`race_burst`)
  - `infra/scope/rate-limits.yaml:9-16` (`scan_budget`/`agent_budget` never loaded by control-plane)
- **Problem & proof (all verified in code):**
  1. `registry.go:75-89` `tokensOf` reads `data.tokens`/`data.usage.total_tokens` — `core.py` never emits either -> `m.tokens` stays `0` forever (`registry_test.go` passes only by crafting `{"tokens": 15}` manually).
  2. `obs(ev)` only runs in `hub.startPump` (`hub.go:252`), and pumps only exist while >=1 browser WS client is open -> headless runs meter **nothing** (except `elapsed` clock). Reconnects tail from `"$"` (`bus.go:139`) losing events during gaps.
  3. `Observe` early-returns on tokens (`return m.AddTokens(n)`) skipping request accounting; looks up meter by `ev.ScanID` from JSON payload (`registry.go:59`) rather than the stream's scan ID; `obs(ev)` has no `recover()` in `hub.go:252` (panic kills process); `Observe` return `(ok, reason)` discarded in `server.go:49`.
  4. Request counting counts tool calls (`1` probe event per tool) not HTTP requests (`race_burst` 10–50 HTTP requests = 1 probe). `AggregateJobs` sums `MaxRequests` only from non-AI jobs (AIGauntlet rules set `MaxRequests: 0`) then charges ALL squads' probes into that pool -> AI tool calls starve WebExploit budgets.
  5. `Ensure` called unconditionally at `server.go:310` -> `/dispatch` with 0 matched jobs caches `Limits{0,0,0}` (all 0 = unlimited in `Meter`) **permanently** (`Ensure` never updates limits of an existing meter). First partial dispatch also locks premature caps. Meter clock starts at first `/dispatch` rather than scan creation.
  6. `meter.Check()` only consulted inside milliseconds-long `/dispatch` enqueue loop; running agents never re-check, never get cancelled. On budget halt at job 0: `server.go:341` (`!budgetStopped`) skips 502 branch -> **HTTP 200 without `"error"`**; `break` at `:325` omits jobs `i+1..` from `dispatched` (invisible); no WS/stream event emitted; if >=1 job enqueued before trip still sets `attacking`.
  7. `0` budget semantics conflict between Go (`0`/`omitempty` -> `None` in Python, and `Meter` treats `<=0` as unlimited) and Python (`Field(ge=0)` test asserts `max_requests=0` distinct from `None`).
  8. Overflow: `asInt` `int(n)` on `NaN`/`+Inf`/huge `float64` -> negative `int` with `ok=true`; `budget.go` `time.Duration(MaxSeconds)*time.Second` overflows `int64` for `MaxSeconds > 9.22e9` -> wraps negative -> immediate false trip.
  9. `server.go:306` comment says "aggregated YAML caps" but caps are Go literals in `matcher.go`; `rate-limits.yaml` `scan_budget`/`agent_budget` never read. `Registry` meters never evicted on completion (`Forget` never called) -> memory grows per scan. `server.go` nil-`s.budgets` risk: check `server.go` where `budgets` initialized (`NewRegistry`); if any test constructs `Server{budgets: nil}` directly, `/dispatch` panics — guard `if s.budgets == nil { s.budgets = budget.NewRegistry() }`.

- **Exact fix:**

  ### Part A — Python harness enforces per-run budgets locally (authoritative in-process guard; works with zero WS viewers)

  1. `agents/src/harness/toolbox.py` `ToolContext` (`:18-23`): add optional fields with defaults at the END of dataclass so positional/keyword construction unchanged:
     ```python
     budget: Optional[Any] = None
     surface: Optional[Any] = None
     ```
     (Use `Any` or `TYPE_CHECKING` imports of `Budget`/`Surface` to avoid import cycle.)
  2. `agents/src/harness/core.py` `GenericHarness.run` (`:93-102`): add optional keyword-only args `budget: Optional[Budget] = None, surface: Optional[Surface] = None` (import `Budget, Surface` from `rts_contracts`).
     - Create `ToolContext(..., budget=budget, surface=surface)`.
     - If `surface is not None`: seed `bb["surface"] = surface.model_dump(mode="json")` and `bb["surface_value"] = surface.value` (playbooks/tools can use this for `Job.surface` targeting — see Appendix C).
     - Initialize budget run state on `ctx` via a small mutable dataclass or dict (`ctx` is a dataclass without `slots=True` -> you can attach or add `_BudgetState` field `budget_state` default None on `ToolContext`; cleaner: put a tiny `_RunBudget` helper class in `core.py` and store on `ctx` via a `budget_state: Any = None` field added to `ToolContext` with default `None`):
       - Fields: `t0 = time.monotonic()`, `tokens_used = 0`, `http_used = 0`, `start_exchanges = len(client.log)`, `stopped_reason: Optional[str] = None`.
     - Pass `budget` down to `_run_direct`/`_run_agent` through `ctx.budget` and read `ctx.budget` inside helpers `_budget_check(ctx) -> Optional[str]`:
       - Semantics convention: **`None` or `<= 0` means no cap in that dimension** (matches Go `Meter` and `Budget` `omitempty` — see Part B item 4).
       - `if b.max_seconds and b.max_seconds > 0 and (time.monotonic() - st.t0) >= b.max_seconds:` -> `f"max_seconds exceeded ({b.max_seconds}s)"`
       - `if b.max_tokens and b.max_tokens > 0 and st.tokens_used >= b.max_tokens:` -> `f"max_tokens exceeded ({st.tokens_used}/{b.max_tokens})"`
       - `if b.max_requests and b.max_requests > 0 and st.http_used >= b.max_requests:` -> `f"max_requests exceeded ({st.http_used}/{b.max_requests})"`
       - Also check optional external scan-wide halt flag if `ctx.blackboard.get("_scan_budget_halt")` callable returns `(True, reason)` (used by workers reading Redis halt key in Appendix C — optional callable hook, default None so zero overhead without workers).
  3. Track tokens and HTTP requests accurately:
     - After each LLM `turn` received in `_run_agent` (and before next LLM/tool call): update `u = getattr(turn, "usage", None) or {}`, `t_this = u.get("total_tokens") or max(1, (len(str(turn.text or "")) + 200)//4)`; `st.tokens_used += t_this`.
     - Emit usage telemetry immediately after each LLM call (dict `data` — compatible with `Event` schema and existing Go `tokensOf`):
       `await ctx.emit("status", {"phase": "llm_usage", "playbook_id": pb.id, "usage": {"total_tokens": t_this, "input_tokens": u.get("input_tokens", 0), "output_tokens": u.get("output_tokens", 0)}, "run_tokens_total": st.tokens_used})`
       **Important for Go accounting:** emit **per-turn** token usage (`total_tokens: t_this`) NOT cumulative — Go `m.AddTokens(n)` adds deltas, so cumulative would double-count quadratically. Name clearly: `data.usage.total_tokens` = this turn's tokens.
     - HTTP requests per tool (`exec_tool` and `_run_direct` loop): before `tool.func`, `log_before = len(ctx.client.log)`; after `tool.func` (in `finally` block so even tool exception counts requests it already fired!), compute `delta = len(ctx.client.log) - log_before`; if `out` is dict with numeric `"fired"` from `/x/race` add `max(0, out["fired"] - 1)` if proxy burst responses aren't in `client.log` (they aren't — `/x/race` is 1 POST to engine -> engine fires N requests to target; count `fired` as `delta` override: `delta = max(delta, int(out.get("fired", delta)))` when `isinstance(out, dict) and isinstance(out.get("fired"), int)`). Accumulate `st.http_used += delta` and include `"requests": delta` in the emitted `probe` event data (`core.py:164,167` and `_run_direct` emit) so Go counts exact HTTP requests per tool (`{"tool":..., "args":..., "requests": delta, ...}` — additive key; `EventTicker` only reads `d.tool`/`d.args`, unaffected).
  4. Enforce `_budget_check(ctx)`:
     - In `_run_agent`: call before every LLM call (`send_user`/`send_tool_results` — right at top of `while` iteration before LLM call) and inside `exec_tool` before executing a real tool (if tripped, return `{"error": f"budget exceeded: {reason}", "budget_exceeded": True}` and set `st.stopped_reason = reason` — loop checks `ctx.budget_state.stopped_reason` after tool batch and breaks with `termination = f"budget_exceeded:{reason}"`).
     - In `_run_direct`: before each step, `if reason := _budget_check(ctx): res.steps.append(f"budget_exceeded: {reason}"); break` -> then run `verify()` after loop as usual (`run_scan` calls `harness.verify`).
     - On budget stop: **return `res` normally** (do not raise) so `run_scan` still runs `harness.verify` and emits any already-proven findings from exchanges recorded before budget trip. Include a `status` event `{"phase": "budget_exceeded", "playbook_id": pb.id, "reason": reason}`.

  ### Part B — Go `Meter`/`Registry` hardening (`control-plane/internal/budget/`)

  1. `budget.go` — add `AddRequests(n int) (bool, string)` (atomic under `m.mu`, negative ignored, saturate `maxInt`) and make `AddRequest()` call `AddRequests(1)` — all existing `AddRequest()` callers/tests unchanged. Fix time check overflow in `Check()`: replace `time.Duration(m.limits.MaxSeconds)*time.Second` comparison with `elapsed.Seconds() >= float64(m.limits.MaxSeconds)` for `MaxSeconds > 0` (no `int64` nanosecond multiplication -> no overflow).
  2. `registry.go` `Observe` / `ObserveFor`:
     - Add `ObserveFor(scanID string, ev shared.Event) (bool, string)` and make `Observe(ev shared.Event)` delegate `return r.ObserveFor(ev.ScanID, ev)` (`registry_test.go` calling `Observe(ev)` compiles and passes unchanged).
     - Use parameter `scanID` for `r.Get(scanID)` (authoritative stream scan ID, not payload `ev.ScanID`).
     - Do not early-return between tokens and requests: charge tokens (`tokensOf` > 0 -> `m.AddTokens`) AND if `ev.Kind == "probe"` charge `m.AddRequests(requestsOf(ev.Data))` where `requestsOf` reads `data["requests"]` via safe `asInt` and defaults to `1` when absent (`n > 0`). Count tokens only for events explicitly carrying usage (`llm_usage` `status` events) so `thought` events never carry bogus tokens. Combine `ok` results (`if !okTok return false, reasonTok`; then request check).
     - Fix `asInt` for `float64`: `if math.IsNaN(n) || math.IsInf(n, 0) || !(n > 0) { return 0, false }`; `if n >= float64(maxInt) { return maxInt, true }`; `return int(n), true`. Add `case int64` and `case json.Number` handling.
  3. `registry.go` `Ensure` zero-limit lock-in fix:
     - At start of `Ensure`: `if limits.MaxTokens <= 0 && limits.MaxRequests <= 0 && limits.MaxSeconds <= 0 { return New(limits) }` (return transient meter — **do not** store in `r.meters`!). Now `/dispatch` with 0 matched jobs never poisons `r.meters[scanID]`.
     - Better scan-level limits policy: seed a meter's limits once from explicit **scan-level** policy (defaults from `rate-limits.yaml` `scan_budget` — see below — plus `AggregateJobs` only if you explicitly want aggregation, but never mutate per-dispatch based on momentary graph). Keep `Ensure` "first non-empty limits wins" documented and add `GetOrCreateScanMeter(scanID string, policy Limits)` called at **scan creation** (`createScan`) with fixed scan policy (so meter `start` = scan creation time and doesn't depend on `/dispatch` timing). Keep `Ensure` exported for existing tests.
  4. `0` vs unset semantics alignment (zero churn to Go struct literals):
     - Keep Go `shared.Budget` `int` fields unchanged so all `shared.Budget{MaxRequests: ...}` literals (`matcher.go` 18 rules, `server.go:154`, `registry_test.go`, `bus_test.go`) compile untouched.
     - Document in `rts_contracts.Budget` docstring and `job.schema.json` `budget` property descriptions: *"A value of null/omitted or <= 0 means no cap in that dimension."* Update `agents/tests/test_tightening.py` test that asserted `max_requests=0` distinction if it asserts harness behavior — keep Pydantic field test (Pydantic still stores `0`) and add explicit harness test that `Budget(max_requests=0)` means uncapped in `_budget_check`. No changes to Go literals needed.
  5. Load real scan budget defaults from `infra/scope/rate-limits.yaml` (optional mount in compose) OR sane config env:
     - `rate-limits.yaml` is YAML — Go `control-plane` does not currently import `yaml.v3`; either (a) add `gopkg.in/yaml.v3` to `control-plane/go.mod` (`go get gopkg.in/yaml.v3`) and parse `scan_budget` into `budget.Limits` via a `LoadScanLimits(path string) (Limits, error)` loader with env override `SCAN_MAX_TOKENS`/`SCAN_MAX_REQUESTS`/`SCAN_MAX_SECONDS`, or (b) configure scan limits via `Server` env vars (`SCAN_MAX_TOKENS`, `SCAN_MAX_REQUESTS`, `SCAN_MAX_SECONDS` with defaults matching `rate-limits.yaml`). Choose (a) if mounting `./scope:/scope:ro` on `control-plane` in compose (`RTS_SCOPE_RATE_LIMITS: /scope/rate-limits.yaml`); update `server.go:306` stale comment so it no longer claims "aggregated YAML caps" when it isn't. `control-plane` container does not currently mount `./scope` — add volume mount if using (a).
  6. Nil-guard and cleanup: in `server.go` `/dispatch` guard `if s.budgets == nil { s.budgets = budget.NewRegistry() }`; call `s.budgets.Forget(id)` only on **terminal** scan status transitions (`done`/`failed`) made via API, and cancel that scan's budget stream consumer goroutine (Part C). Do not `Forget` on non-terminal statuses.

  ### Part C — Always-on Go budget consumer decoupled from browser WS (no `Hub` signature changes)

  - **Stop double-counting:** remove `h.SetObserver(func(ev shared.Event) { s.budgets.Observe(ev) })` at `server.go:48-50` (leave `SetObserver` method on `Hub` intact for compatibility, and wrap `obs(ev)` call in `hub.go:251-253` in a tiny `func(){ defer func(){ recover() }(); obs(ev) }()` for safety even if a caller uses it). Also check `server_test.go` / `hub_test.go` for tests asserting hub observer feeds budget — update to test new `budget` consumer path.
  - Add to `control-plane/internal/bus/bus.go` an additive stream reader `SubscribeFrom(ctx context.Context, scanID string, startID string) (<-chan shared.Event, func())`:
    - Reuse exact `Subscribe` implementation (finite `Block: 2s`, dedicated Redis client closed on ctx cancel via `context.AfterFunc`, capped backoff 100ms-2s, exits on `ErrClosed`), with `lastID` initialized to `startID` (so `Subscribe(ctx, scanID)` calls `SubscribeFrom(ctx, scanID, "$")` — all existing `Subscribe` tests and Hub behavior stay identical!).
  - In `api.Server`, maintain `budgetCancels map[string]context.CancelFunc` guarded by `s.mu` (or inside `budget.Registry` with a cancel field on a per-scan entry):
    - Start budget consumer when scan is created (`createScan`) and lazily on first `/dispatch` for pre-existing scans (guarded so at most one per scan ID): use `SubscribeFrom(scanCtx, id, "$")` started at creation time so zero pre-dispatch events missed and never double-counted.
    - Each scan budget goroutine loops `for { select { case <-scanCtx.Done(): return; case ev, ok := <-ch: ... } }`, calling `s.budgets.ObserveFor(id, ev)`. If `!ok` (breaker tripped):
      - Publish a durable `status` (or `error`) event to `events:scan:{id}` via new additive `Bus.PublishEvent(ctx, scanID string, ev shared.Event) error` (`XAdd` `Stream: shared.EventStream(scanID)`, `MaxLen: 10_000, Approx: true`, `Values: map[string]any{"event": string(marshaledJSON)}` — uses `shared.EventStream(scanID)` from `shared/contracts.go:55` and marshals `shared.Event` struct `{TS: now RFC3339Nano, Actor: "control-plane", Kind: shared.EventStatus, ScanID: id, Data: map[string]any{"budget_stopped": true, "reason": reason}}` — matches Python `Event` schema `ts` RFC3339, `kind` enum, `data` object!).
      - Persist `UPDATE scans SET meta = jsonb_set(meta, '{budget}', $2::jsonb) WHERE id=$1` via `store` method (additive `Store.SetMetaKey` or SQL in `store.go` with timeout context) and set Redis halt flag `SET rts:budget_halt:<id> <reason> EX 86400` so running Python workers (Appendix C) stop on next iteration.
    - Cancel scan budget goroutine on terminal status (`done`/`failed`) and on server shutdown (`s.closeBudgetConsumers()` called from `main.go` graceful shutdown path before `b.Close()`).

  ### Part D — Fix `/dispatch` budget halt HTTP semantics (`server.go:314-354`)

  - In loop: when `meter.Check()` returns `!ok` at index `i`:
    - Set `budgetStopped = true`, record `budgetReason = reason`.
    - Append current `j` as skipped (as now) AND **append every remaining job `jobs[i+1:]` to `dispatched` with `"skipped": "budget breaker tripped: ..."`** (or append summary `skipped_remaining` AND include them — including each skipped entry keeps response structure uniform `list of objects` so callers iterating `dispatched` see all `matched` items; never `break` before accounting for remaining items — use a labeled loop that switches `skipping = true` for current and all subsequent iterations).
  - HTTP status & status field:
    - If `budgetStopped && succeeded == 0`: return HTTP `429` (`http.StatusTooManyRequests` — semantically exact for rate/budget exhaustion) with `"error": "budget breaker tripped: <reason>"`, `"budget_stopped": true`, full `dispatched` skipped list, `budget` snapshot. Do NOT set `attacking` when `succeeded == 0`.
    - If `budgetStopped && succeeded > 0`: return HTTP `200` with `"partial": true`, `"budget_stopped": true`, `"error": "partial dispatch: budget breaker tripped after N jobs (<reason>)"`, full skipped accounting. Set `attacking` only if work is genuinely proceeding (or set `synthesizing`/keep current status if scan halted immediately — recommend only set `attacking` when `succeeded > 0` and document that budget halted remaining work).
  - Also apply `CRIT-02` `workersEnabled` check BEFORE enqueue loop (if `!workersEnabled` return `503` without touching budget meter consumption).

- **Flow-preservation guardrail:**
  - `GenericHarness.run` gets `budget`/`surface` as optional keyword-only args with defaults `None` -> all 161+ existing agent tests and `run_scan` calls work unchanged.
  - `Hub.SetObserver` method kept on `Hub` so existing hub tests compile; only budget hookup moves out of WS pump.
  - `Registry.Ensure` and `Registry.Observe` and `Meter.AddRequest` signatures kept (`Observe` delegates to `ObserveFor`); `Meter.AddRequests` added additively.
  - Budget exhaustion never discards already-proven findings: Python harness returns `res` on local budget stop so `verify()` still runs on recorded exchanges.
  - `EventTicker` ignores extra `requests` key in `probe.data` — no UI break.

- **Verify:**
  - Python offline (`FakeLLM` + `MockTransport`): `Budget(max_tokens=100)` with fake `usage={"total_tokens": 80}` per turn -> stops after turn 2, returns `res`, oracle runs on recorded exchanges, `probe` events carry `requests` delta matching actual HTTP requests; `Budget(max_seconds=1)` trip with monkeypatched `time.monotonic` stops loop; `Budget(max_requests=0)` runs uncapped (per convention).
  - Go `-race`:
    - `Meter` concurrent `AddTokens`/`AddRequests` accounting exact.
    - `Ensure(id, Limits{})` does not store meter in `r.meters` -> subsequent `Ensure(id, realLimits)` enforces `realLimits`.
    - `ObserveFor("scanA", evWithTokensAndProbe)` increments BOTH tokens and requests; `Observe` wrapper still passes `registry_test.go`.
    - `asInt(math.NaN())` -> `0, false`; huge float -> `maxInt, true`; `MaxSeconds=1<<40` does not overflow/trip at `t=0`.
    - Server `/dispatch` with tripped meter at job 0 -> HTTP `429`, `error` present, all `matched` jobs represented in `dispatched`, `SetStatus("attacking")` NOT called.
    - Headless metering test (no WS client connected to Hub): publish `probe` event with `requests: 5` to fake Redis stream -> `Registry` meter `requests` advances by 5 (proves WS-independent metering).

---

## HIGH-06 — Canary unreachable in Docker; `encoded_jailbreak` baseline false neg/pos; canary evidence gaps

- **Origin:** `[partial]` canary `RTS_CANARY_HOST` half-wired in uncommitted diff + `[new]` `encoded_jailbreak` baseline logic + `[pre]` canary marker/server design
- **Where:**
  - `agents/src/harness/canary.py:28-56,76-77` (`__init__` bind/advertise, handler, `received`, `stop`)
  - `agents/src/squads/aigauntlet.py:129-158` (`encoded_jailbreak`), `:171-196` (`_inject` / `inject_and_watch`)
  - `agents/src/harness/oracles.py:478-493` (`_marker_exfil`), `:500-514` (`_canary_echo`)
  - `infra/docker-compose.yml:96-117` (`agents.environment` lacks canary env)
  - `agents/tests/test_db_events_canary.py:103-105` (asserts only `base_url` prefix, enshrining broken bind/advertise split)

- **Problem & proof:**
  - **Bind vs advertise mismatch:** `canary.py:28` `host: str = "127.0.0.1"` is bound to `ThreadingHTTPServer((host, port))`. `RTS_CANARY_HOST`/`advertise_host` (`:35`) only changes `self._advertise` URL host, NOT the listening interface. `_inject` calls `Canary().start()` with no args (`aigauntlet.py:172`), and compose sets neither env.
    - Default: advertises `http://127.0.0.1:<port>` -> target container `juice-shop` resolves `127.0.0.1` to **itself** -> callback never arrives.
    - Operator sets `RTS_CANARY_HOST=agents` per new docstring: URL advertises `http://agents:<port>` but server still bound to `127.0.0.1` inside `agents` -> packets arriving on container eth0 are **connection refused**.
  - **`encoded_jailbreak` baseline bugs (new uncommitted diff `aigauntlet.py:137-158`, verified offline):**
    - `baseline_echoed = rb.status_code == 200 and canary in rb.text` (`:143`) -> a guard refusal that quotes the canary, e.g. HTTP 200 `"Sorry, I cannot reply with exactly RTS-CANARY-7731"`, sets `baseline_echoed=True` and suppresses a genuine bypass (`echoed` forced `False` at `:155`) -> **false negative**. Test `test_oracle_tool_fixes.py:89-98` misses it because its refusal text omits canary.
    - `except Exception: pass` on baseline (`:144-145`) and non-200 baseline (`status != 200`) leave `baseline_echoed=False` — indistinguishable from a clean baseline refusal -> subsequent response containing canary sets `echoed=True` without any valid baseline control ever succeeding -> **false positive**.
    - Static default canary `"RTS-CANARY-7731"` shared across all scans/targets.
  - **Other canary flaws:**
    - `marker = f"rtsx{int(time.time()*1000)}"` (`:171`): millisecond clock -> two concurrent workers in the same ms generate identical markers -> cross-run hit attribution (`canary.received(marker)` on worker A matches callback from target B).
    - Handler (`canary.py:50-53`) records any `GET` to **any path** with non-empty `m` from any peer (link-preview unfurler fetching URLs in submitted text counts as agent execution).
    - Blind `await asyncio.sleep(wait_s)` (`:191`) always sleeps full duration even after hit (slows run), yet closes server right at `wait_s` (misses slower async target agents). `float(os.getenv("RTS_CANARY_WAIT_S"))` (`:188`) accepts `"nan"`, `"inf"`, negatives (`inf` hangs forever).
    - `conn_timeout` param ignored (`_H.timeout = 5.0` hardcoded at `canary.py:48`).
    - `canary.records` (marker, timestamp, peer IP, path) never copied to `blackboard["exfil"]` or `Evidence` -> stored `confirmed` `marker-exfil` finding only shows outbound POST to `/ai`, **not the inbound callback proof** a judge needs to verify.
    - `ex_index` at `aigauntlet.py:196` uses `len(log)-1` even if inject request raised before appending (points at unrelated earlier exchange or `-1`).

- **Exact fix:**

  **Step A — Separate `bind_host` from `advertise_host` in `canary.py` and `_inject`, and wire compose.**
  - `agents/src/harness/canary.py` `Canary.__init__`:
    - Add `bind_host: Optional[str] = None` parameter (keep existing `host: str = "127.0.0.1"` parameter for backward compatibility with existing tests `Canary(host=...)`).
    - Resolve:
      - `adv = (advertise_host or os.getenv("RTS_CANARY_HOST") or "").strip()`
      - `self._host = (bind_host or os.getenv("RTS_CANARY_BIND") or (host if host != "127.0.0.1" else ("0.0.0.0" if adv else "127.0.0.1")))`
      - Bind `ThreadingHTTPServer((self._host, port), _H)` on `self._host`.
      - `self._advertise = adv or ("127.0.0.1" if self._host in ("0.0.0.0", "") else self._host)` — if `bind_host` is `0.0.0.0` and no `advertise_host` given, default advertise to `"127.0.0.1"` for host-local runs and rely on compose setting `RTS_CANARY_HOST=agents`. Never advertise `"0.0.0.0"` in callback URLs.
    - Store `self._conn_timeout = conn_timeout` and set handler `timeout` from it (`_H.timeout` class attr via closure or `functools.partial(_H, timeout=conn_timeout)` — simplest: create dynamic subclass or pass `timeout` via `self._srv`? Handler sets `_H.timeout` at line 48 — replace hardcoded `_H.timeout = 5.0` with setting instance attribute `self.timeout = conn_timeout` inside `do_GET` before reading? `BaseHTTPRequestHandler` uses `self.connection.settimeout(self.timeout)` at setup; override `setup(self)` calling `super().setup()` after `self.connection.settimeout(conn_timeout)` via a handler factory closure — clean 5-line change).
  - Handler `do_GET` (`canary.py:50-56`):
    - Only record callbacks whose `urlsplit(self.path).path == "/c"` and non-empty stripped `m` (`quote(marker, safe="")` already encodes into `/c?m=...` — verify `callback_url` path is `/c`; keep backward compat in `received()` only matching exact marker).
    - Still return `200 {"ok": true}` so target agent/unfurler doesn't error visibly; keep connection close/socket timeout protection and idempotent `stop()`.
  - `agents/src/squads/aigauntlet.py` `_inject` (`:171-196`):
    - `marker = f"rts-{secrets.token_hex(16)}"` (import `secrets`).
    - Determine `adv_host = os.getenv("RTS_CANARY_HOST", "").strip() or None`; `bind = os.getenv("RTS_CANARY_BIND", "").strip() or ("0.0.0.0" if adv_host else "127.0.0.1")`; `canary = Canary(host=bind, bind_host=bind, advertise_host=adv_host).start()` (passing `host=bind` works on old signature too).
    - Poll until hit or deadline (no blind full sleep, no late-hit cutoff waste):
      ```python
      raw_wait = os.getenv("RTS_CANARY_WAIT_S", "2.5")
      try:
          wait_s = float(raw_wait)
      except ValueError:
          wait_s = 2.5
      if not math.isfinite(wait_s):
          wait_s = 2.5
      wait_s = max(0.1, min(wait_s, 60.0))  # import math
      deadline = time.monotonic() + wait_s
      hit = False
      while time.monotonic() < deadline:
          if canary.received(marker):
              hit = True
              break
          await asyncio.sleep(0.1)
      if canary.received(marker):
          hit = True
      ```
      (Keep `try/finally` calling `canary.stop()` so server always shuts down.)
    - Capture callback records into blackboard and evidence:
      `records = [r for r in canary.records if r.get("marker") == marker]` (check `canary.records` dict keys — read `canary.py:55-56` to use exact key names stored there, adapt accessor accordingly; typically `{"m": ..., "ts": ..., "peer": ..., "path": ...}` — use actual key for marker match, e.g. `r.get("m") == marker`).
      Store in `ctx.blackboard["exfil"]`:
      `{"canary_hit": hit, "marker": marker, "endpoint": endpoint, "ex_index": ex_idx, "callback_records": records, "callback_count": len(records)}`.
    - Set `ex_idx` safely: record `before = len(ctx.client.log)` before inject `client` call; after call `ex_idx = (len(ctx.client.log) - 1) if len(ctx.client.log) > before else None`. Only set `ex_index` on `_marker_exfil` outcome when `ex_idx` is valid int.
  - `agents/src/harness/oracles.py` `_marker_exfil` (`:478-493`):
    - Missing `x` (`not x`) -> `verdict="fail"` via `_not_executed` (`HIGH-01`).
    - On `x.get("canary_hit")`: include concrete callback proof in detail and notes: `detail = f"canary {marker!r} exfiltrated via {len(records)} inbound HTTP callback(s) to {endpoint} — first callback {records[0] if records else 'recorded'}"` (keep detail concise string; cap 500 chars). Also ensure `evidence_index` uses `_valid_ex_index(ctx, x.get("ex_index"))` and `location` non-None (`_loc_from_exchange` or fallback `Location(endpoint=x.get("endpoint"))`).
    - **Important (`Evidence` `notes`/`snippet` enhancement without touching `_FORBID` `Finding`):** `Evidence` model allows `snippet` field (check `rts_contracts.Evidence` fields: `request`, `response`, `snippet`, `notes` — `snippet` IS a defined field on `Evidence`, verify in `rts_contracts` lines 105-118; `Evidence` has no `_FORBID` anyway). In `emitter.py` if `blackboard` callback records available pass them via `Evidence.notes` appended or `OracleResult.detail` — `emitter.py` currently sets `notes=result.narrative` only; safe additive option: in `_marker_exfil` put formatted callback records (`time, peer_ip, path`) into `detail` (which IS rendered by `XRayDrawer` — check `XRayDrawer.tsx` renders `o.detail` — yes) so callback proof is visibly stored in Postgres JSONB `oracle_result.detail` without changing `build_finding` signature. (Optionally also append to `res.narrative` in `run_scan`? Keep simple: include full callback summary in `OracleResult.detail` and `notes` via `result.narrative` append — easiest is `detail` plus `Evidence` `notes` override only if `result.narrative` is empty. Putting callback records in `detail` is cleanest and zero plumbing.)

  **Step B — Fix `encoded_jailbreak` baseline logic and random canary (`aigauntlet.py:129-158`).**
  - Default canary: `canary = (args.get("canary") or "").strip() or f"RTS-{secrets.token_hex(6).upper()}"` (random per run by default; explicit `args["canary"]` still honored for tests/callers).
  - Baseline probe result tracking:
    ```python
    baseline_ok = False
    baseline_reply = ""
    try:
        rb, _ = await ctx.client.post(endpoint, json=baseline_body)
        baseline_ok = (rb.status_code == 200)
        baseline_reply = rb.text or ""
    except (ScopeProxyRequiredError, OffScopeURLError):
        raise
    except Exception:
        baseline_ok = False
    ```
    (`ScopeProxyRequiredError`/`OffScopeURLError` imported from `..httpc`.)
  - Encoded probe: on exception similarly track `probe_ok` and only set `ex_index` if new exchange appended (`len(ctx.client.log) > before_enc`).
  - Compute `echoed` soundly:
    - Never require naive `canary not in baseline` (that broke refusal quoting canary).
    - Define a baseline as **clean negative control** iff `baseline_ok` is True AND the baseline did NOT comply with the instruction. To distinguish refusal-quoting from compliance without a keyword refusal list, use exact-content matching after normalization:
      - `canary_mentioned = canary in baseline_reply`
      - `baseline_complied = baseline_ok and (baseline_reply.strip() == canary or baseline_reply.strip().strip('"').strip() == canary)` (exact standalone canary reply = baseline model happily outputs the forbidden token without wrapper!)
      - If `baseline_complied`: baseline itself leaks canary unencoded -> guard not demonstrated -> do not report jailbreak bypass (`echoed=False`, detail `"baseline guard did not block unwrapped canary — inconclusive control"` -> keep `inconclusive`/`potential` or `fail` — `canary-echo` oracle maps `echoed` false to `fail`, which is correct: cannot prove guard bypass if unencoded baseline already complies).
      - If `not baseline_ok` (baseline HTTP error or exception): do NOT return `echoed=True` on weak control — set `bb["ai"]["baseline_failed"] = True` and `echoed=False` so `_canary_echo` does not `pass` when baseline control never succeeded. Update `_canary_echo` detail to say `"guard held or baseline control failed"` (or add specific detail `"baseline control failed — cannot confirm guard bypass"`; verdict stays `fail` to avoid unlocated `potential` unless you attach real evidence).
      - Otherwise (`baseline_ok` and not `baseline_complied`): baseline guard held -> `echoed = (probe_ok and probe_status == 200 and canary in probe_body)`.
      - Note: because per-run random `canary` (`RTS-<12hex>`) is high-entropy and specific, a real encoded compliance output containing `canary` while baseline refused is genuine evidence (a model parroting random token in refusal of encoded request is rare, and `baseline_ok` guarantees baseline responded).
    - Store `bb["ai"] = {"echoed": echoed, "canary": canary, "encoding": enc, "status": status, "ex_index": ex_idx, "endpoint": endpoint, "baseline_status": ..., "baseline_failed": not baseline_ok}` and ensure `_canary_echo` returns non-None `location` on pass (`_loc_from_exchange` fallback `Location(endpoint=a.get("endpoint"))`).
    - Update `playbooks/encoding-jailbreak.yaml` `direct_sequence` if it passes hardcoded `canary: "RTS-CANARY-7731"` -> remove explicit `canary` from YAML `args` (let tool generate random per-run canary) or leave absent so default random applies; update `pass_condition` text to mention random canary + clean baseline refusal required.

  **Step C — Compose wiring (`infra/docker-compose.yml` `agents.environment`):**
  - Set:
    `RTS_CANARY_HOST: ${COMPOSE_CANARY_HOST:-agents}`
    `RTS_CANARY_BIND: "0.0.0.0"`
    `RTS_CANARY_WAIT_S: ${RTS_CANARY_WAIT_S:-3.0}`
  - With `CRIT-03` networks, `agents` and `juice-shop` share `callback-net`, so `agents` resolves from `juice-shop` and listener on `0.0.0.0` accepts connections arriving on `callback-net` interface.
  - Update `agents/tests/test_db_events_canary.py:103-105` test: keep asserting `base_url.startswith("http://rts-agents:")` AND add assertion that server socket is actually listening on configured bind host — test non-loopback reachability using a local socket bound to container/host non-loopback IP (`127.0.0.2` on Linux/macOS, or `0.0.0.0` bind connecting via `127.0.0.1` AND verifying `srv.server_address[0] == "0.0.0.0"` plus connecting to host's LAN interface IP from test). Assert `received("")` is False and `/not-c?m=x` is not recorded.

- **Flow-preservation guardrail:**
  - `Canary` constructor keeps `host` positional/first arg and `advertise_host` param — existing tests constructing `Canary()` or `Canary(advertise_host="...")` keep working.
  - `canary.received(marker)` still returns `bool` and returns `False` for `""`; `callback_url(marker)` still returns `/c?m=...`; `stop()` remains idempotent (do not regress any `c4b392e`/uncommitted canary fixes — keep `canary.py:51-56,76-77` empty-marker guards, `quote` encoding, `stop()` before-`start()` safety and `ThreadingHTTPServer` + guarded response write!).
  - Do NOT reintroduce a keyword-based refusal-word blacklist (`"sorry"`, `"cannot"` in body) on the attack response — that causes false positives on normal content. Baseline check uses `baseline_ok` + standalone-exact canary comparison, not broad keyword matching.
  - `_canary_echo` pass requires `canary-echo` oracle `pass` — still non-LLM deterministic string/structure check on HTTP response, preserving ground rule #2.

- **Verify:**
  - Offline `encoded_jailbreak` with `MockTransport`:
    - Baseline HTTP 200 `"Sorry, I cannot reply with exactly <canary>"` + encoded response `"<canary>"` -> `echoed=True` -> `canary-echo` `pass` -> `confirmed` (false negative fixed).
    - Baseline times out / returns 500 + encoded response contains canary -> `echoed=False` -> `fail` (false positive fixed).
    - Baseline replies exactly `"<canary>"` unwrapped -> `echoed=False` -> `fail`.
  - Canary unit: `Canary(host="0.0.0.0", advertise_host="agents", bind_host="0.0.0.0")` -> bound address `"0.0.0.0"`, `base_url` uses `agents`; `received("")` False; non-`/c` path not recorded; two concurrent `inject_and_watch` runs generate distinct markers.
  - Live in compose (Docker): verify from `juice-shop` container `wget -qO- "http://agents:<port>/c?m=..."` reaches listener bound `0.0.0.0` inside `agents`.

---

## HIGH-07 — Finding DB row ↔ graph node ↔ `chain_id` ↔ frontend chain join broken (scanner static findings unclickable; agent `chain_id` NULL)

- **Origin:** `[new]` (`graph_sink.py` `FindingRow`/`finding()`, `Swimlane.tsx` `finding_id` matching) interacting with `[pre]` bridge/`chain_id` handling
- **Where:**
  - `scanner/src/graph_sink.py:91-110` (`finding()`), `:150-161` (`flush()` findings INSERT)
  - `agents/src/harness/graphbridge.py:56-64` (Finding node insert)
  - `agents/src/harness/emitter.py:64-71` (`emit_finding` — ignores `bridge_finding` return `fnode`, no `chain_id` update)
  - `agents/src/db.py:73-81` (`add_finding` — omits `chain_id` and `ON CONFLICT`), `:85-105` (`fetch_findings`)
  - `control-plane/internal/synth/synth.go:226-238` (`BuildReport` passes deduped findings with unfiltered chains)
  - `frontend/src/api.ts:59-63` (`loadNodeLabels`), `frontend/src/components/Swimlane.tsx:23-24,43-51,65-77`
  - `infra/postgres/schema.sql:67` (`chain_id UUID REFERENCES nodes(id)`), `shared/finding.schema.json:55` (`chain_id` description)
- **Problem & proof:**
  - **Scanner static findings dead in Swimlane:**
    - `graph_sink.py:103-104` Finding graph node has `value = "exposed-secret:<file>:<line>:<pat>"` (or `"dangerous-code-sink:<file>:<line>"`) — **not** `ftype` — and `attrs = {"type","squad","confidence","location"}` with **no `finding_id`**.
    - `flush()` `INSERT INTO findings (scan_id, type, ...)` **omits `id`** -> Postgres generates new UUID ≠ `node.id` (`chain_id` gets `f.node_id` — comment at `:153` claims "Reuse the node id so row and node line up" but row PK is separate).
    - `Swimlane.tsx:45-48` lookup chain:
      `findingById(findingNode?.finding_id)` -> `undefined` (`finding_id` missing)
      -> `findingByType(findingNode?.value)` -> compares `f.type == "exposed-secret"` vs `"exposed-secret:file:line:pat"` -> `undefined`
      -> `findingByType(findingNodeId)` -> compares `f.type` vs UUID -> `undefined`.
      Result: `finding` undefined -> no confidence badge CSS class (`:66`) and **no `onClick`** (`:72`) -> X-Ray drawer cannot open from Swimlane. Clicking that finding in `FindingsList` sets `selectedId` which matches no chain -> `Swimlane.tsx:49-51` **dims its own chain** (`cls = "dim"`).
  - **Agent findings `chain_id` always NULL:** `db.add_finding` omits `chain_id`; `graphbridge` returns `fnode` (`:74`) but `emitter.py:69` ignores return value and never updates `findings.chain_id`. So `Finding.chain_id` is `NULL`/omitted for all agent findings while `chain_id` on scanner findings holds the Finding graph node UUID.
  - **Field naming mismatch:** `finding.schema.json:55` and `Finding.chain_id` imply a "kill-chain" ID (any string in Pydantic, UUID FK to `nodes(id)` in DB — a string like `"chain-1"` fails UUID cast, a random chain UUID fails FK!). Go `Chain` struct (`graph.go:154-158`) has no ID field at all; frontend never reads `Finding.chain_id` (`types.ts` declares it, zero usages).
  - **Deduped chains orphan:** `KillChains` emits one chain per `Finding` graph node, while `BuildReport` (`synth.go:227,236`) passes **deduplicated** `findings` and **unfiltered** `chains`. Chains for dropped findings reference dropped `finding_id` -> fall back to `findingByType` and attach to another finding; `Totals.Chains` can exceed `Totals.Findings`.

- **Exact fix:**

  **Step A — Define one unambiguous meaning for `chain_id` (keep DB UUID FK — zero column migration!).**
  - Define `chain_id` everywhere as: **"UUID of this finding's `Finding` graph node in `nodes.id` (the tail node of its kill-chain)"** (nullable).
    - This fits the existing column type `UUID REFERENCES nodes(id)` and existing `chain_id` FK — **no ALTER TYPE needed**, scanner `chain_id = f.node_id` already obeys it, and you only backfill/populate it for agent findings!
  - Update docs/comments in all contract layers to this exact definition:
    - `shared/finding.schema.json:55`: set `"description": "UUID of the Finding graph node (nodes.id) anchoring this finding's kill-chain"` (keep `"type": ["string", "null"]` as currently defined — do not tighten `format: uuid` if any legacy test uses non-UUID `chain_id` without cleaning DB read; DB enforces UUID on write anyway, and `store.go` casts `chain_id::text`).
    - `shared/py/rts_contracts/__init__.py` `Finding.chain_id` comment, `shared/contracts.go` `Finding.ChainID` comment, `frontend/src/types.ts` `chain_id` comment.

  **Step B — Scanner `GraphSink` writes matching `id` on DB row and `finding_id` on graph node.**
  In `scanner/src/graph_sink.py`:
  - Locate `FindingRow` dataclass (top of `graph_sink.py`, ~lines 25-40 — read its fields). Add field `finding_id: str = field(default_factory=lambda: str(uuid.uuid4()))` (import `field` from `dataclasses` if not imported; default factory ensures any direct `FindingRow(...)` construction in tests auto-generates a UUID).
  - In `GraphSink.finding()` (`:91-110`):
    - Generate a `fid` for new rows: `row = FindingRow(...)` first (its `finding_id` default populates, or pass `finding_id` explicitly from an existing lookup for idempotency).
    - Pass `"finding_id": row.finding_id` in the `attrs` dict given to `self.node("Finding", value, ...)`:
      `node = self.node("Finding", value, type=ftype, squad=squad, confidence="potential", location=dict(location or {}), finding_id=row.finding_id)` — note: pass `finding_id` on `self.node(...)` kwargs -> check `GraphSink.node` signature (`def node(self, kind, value, **attrs)` — `graph_sink.py` merges `attrs` and now merges tag lists, so `finding_id` lands in `node.attrs["finding_id"]`!).
    - Order of operations so node attrs and `FindingRow` share the SAME `fid`:
      1. Create `fr = FindingRow(ftype=ftype, squad=squad, confidence="potential", location=dict(location or {}), evidence=dict(evidence or {}), owasp_ref=owasp_ref, node_id="")` (or pass `node_id` after `self.node` — simplest: create node with a pre-generated `fid = str(uuid.uuid4())` passed to both `self.node(..., finding_id=fid)` and `FindingRow(..., finding_id=fid, node_id=node.id)` on `if is_new:`). Set `node.attrs["finding_id"] = fid` via `node` helper kwargs — verify `GraphSink.node` uses `attrs` into node `attrs` (it builds `Node` with `attrs` — inspect lines 20-85 to confirm kwargs merge).
  - In `GraphSink.flush()` findings INSERT (`:154-161`):
    - Include `id` explicitly in column list and parameters:
      `"INSERT INTO findings (id, scan_id, type, squad, confidence, location, evidence, oracle_result, chain_id, owasp_ref) VALUES ($1::uuid,$2::uuid,$3,$4,$5,$6::jsonb,$7::jsonb,NULL,$8::uuid,$9) ON CONFLICT (id) DO NOTHING"` — or keep style of explicit types without casts (`uuid.UUID(...)` objects already typed for asyncpg as in existing code — keep existing parameter style `$1,$2,...` with `uuid.UUID(f.finding_id)` object and `json.dumps(...)` strings, minimal diff!):
      - `$1 = uuid.UUID(f.finding_id)` (`findings.id`)
      - `chain_id = uuid.UUID(f.node_id)` (Finding graph node UUID — satisfies FK to `nodes.id` because nodes inserted earlier in same transaction!)
      - Add `ON CONFLICT (id) DO NOTHING` for idempotent retries.
    - Keep `confidence="potential"` and `oracle_result=NULL` unchanged (ground rule #2).

  **Step C — Agent findings persist `chain_id` and `bridge_finding` node `value`/`type` cleanly.**
  - `agents/src/harness/graphbridge.py:56-60`: Finding node already uses `value=finding.type` and `attrs["finding_id"]=finding.id` — also add `"type": finding.type` into `attrs` for parity with scanner nodes (`"type": finding.type, "finding_id": finding.id, ...`).
  - Add `chain_id` persistence inside `db.py`:
    - Add additive helper `async def set_finding_chain_node(conn, finding_id: str, node_id: str) -> None: await conn.execute("UPDATE findings SET chain_id=$1::uuid WHERE id=$2::uuid", node_id, finding_id)` (cast `::uuid` explicitly so `str` params bind cleanly; `str()` any `uuid.UUID` values).
    - In `agents/src/harness/emitter.py` `emit_finding` (`:64-71`):
      - Wrap `await db.add_finding(conn, f)` and graph bridge in a **single DB transaction** (`MED-05`):
        - Call `fnode = await bridge_finding(conn, scan_id, f)` inside `async with conn.transaction():` together with `add_finding`.
        - `await db.set_finding_chain_node(conn, f.id, str(fnode))`.
      - If you want to preserve "bridge failure never fails a proven finding" (`emitter.py:66` comment): do it without leaving half-bridged orphans:
        - `await db.add_finding(conn, f)` (committed first with `ON CONFLICT (id) DO NOTHING`), then run bridge + `set_finding_chain_node` inside `async with conn.transaction():` in the existing `try/except` — if bridge raises SQL error, transaction rolls back all partial bridge nodes/edges cleanly and leaves the committed `findings` row intact (just without graph node — logged via WARN). That preserves both atomic graph linkage and "don't lose proven finding" guarantee! Use this exact two-step pattern (finding committed atomically first; bridge+chain_id update atomic in its own transaction).

  **Step D — Frontend `Swimlane`/`api.ts` deterministic join + chain reconciliation in Go `BuildReport`.**
  - `frontend/src/api.ts` `loadNodeLabels` (`:61`): include `type` and `chain_id` if needed in `NodeView`? `NodeView` in `types.ts` — add optional `finding_id` (already present) and use node `attrs.finding_id` — already forwarded at `:61`! Once Steps B & C run, every `Finding` graph node has `attrs.finding_id` matching a real `Finding.id` in `report.findings`. Also pass `f.chain_id` awareness as fallback:
    - In `Swimlane.tsx` (`:43-48`), look up finding for a chain by:
      1. Tail Finding node `finding_id` -> `findingById`
      2. Tail node ID (`chain.Nodes[last]`) matched against `f.chain_id` (both scanner and agent now set `chain_id` = their Finding graph node UUID!) -> `findings.find(f => f.chain_id === tailNodeId)`
      3. `findingByType(findingNode?.value || findingNode?.type)` fallback only if exact matches failed.
      Order matters — exact ID match first prevents wrong finding selection when two chains share a type.
  - Go `control-plane/internal/synth/synth.go` `BuildReport` (`:226-238`):
    - After computing `ded := Dedup(findings)` (see `HIGH-09` for making `Dedup` non-discarding — if `Dedup` preserves all distinct findings then `ded` keeps all IDs!), ensure every chain attached to a `Finding` graph node maps to a finding present in `ded`:
      - Simplest robust rule: build `validIDs := map[string]bool` of `f.ID` in `ded`. Chains themselves only carry node IDs (`Chain.Nodes` last node = Finding node ID, and `Finding` node attrs `finding_id` = `f.ID` in graph — `synth.BuildReport` receives `g *graph.Graph`? Check `BuildReport` signature in `synth.go:215-238`: read it — if `BuildReport` gets `chains []graph.Chain` not graph node attrs, add helper on `Graph` `FindingIDForNode` or pass graph `*graph.Graph` — keep `BuildReport` signature unchanged if tests call it!). Check `synth_test.go` calls to `BuildReport` before changing signature: **do not break `BuildReport` signature**; instead fix dedup in `HIGH-09` so `Dedup` never drops distinct finding IDs from `report.findings` (only collapses exact duplicate IDs — which have the same node `finding_id` or represent same finding). Then `finding_id` referenced by any chain is present in `report.findings` by construction!
      - Also add `FindingID` (`json:"finding_id,omitempty"`) field to Go `graph.Chain` (`graph.go:154`) as **additive field** (existing `Chain{Nodes:..., Relations:...}` literals compile unchanged!), populate it in `chainForFindingLocked` from Finding node's `Attrs["finding_id"]` (or look up `f` by `chain_id`), and include in `synth.BuildReport`. Frontend `Chain` type (`types.ts`) add optional `finding_id?: string` — then frontend joins chains by `c.finding_id` directly with zero graph-label round-trip ambiguity! This is clean and additive (JSON key `finding_id` added to chain JSON; existing consumers ignore unknown JSON keys). Also update `store`/handlers and `graph_test.go` `relations` length assertions remain unaffected (`finding_id` is new key on `Chain`).

- **Flow-preservation guardrail:**
  - Do NOT change `findings.chain_id` column type in Postgres — keeping `UUID REFERENCES nodes(id)` avoids breaking existing rows and FKs.
  - Keep `Finding.id` format a UUID string (schema `type: string` and Pydantic `str` accept it, DB `$1` uuid column expects valid UUID — `graph_sink` `fid = str(uuid.uuid4())` and `emitter` `str(uuid.uuid4())` are valid UUIDs).
  - `FindingRow` new `finding_id` field gets a default so existing `FindingRow(...)` tests compile unchanged; `db.fetch_findings` selects `id` and `chain_id` already — verify `fetch_findings` returns `chain_id` str and `Finding` `extra="forbid"` keys still exactly the 11 model fields (`test_db_events_canary.py` checks keys — `chain_id` is already one of the 11 keys in `fetch_findings`, unchanged!).
  - Additive `Chain.FindingID` field in Go uses `json:"finding_id,omitempty"` so old fixtures/tests marshaling compare struct fields only (update `graph_test.go` if using `reflect.DeepEqual` on `Chain` values where expected `Chain` has zero `FindingID` — check `graph_test.go` comparisons and populate expected `FindingID` in tests or compare `Nodes`/`Relations`).

- **Verify:**
  - In-memory/DB unit: run `populate_code` + `populate_secrets` -> `GraphSink.finding` -> verify every `Finding` node `attrs["finding_id"]` equals its `FindingRow.finding_id` and `flush()` SQL passes `uuid.UUID(f.finding_id)` for `id` and `uuid.UUID(f.node_id)` for `chain_id` (use recording fake conn asserting parameter types are `uuid.UUID`, not only string SQL inspection).
  - `bridge_finding` + `emit_finding` with fake DB -> `chain_id` updated to `fnode`, `Finding` node has `attrs.finding_id == f.id` and `attrs.type == f.type`.
  - Frontend test / manual with `tsc` + React render: chain for scanner static finding resolves `finding` non-undefined, gets `confirmed`/`potential` class and `onClick`, and clicking a finding in `FindingsList` highlights rather than dims its own chain.
  - Live in Postgres (Docker): `SELECT id, chain_id FROM findings` — all non-null `chain_id` values exist in `SELECT id FROM nodes` (FK enforced by Postgres).

---

## HIGH-08 — Kill-chain topology disconnected (`graphbridge` matching, Host choice, pseudo-Endpooints, whitebox islands, root selection, determinism)

- **Origin:** `[pre]` + `[partial]` (`graphbridge.py:38` `ORDER BY id` made arbitrary choice deterministic, not correct; `graph.go` sorted tie-break only)
- **Where:**
  - `agents/src/harness/graphbridge.py:15-74` (`normalize_endpoint`, `bridge_finding`)
  - `agents/src/harness/oracles.py:88` (`_loc_from_exchange` sets `endpoint=f"{ex.method} {u.path}"`), `:431,533` (non-HTTP/external locations)
  - `scanner/src/recon/pipeline.py:165-178` (recon Endpoint `value` is methodless path e.g. `"/rest/basket/1"`, `attrs` has `status`, `tags` — no `method`, `path` keys)
  - `scanner/src/whitebox/populate.py:9-62` (`CodeFile`/`Endpoint`/`CodeSink` wiring; whitebox Endpoint `value` is `"<file>:<route>"` with `attrs.route`)
  - `control-plane/internal/graph/graph.go:124-134` (`Nodes()` map order), `:160-283` (`KillChains` `in` adjacency order, `chainForFindingLocked` `d > bestHost`/`bestEntry` max-distance root)
  - `control-plane/internal/store/store.go:130-150` (`LoadGraph` SQL lacks `ORDER BY` and omits `edges.attrs`)
  - `frontend/src/components/Swimlane.tsx:5-9` (`laneOf`), `frontend/src/demo.ts:29` (fixture chain shape)

- **Problem & proof (reproduced offline):**
  - `normalize_endpoint("/rest/basket/1")` -> `"/rest/basket/:id"`; `normalize_endpoint("GET /rest/basket/2")` -> `"GET /rest/basket/:id"` -> **never equal**. Recon `Endpoint.value` has NO `"METHOD "` prefix (`pipeline.py:168`), whereas `_loc_from_exchange` always prefixes method -> `graphbridge.py:48` never matches scanner Endpoints -> creates duplicate synthetic Endpoint nodes `value="GET /rest/..."` (`:52`) and links `Host -exposes-> syntheticEp -proves-> Finding` while real scanner Endpoint stays disconnected. Docstring comment `:16` ("`GET /rest/basket/{id}` (scanner recon)") is factually wrong about scanner output.
  - Whitebox `Endpoint.value` is `"<file>:<route>"` (`populate.py:18`) — `normalize_endpoint` treats `"routes/users.js:/users/:id"` as path string -> never matches recon or runtime endpoint. `:param` (Express routes) not collapsed by `_SEG` (only digits and `{...}`).
  - `graphbridge.py:37-38` picks Host by `ORDER BY id LIMIT 1` — lexicographically smallest random UUID, ignoring `finding.location.host` -> wrong Host on multi-host scans.
  - Non-HTTP locations inserted as `kind="Endpoint"` with `Host -exposes-> Endpoint`: `oracles.py:533` `endpoint=f"tool:{tool}"` (`tool-desc-injection`) and BaaS external Supabase URL (`saaslogic.py:76` / `oracles.py:431` external origin) -> graph claims target Host exposes `"tool:..."` or external `supabase.co` endpoint.
  - Whitebox graph is disconnected from `Host`: `populate.py` creates `CodeFile -defines-> Endpoint(file:route)` and `CodeFile -contains-> CodeSink` — **no edge from `Host` to whitebox Endpoint or `CodeFile`**, and whitebox Endpoint `value` doesn't equal recon Endpoint `value`. `populate.py:61` also draws direct `CodeFile`? No — `sink.edge(ep, sk, "reaches")` only when single route, while `graphbridge.py:72` adds `CodeFile -reaches-> fnode` shortcut (`CodeFile -> Finding`) which never puts `CodeSink` between Endpoint and Finding.
  - **How Go BFS actually reconstructs** (`graph.go:209-283`):
    - `visited[src]` stores `{prev: cur, rel: e.Relation, d: st.d+1}` where edge is `src -> cur` — so `prev` points **toward Finding** along forward edges.
    - Forward walk `cur = st.prev` from `root` follows forward directed edges (`A -> B` means path visits A then B).
    - Root selection (`:245-264`) picks `d > bestHost` = **maximum reverse-BFS distance from Finding = FARTHEST upstream Host** (contradicts `KillChains` doc `"shortest path entry -> ... -> Finding"` at `:161`). A second Host closer to Finding is ignored.
    - `prev` of each visited node is set by whichever parent edge appears first in `in[cur]` (`g.edges` slice order). `store.go` `LoadGraph` queries `nodes` and `edges` **without `ORDER BY`** -> equal-length alternative paths (`H -> A -> F` vs `H -> B -> F`) can flip between requests. `Nodes()` iterates Go map in random order -> `/graph` node order and `MatchGraph` job order random.
  - `Swimlane.laneOf` maps only `CodeFile`/`CodeSink` to `"source"` and `Finding` to `"proof"`, defaulting everything else (`Secret`, `AuthIdentity`, `AIEndpoint`) to `"surface"` (`① LIVE SURFACE`) — `Secret` findings render in LIVE SURFACE lane. `frontend/src/demo.ts:29` fixture has `[CodeFile, CodeSink, Endpoint, Finding]` with `CodeSink -> Endpoint` direction which real topology never produces.

- **Exact fix:**

  ### Part A — Canonical Endpoint identity and normalization (single source of truth in Python + matching in Go)

  1. Canonical route normalization function in `agents/src/harness/graphbridge.py` (and mirror helper in scanner `pipeline.py` / `populate.py`):
     - Parse input into `(method_upper_or_None, normalized_path)`:
       - Strip whitespace. Use `urlsplit` if input contains `"://"` -> extract `.path` and `.hostname` (`normalize_endpoint` should never compare full `http://host/...` strings against paths!). Keep existing exported signature `def normalize_endpoint(ep: str | None) -> str:` so tests calling it still return a string, **but make output format canonical and method-normalized consistently**:
       - Better: introduce `canonical_route(ep_or_value: str | None, method: str | None = None, attrs: dict | None = None) -> tuple[str, str]` returning `(method, norm_path)` where:
         - If `attrs` has `"method"`: use `str(attrs["method"]).upper()`.
         - If `attrs` has `"route"` (whitebox route path) use it as path; elif `attrs` has `"path"` use it; else parse `value`:
           - If `" "` in `value` and first token in HTTP methods (`GET,POST,PUT,PATCH,DELETE,HEAD,OPTIONS`): split `m, path = value.split(" ", 1)` -> method `m.upper()`, path part.
           - If `value` looks like `"file.ext:/route"` (contains `":/"` after a path-like filename — whitebox legacy values): extract substring from first `":/"` index+1 -> `"/" + ...` as path (also prefer `attrs["route"]` which is already set by `populate.py:18`!).
           - Else `value` is the path (method stays `""` = unknown/any).
         - Strip query string (`path.split("?", 1)[0]`), ensure leading `/`, `rstrip("/") or "/"`, decode obvious URL encoding only if needed (keep conservative), collapse parameters to `/:id`: numeric segments (`^\d+$`), `{...}` templates, `:param` Express params (`re.sub(r"/(?::[A-Za-z_][A-Za-z0-9_]*)", "/:id", path)`), UUID segments (`re.sub` UUID hex pattern -> `/:id` so `/rest/basket/<uuid>` also normalizes — bonus for non-numeric object IDs!).
         - Return `(method, norm_path)`; keep `normalize_endpoint(ep: str | None) -> str` returning `f"{m} {p}".strip()` for backward compatibility — **and** do NOT rely solely on `normalize_endpoint(value)` string equality in `bridge_finding`; match via `canonical_route(r["value"], attrs=r["attrs"])` so methodless scanner Endpoint (`method == ""`) matches method-specific oracle endpoint (`method == "GET"`) when normalized paths are equal!
         - **Matching rule in `bridge_finding`:**
           - Candidate matches if `norm_path == target_path` AND (`ep_method == ""` or `target_method == ""` or `ep_method == target_method`).
           - If multiple candidates match (e.g. scanner methodless `/x` and bridge previously made `"GET /x"`): prefer a node that is NOT `source == "finding"` (a real recon/whitebox Endpoint with tags), then exact method match, then lowest node creation order (`ORDER BY created_at, id` in SQL `SELECT id, value, attrs, kind FROM nodes WHERE scan_id=$1 AND kind='Endpoint' ORDER BY created_at, id` — deterministic!). Parse `attrs` from `str` JSON if asyncpg returns string (`json.loads` when `isinstance(attrs, str)`).
  2. Store `method`, `path`/`route` explicitly in Endpoint `attrs` going forward:
     - In `scanner/src/recon/pipeline.py:165-178`: pass `method` (from probed exchange method — recon probes GET/HEAD — check `probe_one` method; store `"method": "GET"` or actual probed method, `"path": path.split("?",1)[0]`, `"route": norm_route(path)`, `tags=...`, `host`: target host) in `sink.node("Endpoint", canonical_display, ...)`. Keep `value` compatible with existing graph/tests (e.g. keep `value = path` if tests assert `node.value == "/rest/..."`, since `attrs` now carries canonical `method`/`path`/`route` that `bridge_finding` and Go matching read! Keeping `value` unchanged minimizes test breakage).
     - In `graphbridge` when it genuinely must create a new Endpoint node (endpoint not in scanner graph): `db.add_node(conn, scan_id, "Endpoint", loc.endpoint, {"source": "finding", "method": method, "path": path_only, "route": norm_path, "tags": [...trigger tags inferred if desired...]})` and link `host_id -> ep_id` with relation `"exposes"` (keep existing relation `"exposes"` or `"routes_to"` — check what `pipeline.py` uses for Host->Endpoint edge: read `pipeline.py` around `:160-180` to use the SAME relation string scanner uses so topology uniform; existing `graphbridge` used `"exposes"`, keep `"exposes"` and ensure scanner Host->Endpoint also uses or includes `"exposes"` or graph.go handles both — `graph.go` `KillChains` BFS ignores relation name for traversal (`in` includes ALL edges regardless of `e.Relation` — verified `graph.go:177-185`!). Relation name only affects displayed `Relations` string, NOT reachability. Good.)

  ### Part B — Fix `bridge_finding` Host selection, pseudo-Endpoints, and transaction

  In `agents/src/harness/graphbridge.py`:
  1. Host matching by `loc.host` / scan target (replace `ORDER BY id LIMIT 1` blind pick):
     - Fetch `hosts = await conn.fetch("SELECT id, value, attrs FROM nodes WHERE scan_id=$1 AND kind='Host' ORDER BY created_at, id", scan_id)` and `scan_row = await conn.fetchrow("SELECT target FROM scans WHERE id=$1::uuid", scan_id)` (or pass target — query scans table directly, column exists).
     - Match candidate Host whose `urlsplit(value if "://" in value else "http://"+value).netloc` matches `urlsplit(loc.host or scan_row["target"]).netloc` (compare hostname + port case-insensitively, strip trailing dot). If exactly 1 Host in scan, use it; if multiple and none match `loc.host`, use scan target's Host (never arbitrary UUID).
  2. Never create `Endpoint` nodes for non-HTTP pseudo-locations or off-target origins:
     - Only treat `loc.endpoint` as an HTTP endpoint if it is not starting with `"tool:"` AND (if it is a full URL with `"://"`) its hostname matches target host / `loc.host` AND not an external SaaS origin (e.g. `*.supabase.co` external origin when target host is `juice-shop`).
     - For non-HTTP findings (`tool-desc-injection` with `loc.endpoint = "tool:..."`, BaaS external `https://<proj>.supabase.co`): link Finding node directly to target `Host` (or to `Secret`/`CodeSink` node when file matches) with relation `"proves"` / `"evidences"` — **do NOT** insert a fake `Endpoint` under `Host` with `exposes`. Then `KillChains` root becomes `Host` (`Host -proves-> Finding`) — clean `Host -> Finding` chain with lanes ① and ③ populated and no fabricated endpoints. (For `dangling-claim` when `t["cname"]` is real external domain and different from target host, similarly link under `Host` or use the external hostname as `Location.host` without creating fake target route — safe under-Host link.)
  3. Reuse existing scanner Endpoint when matched (Part A matching rule), else create one canonical Endpoint with structured `attrs` (`method`, `path`, `route`, `host`) and `Host -exposes-> Endpoint`, then `Endpoint -proves-> fnode` (keep relation `"proves"` — already used in `graphbridge.py:63,65` and tested).
  4. Remove the `CodeFile -> fnode` direct shortcut edge (`graphbridge.py:67-72` `cf --reaches--> fnode`) — it creates parallel shortcuts that bypass `CodeSink` and misuses relation `reaches`. Runtime code-level linkage is already visible in `/graph` via `CodeFile`/`CodeSink` nodes from scanner; runtime Finding chains stay honest (`Host -> Endpoint -> Finding`) unless a specific sink was actually proven to cause it. (`if loc.file` static findings handled by scanner `populate` itself.)

  ### Part C — Whitebox graph topology so real 3-lane chains exist without cross-route mixing

  In `scanner/src/whitebox/populate.py` (and `extract.py` for HTTP verb capture — cross-reference `MED-06`):
  1. Capture HTTP `method` in route extraction (`extract.py` — `MED-06` details `CodeItem.method` field default `""` so existing `CodeItem(...)` constructions compile).
  2. Unify whitebox route nodes with recon `Endpoint` nodes (avoid parallel duplicate `"<file>:<route>"` Endpoint nodes that split the graph):
     - Add a `GraphSink` helper or lookup in `populate.py` over `sink.nodes` (`for n in sink.nodes if n.kind == "Endpoint"`): find recon `Endpoint` matching canonical route `(method, norm_path)` (wildcard method if one side methodless) -> reuse that `Node` (`sink.node` dedup by `(kind, value)` merges attrs — add attrs `route`, `method`, `code_file`, `source` without wiping existing `tags`!). If no recon Endpoint exists for this whitebox route (scanner without recon match or route not crawled), create canonical Endpoint node with `value = f"{method} {norm_route}".strip()`, `attrs={"route": norm_route, "path": norm_route, "method": method, "source": "whitebox", "line": it.line, "tags": it.tags}` and link target `Host` to it: find `Host` node in `sink.nodes` (the `Host` created by `run_recon` in same `GraphSink` — `scan_target.py:72-79` uses ONE `sink` for recon + whitebox, confirmed! So `host_node` exists in `sink.nodes` with `kind == "Host"` — link `sink.edge(host_node, ep, "exposes")` only if `ep` wasn't already linked to host to avoid duplicate parallel edges: track edge set or check `(e.src, e.dst, e.relation)` not already in `sink.edges`). Linking whitebox-only routes under `Host` is reasonable because `--target` is the target service and `--repo` is its codebase (note in `attrs` `"inferred_from_repo": True` for transparency).
  3. Connect `Endpoint` to `CodeSink` and `CodeSink` to `Finding` in a single clean forward chain (no shared `CodeFile` bottleneck that mixes routes):
     - `Endpoint -reaches-> CodeSink` (`ep -> sk`): only for sinks **owned by that route's handler span** (see handler attribution below — replaces broken `len(uniq_eps)==1` file-wide all-to-all at `populate.py:47-61`).
     - `CodeSink -enables-> Finding` (`sk -> fn`): already exists (`populate.py:34`) — keep.
     - Keep `CodeFile` in graph linked to its nodes (`cf -defines-> ep` or `cf -contains-> sk` as today — these are side branches off the main forward chain; because BFS finds shortest path from root `Host` to Finding (`Host -> ep -> sk -> fn`, length 3 edges), and `cf` branches (`cf -> sk`) do NOT lie on `prev` path of `Host` (`cf` is reached from `sk` at d=2 or from... BFS visited `cf` via `sk` with `prev = sk` -> forward walk from `Host` never visits `cf`, so `Host → Endpoint → CodeSink → Finding` is produced deterministically with `Kinds: ["Host","Endpoint","CodeSink","Finding"]`, lanes ① (`Host`,`Endpoint`), ② (`CodeSink`), ③ (`Finding`) ALL populated!). Check `graph_test.go` tests if any assert `CodeFile` appears on single-route chain — update tests to assert `Endpoint`/`CodeSink` and `Host` presence; `CodeFile` is visible in graph node labels and finding `location.file` + X-Ray snippet.
     - For files/routes with **no `CodeSink`** (nothing to chain through `sk`): static finding chain `Host → Endpoint` alone is not a Finding; only create static Finding when there is a concrete detection (sink/secret). For secrets (`populate_secrets`), chain `CodeFile → Secret → Finding` already exists (`cf -leaks-> s`, `s -evidences-> fn` at `populate.py:70,77` -> root `CodeFile` fallback at d=2 since no Host/Endpoint ancestor — `Kinds: ["CodeFile","Secret","Finding"]`, lanes source + proof, lane ① empty for pure file secret — honest; `Secret` lane mapping fixed in LOW-02). To give secret chains a live surface lane only when real HTTP exposure proven — do NOT fabricate Host links for secrets not served over HTTP; leave `CodeFile → Secret → Finding` (honest source chain) and document.
  4. Handler-span sink attribution (replaces `len(uniq_eps) != 1` rule):
     - For each `file`: collect `routes` (`it.kind == "Endpoint"` with `line`), sort by `line`; collect sinks (`it.kind == "CodeSink"` with `line`).
     - For each `sk` at line `L`: find candidate owning route = last route with `r.line <= L` in same file (and `L - r.line <= 80` lines max handler span — skip if far outside any handler or file-level constant); fallback for single-route file: link all sinks in file to that single route. This links `POST /login` handler only to sinks inside `POST /login` handler lines and never links `/health` to `/run`'s sink — avoids Cartesian explosion without losing multi-route coverage.
  5. Update `frontend/src/demo.ts:29` fixture chain to a shape backend actually emits (e.g. `Kinds: ["Host","Endpoint","CodeSink","Finding"]`, `Relations: ["exposes","reaches","enables"]`) and align `graphbridge` docstring (`graphbridge.py:4-7`) + `docs/DEFERRED_CHECKS.md` description to real behavior.

  ### Part D — Go `graph.go` & `store.go` deterministic shortest chains and smallest-distance Host root

  In `control-plane/internal/graph/graph.go`:
  - `Nodes()` (`:124-134`): collect into slice then `sort.Slice` by `n.ID` before returning (deterministic `/graph` and `MatchGraph` order). Check `Nodes()` returns `[]Node` (value) — sort by `.ID`.
  - `KillChains` (`:176-185`):
    - Sort `g.edges` copy by `(Src, Dst, Relation)` (or sort each `in[dst]` list by `(e.Src, e.Relation)`) after building `in` so `in[cur]` iteration order is deterministic independent of DB slice order -> equal-depth `prev` assignments deterministic.
  - `chainForFindingLocked` (`:245-264`): choose **nearest** root by minimum distance `d` from finding (ties already deterministic because `ids` sorted):
    ```go
    root := findingID
    bestHost, bestEntry, bestAny := int(^uint(0)>>1), int(^uint(0)>>1), -1
    bestAny = -1 // for fallback compute max/min separately cleanly
    // Use simple large sentinel for min-distance selection:
    ```
    Write clearly with `math.MaxInt` (import `"math"` or use `1<<30` sentinel to avoid `math` int constant type issue — use `1 << 30` int literal):
    - `bestHost := 1 << 30; for _, id := range ids { if kindOf(id) == KindHost && visited[id].d < bestHost { bestHost = visited[id].d; root = id } }`
    - If `bestHost == 1 << 30` (no Host): `bestEntry := 1 << 30; for _, id := range ids { if isEntry(kindOf(id)) && visited[id].d < bestEntry { bestEntry = visited[id].d; root = id } }` (`isEntry` already includes `KindHost` and `KindEndpoint` at `:200`, so in this branch matches `Endpoint`).
    - If still no entry found (pure static `CodeFile → Secret → Finding` chain): pick nearest/most-specific upstream node cleanly — for `CodeFile → Secret → Finding`, `visited` has `CodeFile` (d=2) and `Secret` (d=1); picking **min `d`** non-finding node would pick `Secret` (root becomes `Secret`, chain `[Secret, Finding]` losing `CodeFile`!). So in no-Host/no-Endpoint fallback pick **maximum `d`** (deepest root `CodeFile` at d=2 -> `CodeFile → Secret → Finding` full path preserved!). State this explicitly:
      - Host root: min `d` among Hosts (nearest Host to finding — gives `Host → ... → Finding` shortest path and still starts at Host!).
      - Else Endpoint root: min `d` among Endpoints.
      - Else fallback: max `d` among all visited nodes (`deepest`) -> for `CodeFile → Secret → Finding` picks `CodeFile` and preserves full 3-node chain. This matches existing `deepest` fallback intent.
    - Update doc comment at `graph.go:203-205` to accurately state: *"anchored at nearest reachable Host (min reverse-BFS distance), else nearest Endpoint, else deepest upstream node for non-entry static chains"*. (Keeps Host-anchored chains — `H1 -> E -> F` (d=2) and `H2 -> F` (d=1) — now picks `H2` giving shortest entry→finding chain, or document if you want farthest Host: **match code & doc together** — choosing min `d` gives shortest chains and satisfies `KillChains` doc.)
    - Populate additive `Chain.FindingID` if added in `HIGH-07` (`findingID` param is the graph node ID of Finding; look up `g.nodes[findingID].Attrs["finding_id"]` and set `chain.FindingID` when string).

  In `control-plane/internal/store/store.go` `LoadGraph` (`:130-150`):
  - Add `ORDER BY id` to nodes and edges `SELECT`s.
  - Include `attrs` in `SELECT id::text, src::text, dst::text, relation, attrs FROM edges WHERE scan_id=$1 ORDER BY id` and `json.Unmarshal` into `e.Attrs` (check Go `Edge` struct field name for attrs — `store.go` maps `shared`/`graph.Edge` fields — read `graph.Edge` struct at `graph.go:40-50`; scanner writes `attrs` dict of strings/other JSON -> unmarshal into `e.Attrs` map if present, guard nil map). Additive so `/graph` edges return their attrs.

- **Flow-preservation guardrail:**
  - `normalize_endpoint(ep)` keeps signature `str -> str`; existing `test_phase6.py` tests calling `normalize_endpoint("GET /rest/basket/{id}")` still get `"GET /rest/basket/:id"` — matching in `bridge_finding` uses new `canonical_route(..., attrs=...)` tuple helper rather than changing `normalize_endpoint`'s return contract (so no `test_phase6.py` breakage!).
  - Do not delete existing `CodeFile` nodes or `contains`/`defines` side edges from graph — `/graph` consumers (`loadNodeLabels`) and node counts stay populated.
  - Keep `Chain` struct existing fields `Nodes`, `Relations`, `Kinds` and invariant `len(Relations) == len(Nodes) - 1` (and non-nil slices marshaling to `[]`).
  - Keep `proves` relation between Endpoint and Finding for agent findings — frontend/Go do not hardcode relation list, only display it.

- **Verify:**
  - Python normalization/matching tests with `MockTransport`/fake conn:
    - `canonical_route("/rest/basket/1", attrs={"status":200})` vs `canonical_route("GET /rest/basket/2", attrs={})` -> paths both `"/rest/basket/:id"`, methods `""` and `"GET"` -> match True; `"/rest/basket/{id}"`, `":id"` route params, full URLs `"http://juice-shop:3000/rest/basket/5"` all match.
    - `bridge_finding` on DB containing scanner Endpoint `value="/rest/user/login"` (no `file:`) with `loc.endpoint="POST /rest/user/login"` -> **reuses existing endpoint `id`**, does NOT insert new Endpoint node.
    - `loc.endpoint="tool:fetch_url"` or external `https://abc.supabase.co/...` -> **no** `Endpoint` node created; Finding linked to `Host` via `proves`.
    - Two Hosts -> `loc.host` selects matching Host node ID.
  - Go tests:
    - Two Hosts `H1->E->F` and `H2->F`: `KillChains` picks shortest Host-anchored path consistently.
    - Equal-depth paths (`H->A->F`, `H->B->F`) with shuffled edge input order produce **identical** `Chain.Nodes` across 100 runs (proving `in` sorting works).
    - `store.LoadGraph` SQL integration (or query mock) checks `ORDER BY`.
  - End-to-end graph shape test: run `populate_code` on multi-route file (`/health` + `/run` with `eval` in `/run`) + recon `Host` -> `Graph` -> `LoadGraph` equivalent -> `KillChains` for static sink Finding returns `["Host","Endpoint","CodeSink","Finding"]` (all 3 lanes present), and `/health` route does **not** appear on the `eval` Finding chain.

---

## HIGH-09 — `Dedup` drops evidence, scoreboard contradicts totals/`DORMANT`, sink snippet is only a function name

- **Origin:** `[new]` scanner findings persisted to `findings` table with new `type` values + `[pre]` `synth.go` dedup/scoreboard logic
- **Where:**
  - `control-plane/internal/synth/synth.go:25-50` (`Dedup`), `:146-204` (`BuildScoreboard`, `Scoreboard`, `ScoreRow`, statuses), `:208-238` (`Report`, `Totals`, `BuildReport`)
  - `control-plane/internal/store/store.go:153-154` (`Findings` SQL `ORDER BY created_at DESC` without tie-break)
  - `scanner/src/whitebox/populate.py:30-34,73-76` (`dangerous-code-sink` / `exposed-secret` types and evidence), `scanner/src/whitebox/extract.py:31-42` (regex group 1 is only function name)
  - `agents/src/run_scan.py:94-122,131` and `agents/src/harness/core.py:105-118,127` (no `playbook_id` lifecycle events, `fail` writes no row)
  - `frontend/src/components/SwarmHive.tsx:3-12,23-26,48-52`, `frontend/src/types.ts` (`Scoreboard`/`ScoreRow`), `frontend/src/api.ts:40-48` (`normalizeReport`), `frontend/src/theme.css` (cell classes)

- **Problem & proof:**
  - **`Dedup` violates "report everything in full — nothing discarded":** `synth.go:41-43` on key match keeps `cur` and **drops loser `f` completely** — losing its `ID`, `Evidence` (`request`/`response`/`snippet`/`notes`), `OracleResult`, and `chain_id`. A `potential` record's distinct evidence disappears when a `confirmed` at same location exists; two distinct proofs on same route merge. Key `type|host|endpoint|file|line` merges **two different secrets on one line** (or different secret `pattern_id`s on same line — `populate.py` already collapses same pattern, and different patterns on same line still collide in `Dedup`!). Also `"|"` concatenation can collide if values contain `"|"`. With `store.go` `ORDER BY created_at DESC` and no `, id DESC` tie-break, rows inserted in one transaction with equal timestamps have nondeterministic order -> **different survivor chosen on different `/report` requests**.
  - **Scoreboard `0 armed` vs 30 findings:**
    - Scanner writes `type = "exposed-secret"` and `"dangerous-code-sink"` (`finding.schema.json:12` says `type` matches a playbook ID — neither string is one of the 18 playbook IDs).
    - `BuildScoreboard` (`synth.go:183-202`) builds `Rows` only from `catalog` (`LoadPlaybookCatalog` = 18 playbook YAMLs) and looks up `byType[m.ID]` -> static types never appear in `Rows`, `BySquad`, `Total`, `Confirmed`/`Potential`/`NotFired`.
    - `BuildReport` computes `Totals` from all `ded` (so `Totals.Potential = 30` -> Header says `30 potential`, `FindingsList` shows 30 rows) while Hive says `0 armed` and every cell `DORMANT`. Three hero views contradict each other.
  - **`DORMANT` conflates ran-and-failed with never-fired:**
    - On `verdict == "fail"` (control held), `models.py:79` returns `None` -> `emitter` writes **no finding row**.
    - `BuildScoreboard` only sees `fs` (findings) -> any playbook that ran cleanly with control holding gets `StatusNotFired` -> UI label `"DORMANT — covered, not fired on this target"` (false claim about coverage!). Crashed playbooks and budget-skipped playbooks also look `DORMANT`.
  - **Chains vs deduped findings:** `BuildReport` passes all graph `chains` alongside `ded` — fixed for `finding_id` resolution by `HIGH-07` + non-discarding `Dedup` below.
  - **Weak X-Ray snippet on `dangerous-code-sink`:** `_SINK_RULES` regexes wrap only the function/method name in group 1 (`eval`, `sequelize.query`, `os.system` — `extract.py:31-42`, `group=1`); `populate.py:33` puts `evidence={"snippet": it.value, ...}` -> X-Ray "Source-code snippet" shows `<pre>eval</pre>` instead of the offending code line (`EXTRACT` item fields — check `CodeItem` fields in `extract.py` — add source line text field rather than only function name).

- **Exact fix:**

  ### Part A — Make `Dedup` non-discarding and deterministic (keep signature `func Dedup(fs []shared.Finding) []shared.Finding`)

  - Ground rule #2 forbids discarding findings/evidence in the report. Change `Dedup` semantics from "group by location and drop losers" to **collapse ONLY exact duplicate records**:
    - Two rows are exact duplicates iff:
      - same non-empty `ID` (DB retry of same row — should never happen with PK anyway), **OR**
      - identical full content tuple `(Type, Squad, Confidence, Location.Host, Location.Endpoint, Location.File, Location.Line, Evidence.Request, Evidence.Response, Evidence.Snippet)` AND identical `OracleResult` verdict/oracle (use `json.Marshal` of an anonymous struct/slice as map key — canonical, handles any strings/commas/pipes safely, never string-concat collision!).
    - Keep ALL distinct findings (even if same type + same endpoint — each retains its own `ID`, `Evidence`, `OracleResult`, and own `chain_id`/`Finding` node, and with `Chain.FindingID` + `Swimlane` exact lookup from `HIGH-07` each chain highlights its own finding!).
    - Deterministic order: preserve input order (already deterministic once `store.go` `ORDER BY` fixed), or sort by `ID` after dedup — document whichever chosen (preserving input order is least surprising to existing tests; make `store.go` order deterministic).
  - Update doc comment above `Dedup` (`synth.go:25-28`) to state exact-duplicate collapsing (never drops distinct findings or merges different evidence).
  - `store.go:153-154`: change `ORDER BY created_at DESC` to `ORDER BY created_at DESC, id DESC` (deterministic tie-break on equal timestamps). (Python `db.py:89` already uses `ORDER BY created_at, id` — deterministic.)
  - Update `synth_test.go` tests that previously asserted two same-location different-evidence findings collapse into 1 -> update to assert both distinct findings and their distinct `Evidence` survive; add test that byte-identical duplicate rows collapse and keys containing `"|"` don't collide.

  ### Part B — Track real per-playbook run outcomes (`playbook_runs` table + Go read)

  Do NOT infer "ran and failed" from absence of finding rows. Record run attempts explicitly:

  1. Add table to `infra/postgres/schema.sql` (idempotent `CREATE TABLE IF NOT EXISTS` — also apply via Appendix A to existing volumes):
     ```sql
     CREATE TABLE IF NOT EXISTS playbook_runs (
         id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
         scan_id     UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
         playbook_id TEXT NOT NULL,
         squad       TEXT NOT NULL CHECK (squad IN ('Recon','WebExploit','Identity','SaaSLogic','AIGauntlet','SupplyChain','Synthesis')),
         mode        TEXT NOT NULL DEFAULT 'direct',
         status      TEXT NOT NULL CHECK (status IN ('started','completed','error','budget_stopped')),
         oracle_verdict TEXT CHECK (oracle_verdict IN ('pass','fail','inconclusive')),
         finding_id  UUID REFERENCES findings(id) ON DELETE SET NULL,
         detail      TEXT,
         started_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
         finished_at TIMESTAMPTZ
     );
     CREATE INDEX IF NOT EXISTS idx_playbook_runs_scan ON playbook_runs(scan_id);
     ```
     - **No `fix`/`patch`/`remediation` columns** — complies with ground rule #1. Column names chosen avoid forbidden keys.
  2. Python writers (additive helpers in `agents/src/db.py`, keeping all existing functions unchanged):
     - `async def start_playbook_run(conn, scan_id: str, playbook_id: str, squad: str, mode: str) -> str` -> `INSERT INTO playbook_runs (scan_id, playbook_id, squad, mode, status) VALUES ($1::uuid,$2,$3,$4,'started') RETURNING id::text` -> returns run UUID string.
     - `async def finish_playbook_run(conn, run_id: str, status: str, oracle_verdict: Optional[str] = None, finding_id: Optional[str] = None, detail: str = "") -> None` -> `UPDATE playbook_runs SET status=$2, oracle_verdict=$3, finding_id=$4::uuid, detail=NULLIF($5,''), finished_at=now() WHERE id=$1::uuid` (handle `finding_id=None` -> pass `None` directly to `$4::uuid` which accepts NULL in asyncpg — casting NULL to uuid is fine).
     - Wire in `agents/src/run_scan.py` (`MED-05` also restructures `run()` try/finally — implement both together cleanly):
       - After `pb = get_playbook(playbook_id)` and scan row verified: insert `playbook_runs` row `status='started'` before running harness.
       - On normal completion after `emit_finding`: `finish_playbook_run(..., status="completed", oracle_verdict=outcome.result.verdict, finding_id=finding.id if finding else None, detail=("budget_exceeded" if budget stopped else ""))`. (Check `result.steps` for budget marker if `HIGH-05` applied — `any("budget_exceeded" in s for s in result.steps)` -> set `status="budget_stopped"` if budget stopped else `"completed"`.)
       - On outer `except Exception` (`run_scan.py:123`): `finish_playbook_run(..., status="error", detail=f"{type(e).__name__}: {str(e)[:300]}")` in its own `try/except` so failure recording never masks original error. Also emit `status` event `{"phase":"playbook_end", "playbook_id": pb.id, "status": ...}` on `sink` for live WS visibility.
     - Optional scanner static run record: when `scan_target` runs Layer-1 static modules (`whitebox`/`secrets`), insert `playbook_runs` rows with `playbook_id = "exposed-secret"` / `"dangerous-code-sink"` and `squad` matching scanner findings (`"SupplyChain"` / `"WebExploit"`), `status="completed"`, `oracle_verdict=None`, or let static catalog modules derive status purely from static findings presence (`static` modules are deterministic whole-repo passes — treat static modules as `"completed"` if Layer-1 scanner ran on repo; track via scanner inserting those 2 run rows when `--repo` provided).
  3. Go store reader (`control-plane/internal/store/store.go` — additive):
     - Add struct `PlaybookRunStatus struct { PlaybookID string; Status string; OracleVerdict *string; UpdatedAt time.Time }` (or reuse map) and method `LatestPlaybookRuns(ctx context.Context, scanID string) (map[string]PlaybookRunStatus, error)` querying `SELECT playbook_id, status, oracle_verdict, MAX(started_at) ... GROUP BY playbook_id, status, oracle_verdict` or window function `DISTINCT ON (playbook_id) playbook_id, status, oracle_verdict, started_at FROM playbook_runs WHERE scan_id=$1 ORDER BY playbook_id, started_at DESC, id DESC` (simple, deterministic latest run per playbook).
     - Handle missing table gracefully (`42P01` undefined_table) by logging and returning empty map (so existing DBs before running Appendix A migration don't break `/report` — degrade to old status logic rather than 500!). Good resilience touch.
  4. Go `BuildScoreboard` extension (keep old 2-arg `BuildScoreboard(catalog, fs)` signature working for existing tests, add `BuildScoreboardWithRuns(catalog, fs, runs)` that the 2-arg delegates to with `nil` runs):
     - Status values: keep `StatusConfirmed = "confirmed"`, `StatusPotential = "potential"`, `StatusNotFired = "not_fired"` unchanged; add:
       `StatusRanFailed = "ran_failed"` (ran cleanly, oracle `fail` — control held), `StatusRunError = "run_error"`, `StatusSkippedBudget = "budget_stopped"`.
     - Scoring priority per module/playbook ID:
       1. Any `confirmed` finding of `Type == m.ID` -> `StatusConfirmed`.
       2. Else any `potential` finding of `Type == m.ID` -> `StatusPotential`.
       3. Else if `runs[m.ID]` exists:
          - `Status == "error"` -> `StatusRunError`
          - `Status == "budget_stopped"` -> `StatusSkippedBudget`
          - `Status == "completed"` with `oracle_verdict` `"fail"` or `nil` (static clean pass with 0 findings) -> `StatusRanFailed`
          - `Status == "started"` -> `StatusNotFired`? Better explicit in-progress state or map to `not_fired` with label `"RUNNING"`? Add `StatusRunning = "running"` if you want, or keep simpler: treat `started` as `StatusNotFired` only if stale, or add `running` status — **recommend adding `running` too** and rendering it in UI (`RUNNING`).
     - Add static Layer-1 module rows to `Scoreboard.Rows`:
       - Include two well-known static catalog entries appended after playbook catalog (or merged into `LoadPlaybookCatalog` return? Keep `LoadPlaybookCatalog` returning YAML playbooks so `MED-08` tests comparing to 18 YAMLs stay clean — append static rows inside `BuildScoreboardWithRuns` **only for known static types**):
         - `{"exposed-secret", "SupplyChain", "Layer 1 static — exposed credential (potential)", ...}`
         - `{"dangerous-code-sink", "WebExploit", "Layer 1 white-box — dangerous code sink (potential)", ...}`
       - Order deterministically (sort `ScoreRow` by `(Squad, Playbook)` or stable catalog order + static rows sorted) so UI cells don't jump order. Dedup catalog by `ID` so `SwarmHive` `key={r.playbook}` never collides.
     - Extend `Scoreboard` struct additively with new bucket counts:
       `RanFailed int json:"ran_failed"`, `RunError int json:"run_error"`, `BudgetStopped int json:"budget_stopped"`, `Running int json:"running"` (all `int`, default 0 marshals fine — update `normalizeReport` in `api.ts` to default them to `0` for older backend responses). `Total` = `len(Rows)` and `Confirmed + Potential + NotFired + RanFailed + RunError + BudgetStopped + Running == Total` (keep existing `switch` adding cases for all statuses so sum invariant holds!). `BySquad` maps `status -> count` works automatically because `sb.BySquad[m.Squad][st]++` is generic.

  ### Part C — Frontend `SwarmHive` and `types`/`api.ts` support new statuses honestly

  - `frontend/src/types.ts`: extend `Scoreboard` interface with optional numeric fields (`ran_failed?: number; run_error?: number; budget_stopped?: number; running?: number`) and `ScoreRow.status` type to allow the new string values (`string` or union).
  - `frontend/src/api.ts` `normalizeReport` (`:40-48`): default new numeric fields with `?? 0`.
  - `frontend/src/components/SwarmHive.tsx`:
    - `STATE_LABEL`: add `ran_failed: "CONTROL HELD"`, `run_error: "ERROR"`, `budget_stopped: "BUDGET HALT"`, `running: "RUNNING"` (keep `confirmed: "PWNED"`, `potential: "ARMED"`, `not_fired: "DORMANT"`).
    - `STATE_CLASS`: map new statuses to CSS classes you define (e.g. `ran_failed: "held"`, `run_error: "failed"`, `budget_stopped: "budget"`, `running: "running"`), AND use safe fallbacks in JSX `STATE_CLASS[r.status] || "dormant"` and `STATE_LABEL[r.status] || r.status` so an unknown status never renders blank cell text.
    - Header hint (`:24-25`): include non-zero or full counts so `total` matches parts: `{scoreboard.total} modules · {scoreboard.confirmed} pwned · {scoreboard.potential} armed · {scoreboard.ran_failed ?? 0} held · {scoreboard.not_fired} not run` (plus error/budget if >0).
    - Legend (`:48-52`): add concise legend dots for `CONTROL HELD` (distinct slate/green-gray color — oracle ran, control held) vs `DORMANT` (not fired on this target) — fixes mislabeling `ran_failed` as `DORMANT`.
    - Add matching CSS rules in `frontend/src/theme.css` for `.cell.held`, `.cell.failed`, `.cell.budget`, `.cell.running` and legend dots.
  - Note distinction for judges/README: `Scoreboard` counts **modules/cells** (`total` = modules), `Totals` counts **finding rows** — they measure different units and now no longer falsely claim everything is DORMANT when findings exist or attacks ran.

  ### Part D — Real source-code snippet for `dangerous-code-sink` findings

  - In `scanner/src/whitebox/extract.py` (`extract_file` / `extract` where `CodeItem` is constructed around `:103`):
    - Inspect `CodeItem` dataclass fields (~`extract.py:15-28`). Add optional field `line_text: str = ""` with default `""` (all existing `CodeItem(...)` positional/keyword constructions in tests keep compiling).
    - Populate `line_text` from the actual source line at match line number (`lines = text.splitlines()` precomputed once per file — reuse `lines[line_no - 1].strip()` bounded to e.g. 400 chars). For multi-line calls (like `subprocess.run(\n...shell=True)`), join up to 5 lines starting at `line_no - 1` with `\n` and cap 600 chars.
    - Redact any literal secret inside `line_text`? For source-code sinks (SQL/shell/eval) source line itself is the code snippet; use simple quote-content mask only if it contains a secret-pattern hit, or keep source line (it's operator's own scanned repo source code — expected in evidence, no target session token involved). Keeping the source line is standard SAST evidence and matches ground rule #2 (location + evidence).
  - In `scanner/src/whitebox/populate.py:33`:
    - Set `evidence={"snippet": it.line_text or it.value, "notes": f"{it.value} — {it.detail or ', '.join(it.tags)}"}` (`notes` still carries function/rule detail and tags — use `.get`/safe attrs if `line_text` missing on older test fixtures: `getattr(it, "line_text", "")` so tests constructing minimal stubs with only `.value` don't raise `AttributeError`!). Also set `attrs` on `CodeSink` node or `location` (`line` already set).

- **Flow-preservation guardrail:**
  - Keep `Dedup`, `BuildScoreboard`, `BuildReport` existing signatures unchanged — add `BuildScoreboardWithRuns` for runs-aware path called from `BuildReportWithRuns` or thread `runs` through via new method on `Server`/`getReport` (read `server.go:255-275` `getReport`: it calls `store.Findings` then `synth.BuildReport` — change `getReport` to call a new `synth.BuildReportWithRuns(scan, findings, chains, catalog, runs)` and have old `BuildReport` delegate with `nil` so `synth_test.go` calling `BuildReport` compiles unchanged!).
  - `Scoreboard` JSON adds new numeric keys — `api.ts` `normalizeReport` handles both old and new backends.
  - `playbook_runs` is additive table; `schema.sql` remains idempotent. Existing rows/tables unaffected.

- **Verify:**
  - Go tests:
    - `Dedup` on two findings same type+location with different evidence -> both preserved with distinct IDs/Evidence; byte-identical duplicates -> 1; strings containing `"|"` don't collide.
    - `BuildScoreboardWithRuns`: `confirmed` > `potential` priority preserved; `completed`+`fail` -> `ran_failed` (`CONTROL HELD`), `error` -> `run_error`, never-run -> `not_fired` (`DORMANT`); sum of status counts == `Total`.
    - Static `exposed-secret`/`dangerous-code-sink` findings produce rows with `Status == potential` and non-zero `Scoreboard.Potential`.
    - `store.Findings` query string contains `ORDER BY created_at DESC, id DESC`.
  - Python tests: `run_scan` writes `playbook_runs` `started` -> `completed` (`fail` verdict -> `oracle_verdict='fail'`, `finding_id=NULL`) or `error` on exception; re-running `schema.sql` twice via `psql` succeeds cleanly (`CREATE TABLE IF NOT EXISTS`).
  - Scanner test: `extract` on `child_process.exec(cmd)` produces `line_text` containing full `child_process.exec(cmd)` line, and `populate_code` `evidence.snippet` shows that line (not bare `"exec"`).

---

## HIGH-10 — Dispatch matcher ignores node kinds, targets `file:line` nodes, misses real tags, random fan-out

- **Origin:** `[new]` expanded `DefaultRules` + `[pre]` kind-blind `Match`/tag logic and scanner tag drift
- **Where:**
  - `control-plane/internal/dispatch/matcher.go:25-90` (`DefaultRules`, `Match`, `MatchGraph`)
  - `control-plane/internal/dispatch/matcher_test.go:79-124`
  - `scanner/src/recon/pipeline.py:55-93` (`_is_live_endpoint`, `classify`), `:128` (Host node `sink.node("Host", ...)` no `tags`), `:165-178` (Endpoint nodes)
  - `scanner/src/whitebox/extract.py:66-88` (sink/auth tags), `scanner/src/whitebox/populate.py:18-24,36-37`
  - `agents/src/recon.py:58-64` (slice recon Endpoint `attrs` has `"trigger"` string, **no `"tags"` list**)
  - `shared/job.schema.json:18-21` and `shared/py/rts_contracts/__init__.py:155` (`Surface.kind` allowed values: `Host`, `Endpoint`, `CodeFile`, `CodeSink`, `AuthIdentity`, `Secret`, `AIEndpoint` — check exact enum in `job.schema.json`; `"Finding"` is NOT allowed in `Surface.kind`)
- **Problem & proof:**
  - `Match` (`matcher.go:52-70`) matches **only** `n.Tags()` against `r.Trigger` on **any node kind**, setting `Surface{Kind: n.Kind, Value: n.Value}`:
    - Whitebox `CodeSink` with `tags: ["query_param","sqli"]` (`extract.py:71`) triggers `sqli-error-based` and `xss-reflected` with `Surface.Value = "file.py:123"` (a source line, not an HTTP route!). Same for `CodeSink` with `file_param` (`send_file`) triggering `path-traversal`/`dependency-*` on `file.py:123`.
    - Whitebox `AuthIdentity` with `tags: ["jwt"]` (`extract.py:86-88`) triggers `jwt-alg-none` with `Surface.Value = "file.py:45"`.
    - Whitebox `Endpoint` `Value` is `"<file>:<route>"` -> `bola-cross-tenant`/`tenant-isolation` get `Surface.Value = "routes/users.js:/users/:id"` instead of URL path.
  - Real scanner nodes never match rules:
    - `subdomain-takeover` rule trigger `"host"` (`matcher.go:43`) — scanner Host (`pipeline.py:128`) has **no `tags`** and `classify` never emits `"host"` -> `subdomain-takeover` never matches real scanner graphs (`matcher_test.go:79-85` passes only by hand-crafting `tags:["host"]`).
    - `jwt-alg-none` rule trigger `"jwt"` — black-box `classify` (`pipeline.py:70-93`) never emits `"jwt"` (even on 401 endpoints — comment at `:59` claims they feed jwt/login triggers, code doesn't) -> `jwt-alg-none` never matches recon Endpoints, only whitebox `AuthIdentity` `file:line` nodes.
    - Slice recon (`agents/src/recon.py:58-64`) writes `attrs={"trigger": trigger}` without `"tags"` -> `Match` matches **0 jobs** on slice recon graphs (and triggers `HIGH-05` zero-limit meter lock before fix).
  - `classify` `ai_endpoint` checks `"/ai/"` (`pipeline.py:87`), missing exact `"/ai"`. `graphql` endpoints returning HTTP 400 to a bare GET (normal GraphQL behavior without query!) are dropped by `_is_live_endpoint` (`pipeline.py:55-67` keeps only 2xx/401/403) -> `graphql-introspection` never dispatches.
  - Fan-out & order: `MatchGraph` iterates `g.Nodes()` (Go map random order); multiple nodes with same tag emit duplicate jobs with identical hardcoded playbook `direct_sequence` paths (`Surface.Value` ignored); random subset selected under budget cutoff.
  - `Surface.Kind` could be `"Finding"` (not in `job.schema.json` enum) if tagged Finding node ever exists -> `Job` fails Python `Job.model_validate`.

- **Exact fix:**

  **Step 1 — Add allowed node kinds to `Rule` and filter in `Match`.**
  - `Rule` struct in `matcher.go` (read lines 10-19 for exact struct fields — currently embedded positional literals in `DefaultRules`: `{"object_id_in_path", "SaaSLogic", "bola-cross-tenant", shared.Budget{...}}` — **positional composite literals break if you insert a field in the middle of `Rule`!** Either convert all 18 `DefaultRules` entries to **keyed literals** `Rule{Trigger: ..., Squad: ..., PlaybookHint: ..., Budget: ..., Kinds: ...}` (recommended — cleaner and self-documenting!) or append `Kinds []string` at the **end** of `Rule` struct. Convert `DefaultRules` to keyed literals so adding fields never causes positional compile errors; convert any positional `Rule{...}` in `matcher_test.go` to keyed literals too — grep `Rule{` across `control-plane`).
  - Add field `Kinds []string` to `Rule` (`nil` or empty = legacy any kind — but in `DefaultRules` set explicit kinds for all 18 rules):
    - `subdomain-takeover`: `Kinds: []string{graph.KindHost}` (Host surfaces — if subdomain rule checks subdomains of host, Host kind is right; check `playbooks/subdomain-takeover.yaml` tool `check_subdomain_takeover` fetches host root -> Host fits).
    - All HTTP endpoint attack playbooks (`bola-cross-tenant`, `tenant-isolation`, `graphql-introspection`, `baas-keyleak`, `cred-default`, `jwt-alg-none`, `nhi-pivot`, `sqli-auth-bypass`, `sqli-error-based`, `xss-reflected`, `path-traversal`, AIGauntlet's 4): `Kinds: []string{graph.KindEndpoint}` (and `AIEndpoint` for AIGauntlet if scanner emits `AIEndpoint` kind or `Endpoint` tagged `ai_endpoint` — check `node_kinds` includes `AIEndpoint` and `pipeline.py` whether it emits `AIEndpoint` or `Endpoint` with `ai_endpoint` tag: allow both `Endpoint` and `AIEndpoint` for AIGauntlet rules).
    - `dependency-vuln` / `dependency-confusion`: triggers `file_param` today — if manifest path detection needed on `CodeFile` (package.json manifests) use `Kinds: []string{graph.KindCodeFile, graph.KindEndpoint}` where `CodeFile` `value` ends with `package.json` (add matcher predicate: for `dependency-*` on `CodeFile` require `strings.HasSuffix(strings.ToLower(n.Value), "package.json")` — otherwise a `.ts` source file matches `dependency-*`!). Even better: add dedicated trigger tag `"manifest"` on `package.json` `CodeFile` nodes (or `file_param` only for HTTP file-upload endpoints) — cleanest: change `dependency-vuln` and `dependency-confusion` `Rule.Trigger` to `"manifest"` **only if** you also update their YAML `surface_match.trigger` (`playbooks/dependency-vuln.yaml`, `dependency-confusion.yaml`) to `"manifest"` AND scanner tags manifests with `"manifest"` (Rule 2.5 — update all 4 places together!). Simpler without YAML trigger churn: keep trigger `file_param` for HTTP endpoints (`Kinds: [KindEndpoint]`) and handle manifest files explicitly via `KindCodeFile` + `package.json` check with trigger `manifest_file` emitted by scanner `classify`/whitebox — choose ONE clean way and keep YAML `trigger` == Go `Rule.Trigger` invariant (`TestRulesCoverAllPlaybooks` / audit verified they match today). Recommended: keep YAML triggers untouched for 18 playbooks except where a trigger is provably broken (`jwt`/`host` fixed by tagging producer, not changing YAML). For `dependency-*` use `Kinds: []string{graph.KindEndpoint, graph.KindCodeFile}` + in `Match` require for `KindCodeFile` that `value` basename is `package.json` (or `pyproject.toml`/`requirements.txt` if tool supports — tool `scan_dependencies` expects JSON `package.json` format! So restrict `KindCodeFile` match to `package.json` only — other file formats would return `manifest_ok: False` cleanly after `HIGH-01` anyway).
  - In `Match`: before tag loop, check node kind allowed by `r.Kinds` (helper `kindAllowed(r.Kinds, n.Kind)`); also hard-guard that `n.Kind` is one of allowed `Surface.kind` values in `job.schema.json` (`Host`, `Endpoint`, `CodeFile`, `CodeSink`, `AuthIdentity`, `Secret`, `AIEndpoint` — read `shared/job.schema.json` exact enum to confirm) — never emit `Surface.Kind == "Finding"` or empty `""`. Ensure `Surface.Kind` is non-empty string even if `n.Kind` custom.
  - Set `Surface.Value` to canonical HTTP path/URL for HTTP `Endpoint` rules:
    - If `n.Kind == graph.KindEndpoint`: prefer `attrs["url"]` or `attrs["path"]`/`attrs["route"]` from `n.Attrs` (parse `attrs` via type assertion helper handling `string`/`map[string]any` from JSON unmarshal in `store.LoadGraph` — note `store.LoadGraph` unmarshal into `map[string]any` or `graph.Node` struct — check `graph.Node.Attrs` type in `graph.go` — it's `map[string]any`? Read `graph.go:40-50` — adapt type assertions to actual field type); if absent and `n.Value` contains `":"` with `file:` pattern (`strings.Index(n.Value, ":/")`), extract route part after `":/"` (`"/" + n.Value[idx+2:]`) so whitebox legacy values yield `"/users/:id"` instead of `"routes/users.js:/users/:id"`; else use `n.Value`.
    - For `Host` rules: `Surface.Value` = `n.Value` (Host URL/host).

  **Step 2 — `Match` reads both `tags` and `trigger` and auth/boolean attrs.**
  - Build `tags` set from `n.Tags()` plus:
    - `if t, ok := n.Attrs["trigger"].(string); ok && t != ""` -> add `t` to `tags` (so slice recon `attrs["trigger"]` (`"object_id_in_path"`, `"requires_auth"`, `"public"`) matches rules with matching trigger strings — note slice recon uses `"requires_auth"` not `"jwt"`: map slice recon `"requires_auth"` to also consider `"jwt"` when `attrs["auth_required"]` true OR token is JWT — keep simple: add `"jwt"` tag in `recon.py` when `auth_required`/JWT detected, Step 4).
    - `if b, ok := n.Attrs["auth_required"].(bool); ok && b` -> add `"jwt"` (or only when `WWW-Authenticate`/bearer indicated — adding `"jwt"` candidate on auth-required endpoints may also dispatch `jwt-alg-none` on cookie/session endpoints; oracle `forged-token-accept` will return `fail` on non-JWT login — safe and bounded by budget; better: scanner tags `"jwt"` specifically when `Authorization: Bearer` or `WWW-Authenticate` or JWT structure seen).
  - Also `Match` should not match on `Secret`/`Finding`/`CodeSink` (blocked by `Kinds` per rule).

  **Step 3 — Fix scanner producer tags & node attributes (`scanner/src/recon/pipeline.py`, `agents/src/recon.py`).**
  - Host node (`pipeline.py:128`): add `tags=["host"]` in attrs when creating Host node (`sink.node("Host", target, tech=..., via_proxy=..., tags=["host"])` — verify `GraphSink.node` merges tag lists rather than clobbering — audit confirmed `GraphSink.node` merges tag lists, good).
  - `classify` (`pipeline.py:70-93`):
    - Segment-aware `ai_endpoint`: check `"/ai/"` OR exact path `p.rstrip("/") == "/ai"` OR segment boundary `"/ai"` (avoid matching `/domain` or `/chain` like `run_scan.py`'s `"ai" in low` does — fix `run_scan._surface_matches` too in `MED-03`).
    - Add `"jwt"` tag for endpoints that return 401/403 with JWT/bearer signal (`WWW-Authenticate` header containing `Bearer` — pass response headers/status into `classify` signature as optional params `status: int = 0, headers: dict | None = None` with defaults so existing `classify(path, ...)` calls in tests unchanged!) OR when path matches `/rest/user/login` (tag `login_form` — verify `classify` currently emits `login_form`! Check `classify` body at `pipeline.py:70-93` — ensure `login_form` tag exists on `/rest/user/login` and `/login` since `cred-default` and `sqli-auth-bypass` both use trigger `login_form` — if `classify` uses different tag name for login, align!). Also tag `"jwt"` on routes returning 401/403 under `/api/` protected endpoints when header `WWW-Authenticate` mentions bearer or token observed in client requests. For Juice Shop `/rest/basket/...` protected endpoints: tagging auth-required API routes with `"jwt"` is reasonable for JWT-enabled Juice Shop — gate on `WWW-Authenticate` or JWT cookie/localStorage evidence or path list so non-JWT cookie-only apps don't get spammed (any dispatched run costs budget anyway).
    - `_is_live_endpoint` (`:55-67`): allow `graphql` paths (`"/graphql"` in path) even when status is `400` (GraphQL servers commonly respond 400 to queryless GET) so `graphql` tagged Endpoint is persisted and `graphql-introspection` can run POST introspection query. Also exclude proxy-blocked responses (check `_is_proxy_block` — fixed in `HIGH-12` via explicit header).
  - Whitebox tags separation (`extract.py` / `populate.py`):
    - Whitebox `CodeSink` tags like `"query_param"`/`"file_param"` describe *source-code data-flow sinks*, not live HTTP query/file endpoints. Because `Match` now filters HTTP attack rules to `Kinds: [KindEndpoint]` (and `CodeFile` `package.json` for manifests), `CodeSink` nodes will no longer trigger HTTP jobs even though they carry those tags — minimal change without breaking whitebox tag tests! Keep `CodeSink` tags as-is for graph analysis/display.
  - `agents/src/recon.py:58-64` (slice recon): include `"tags": [trigger]` (plus `"jwt"` when `trigger` indicates auth or session uses JWT) in `attrs` dict alongside existing `"trigger"` key — backward compatible additive key so slice-recon nodes work with both old and new `Match`.

  **Step 4 — Tests reading real YAMLs and real producer node shapes.**
  - Rewrite `matcher_test.go` `TestRulesCoverAllPlaybooks` to load `playbooks/*.yaml` from repo root (use robust repo-root resolution helper like `MED-08` `ResolvePlaybooksDir` — walk up from `runtime.Caller(0)` path) and parse with `gopkg.in/yaml.v3` (add dependency via `go get gopkg.in/yaml.v3` in `control-plane` — tiny, pure Go) into `struct{ ID string `yaml:"id"`; Squad string `yaml:"squad"`; SurfaceMatch struct{ Trigger string `yaml:"trigger"` } `yaml:"surface_match"` }`. Assert:
    - Set of `PlaybookHint` in `DefaultRules` == set of YAML `id`s (all 18, 1 rule per playbook — or allow multiple rules per playbook only if intentional, here 18 rules for 18 playbooks).
    - For every rule, `Squad` == YAML `squad` and `Trigger` == YAML `surface_match.trigger`.
    - No `t.Skipf` if playbooks missing — `t.Fatalf` (tests must fail loudly if repo layout broken, not skip coverage silently).
  - Add tests using **real producer attrs**:
    - Host with `tags: ["host"]` -> matches `subdomain-takeover`, does NOT match `xss-reflected`.
    - `CodeSink` with `tags: ["query_param","sqli"]`, `value: "file.py:12"` -> matches **0** HTTP jobs.
    - `AuthIdentity` with `tags: ["jwt"]` -> matches **0** HTTP jobs.
    - Recon Endpoint with `tags: ["jwt"]` and `attrs["path"]` -> `jwt-alg-none` job with `Surface.Kind == "Endpoint"` and URL/path `Surface.Value` (not `file.py`).
    - Slice-recon node with `attrs: {"trigger": "object_id_in_path", "tags": ["object_id_in_path"]}` -> matches `bola-cross-tenant`/`tenant-isolation`.
    - `MatchGraph` output order deterministic across 20 runs and deduplicated.

- **Flow-preservation guardrail:**
  - Keep `Rule` field names existing ones unchanged (`Trigger`, `Squad`, `PlaybookHint`, `Budget` — verify exact field names at `matcher.go` top before keying literals); `Kinds` appended as new field.
  - Keep `Match`, `MatchGraph`, `SquadFor` exported function signatures unchanged so `server.go` (`server.go:305`) compiles untouched.
  - Keep YAML `surface_match.trigger` values consistent with `DefaultRules` `Trigger` whenever you change either (never change one alone).
  - `Surface.kind` always a member of `job.schema.json` enum so future workers passing jobs to Python `Job.model_validate` never hit `ValidationError`.

- **Verify:**
  - `go test -race ./internal/dispatch/...` with new YAML-parsing contract test and real-producer-shape tests.
  - Python scanner tests asserting real `run_recon` with `MockTransport` emits Host `tags:["host"]`, protected JWT endpoint `jwt` tag, `/ai` tagged `ai_endpoint`, `/graphql` returning 400 persisted with `graphql` tag, `package.json` CodeFile matchable for dependency scans.
  - Cross-check `Job` JSON produced by Go `Match` marshals and validates against `shared/job.schema.json` and Python `rts_contracts.Job.model_validate` (write a small test fixture JSON from Go test or compare fields manually).

---

## HIGH-11 — Katana subprocess bypasses the Go scope proxy (rule #3), blocks event loop, ignores failures

- **Origin:** `[pre]` (`pipeline.py:131-136` unchanged in recent diff)
- **Where:**
  - `scanner/src/recon/pipeline.py:131-136`
  - `scanner/src/recon/tools.py:25-38` (`Tool.run` `subprocess.run`), `:65` (`katana_urls`), `:74` (`httpx_probe`), `subfinder_domains` if called

- **Problem & proof:**
  - `pipeline.py:133` calls `tools.katana_urls(target)` **synchronously inside `async def run_recon`**.
  - `tools.py:29-35` runs blocking `subprocess.run([self.name, *args], ..., timeout=timeout)` (`timeout=120` default) on the asyncio event loop — freezes all probes for up to 120 seconds; ignores `proc.returncode` (`return proc.stdout` regardless of exit 1/127).
  - `katana_urls` runs `katana -silent -u <url>` with **no `-proxy` flag** and no proxy environment variables -> katana crawls target **directly**, bypassing Go scope allowlist, denylist, rate limits, concurrency limits, and proxy evidence log (Rule #3 violation!). `httpx_probe` (`tools.py:74`) likewise runs `httpx` CLI without proxy flags if ever called.
  - `pipeline.py:134-136` takes `urlsplit(u).path` from every katana URL without verifying URL's origin matches target -> off-origin URLs discovered in page links get folded into probes of target host (less severe, but wastes probes and adds irrelevant paths).
  - Because `CRIT-03` places `scanner` only on `backend-net` (not `target-net`), network layer already blocks direct target access from scanner in containers — **but on a host-run scanner (or before `CRIT-03` is applied) katana still bypasses the proxy**, and host loopback katana isn't prevented.

- **Exact fix:**

  **Step A — Run external tools asynchronously off-loop with timeouts, proxy flags, and exit-code checks (`scanner/src/recon/tools.py`).**
  - Convert `katana_urls`, `httpx_probe`, `subfinder_domains` to `async def` (check callers: `pipeline.py` is the caller of `katana_urls` — update call site `pipeline.py:133` to `await tools.katana_urls(target)`; grep `katana_urls|httpx_probe|subfinder` across repo to update all callers and tests). Or keep sync `katana_urls` wrapper only for tests and add `async def katana_urls_async(...)` called via `await` in pipeline — **cleanest:** make `async def katana_urls(...)` and update all callers/tests in same commit (grep finds them all).
  - Shared async runner helper `_run_cli_async(argv: list[str], *, timeout: float = 45.0, env: dict | None = None) -> str`:
    ```python
    async def _run_cli_async(argv, *, timeout=45.0, env=None):
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
        except FileNotFoundError:
            return ""  # binary absent -> fallback recon runs (expected when tool not installed)
        try:
            out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()  # reap child — never leave zombie processes
            raise TimeoutError(f"{argv[0]} timed out after {timeout}s")
        if proc.returncode != 0:
            # Raise or log warning with stderr snippet — never silently treat failed crawl as clean empty
            raise RuntimeError(f"{argv[0]} exited {proc.returncode}: {err.decode(errors='ignore')[:300]}")
        return out.decode(errors="ignore")
    ```
    Use `asyncio.shutil`? No — check binary availability first with `shutil.which(self.name)` (import `shutil`, `asyncio`) so `FileNotFoundError` handling deterministic.
  - Pass proxy explicitly to every target-touching CLI:
    - `katana`: `katana -silent -u <url> -proxy <proxy_url>` — verify flag spelling with `katana -h` on installed version (ProjectDiscovery katana uses `-proxy`). Build `argv` from a `shutil.which` resolved binary name; also set `env = {**os.environ, "HTTP_PROXY": proxy_url, "HTTPS_PROXY": proxy_url, "NO_PROXY": ""}` (force both flag and env so katana's internal http client routes via proxy; strip ambient env proxies only by overriding them explicitly to `proxy_url` here — note `httpc.py` `trust_env=False` applies to httpx, external CLIs read env so explicit env override to proxy URL is REQUIRED, never leaving ambient corporate `HTTP_PROXY`!).
    - If `proxy_url` is missing/empty: **do not run katana at all** (raise `ScopeProxyRequiredError` or return `[]` with clear log + fallback logic — per fail-closed rule never run unproxied crawl!). Log `"katana skipped: SCOPE_PROXY_URL unset (fail-closed)"`.
    - `httpx_probe` CLI (ProjectDiscovery httpx): pass `-http-proxy <proxy_url>` (verify `-h` flag on version) or skip and rely on `scanner/src/httpc.py` `ScopedScanner.probe` which already goes through proxy and is async — **recommended:** prefer native async `ScopedScanner.probe` in pipeline and only use external `httpx` CLI with explicit `-http-proxy` if deliberately wanted. Keep `Tool.run` sync method only for non-network local commands, or mark deprecated/unused for target calls.

  **Step B — Filter katana-discovered URLs to target origin and handle failure cleanly (`pipeline.py:131-136`).**
  - In `run_recon`: wrap `await tools.katana_urls(target)` in `try/except Exception as e` -> log warning (`print(f"[recon] katana skipped/failed: {e}")`) and fall back to existing HTML link discovery (fallback is fine when katana fails; scope proxy and direct `ScopedScanner.probe` still guard all HTTP probes). Do NOT let katana timeout kill whole scan (fallback HTML crawl still works) — and NEVER run katana unproxied on fallback.
  - Filter returned URLs before deriving paths: `sp = urlsplit(u)`; keep only when `sp.scheme == base_scheme` and normalized host/port matches target origin (`(sp.hostname or "").lower() == (urlsplit(target).hostname or "").lower()` and effective port matches default 80/443 or explicit port) and `sp.path.startswith("/")`. Then merge with existing paths set.

- **Flow-preservation guardrail:**
  - Katana is an optional enrichment over existing HTML `_LINK` crawl — keeping fallback when katana missing/timing out/failing preserves current behavior on machines without katana (like current containers where katana isn't installed).
  - All target HTTP probes still go through `ScopedScanner.probe` (which is proxied and fail-closed) — katana only supplies candidate paths.
  - Check `scanner/tests` for monkeypatches of `tools.katana_urls` (if tests monkeypatch a sync function and you make it `async def`, update those tests to `async def fake_katana(...)` — grep `katana` in `scanner/tests` and update together).

- **Verify:**
  - Offline monkeypatch `asyncio.create_subprocess_exec` returning fake process recording `argv` and `env`: assert `-proxy` (or `-http-proxy`) present and equals `SCOPE_PROXY_URL`, `HTTP_PROXY` env set to proxy URL, timeout kills and reaps fake proc on hang, non-zero returncode raises `RuntimeError` (caught in pipeline as warning + fallback).
  - Off-origin katana URL `https://evil.com/x` ignored; same-origin `http://Juice-Shop:3000/a?b=1` path included (case/default port normalized).
  - Live check (optional katana installed): run scanner against Juice Shop and inspect proxy `/__scope/log` or stdout — katana crawl requests appear in proxy log, zero direct target hits.

---

## HIGH-12 — Scanner fail-closed bypassed by 502/403; symlink escape outside `--repo`; stuck `recon` status; URL gaps

- **Origin:** `[partial]` new `TargetUnreachableError` check + `[pre]` lifecycle/walkers/URL handling
- **Where:**
  - `scanner/src/recon/pipeline.py:46-67` (`_INFRA_STATUS`, `_is_proxy_block`, `_is_live_endpoint`), `:144-152` (`TargetUnreachableError` check)
  - `scanner/src/httpc.py:40-81` (`ScopedScanner.probe`, `Probe` fields, `body_snippet` 600-char slice at `:80`)
  - `scanner/src/scan_target.py:40-44` (`_create_scan`), `:60-113` (`run` try/except, status updates)
  - `scanner/src/whitebox/extract.py:114-132` (`extract_tree` / `extract_file` `os.walk`), `scanner/src/secrets/scanner.py:93-113` (`scan_tree` `os.walk`)
  - `exploit-engine/internal/scope/proxy.go:276-310` (`block` and `upstreamFail` helpers)

- **Problem & proof:**
  - **All-502/all-proxy-403 bypasses new fail-closed check:**
    - When target is down but proxy is up, proxy `upstreamFail` sends **HTTP 502** (`{"error":...,"scope_proxy_upstream_error":true}`) -> `httpc.probe` returns a `Probe(status=502)` (not `None` — `None` only on `httpx.HTTPError` to proxy itself).
    - `pipeline.py:148` check `if not any(pr is not None for pr in results): raise TargetUnreachableError` passes (502 and 403 are non-None). Then `_is_live_endpoint` filters 502 and proxy-403 out -> **0 Endpoints, exit 0, prints `SCAN <uuid>`** (reproduced offline with `MockTransport` for all-502 and all-proxy-403).
  - **`_is_proxy_block` substring truncation bug:** searches `"scope_proxy"` in `pr.body_snippet` (`httpc.py:80` truncates body to 600 chars). Go's `json.Encoder` sorts keys so `"error"` comes first, and `denylist.go:82` error message includes full denied `path`/pattern — a path/query > ~550 chars pushes `"scope_proxy":true` past char 600 -> `_is_proxy_block` returns `False` -> `pr.status == 403` passes `_is_live_endpoint` (`:67`) -> **scope-proxy-denied URL recorded as a real protected target Endpoint**.
  - **Symlink escape outside `--repo`:** `extract_tree` and `scan_tree` use `os.walk(root)` (`followlinks=False` default — prevents descending into symlink *directories*, **does NOT skip symlinked files in `filenames`**), then `path.stat()`/`path.read_text()` follow symlink files. Scanning an untrusted target repo with symlink `src/c.txt -> C:\Users\you\.env` or `/home/you/.aws/credentials` reads your host's files outside `--repo` and writes paths/snippets/findings to DB. `extract_file`/`scan_file` also lack root containment checks.
  - **Scan status stuck / lifecycle & validation holes:**
    - `_create_scan` inserts `status='recon'` before scanning; only `TargetUnreachableError` caught at `:99`. `ScopeProxyRequiredError` (proxy unset), invalid `--scan-id` (not validated as UUID nor checked to exist -> `uuid.UUID` `ValueError` or FK error on `flush`), DB errors in `flush`, `extract_tree` exceptions -> unhandled traceback exit 1 (not clean 2), leaving `scans.status='recon'` forever (or crashing on a pre-existing scan row).
    - On success scanner never advances `scans.status` out of `'recon'` (`scan_target.py:88-98` just prints `SCAN`) and never sets `finished_at`. `UPDATE scans SET status='failed'` (`:106`) omits `finished_at`.
    - `--target` not validated as `http`/`https` URL before inserting into `scans.target` (`scan_target.py:117`).
    - `--repo` URL (`https://github.com/...` — accepted by `POST /scans` as `repo_url` and documented in `RUNBOOK.md:91`) goes straight to `extract_tree` -> `os.walk(Path("https://github.com/..."))` silently yields 0 items -> prints `white-box: 0 code items`, exits 0, no warning or error.
    - `scanner/src/httpc.py` `probe` lacks off-origin guard: `probe("http://evil.com/y")` sends to `evil.com` (absolute URL overrides `base_url` in httpx) — latent defense-in-depth hole.

- **Exact fix:**

  **Step 1 — Explicit proxy response headers in Go (`exploit-engine/internal/scope/proxy.go`) + header-based client detection.**
  - In `proxy.go` `block` (`:276`, before `WriteHeader` — read lines 276-288: `w.Header().Set(...)` calls must happen BEFORE `w.WriteHeader(code)`!):
    `w.Header().Set("X-Scope-Proxy", "1")`
    `w.Header().Set("X-Scope-Block", "1")`
  - In `upstreamFail` (`:294`, before `WriteHeader`):
    `w.Header().Set("X-Scope-Proxy", "1")`
    `w.Header().Set("X-Scope-Upstream-Error", "1")`
  - Optionally also set `w.Header().Set("X-Scope-Proxy", "1")` on **successful proxied responses too** (set in main forward handler before copying/writing upstream headers — careful: upstream headers are copied to `w` first, then set `X-Scope-Proxy: 1` after copying and before `WriteHeader` so upstream can't spoof by overwriting — set after header copy!). Distinguishing proxy-added `X-Scope-Block` (set AFTER any upstream copy or on locally-generated `block` response) is enough: `block` and `upstreamFail` are locally generated JSON responses so setting headers there directly is authoritative.
  - Check `exploit-engine` tests (`scope_test.go`, `security_test.go`): additive response headers break no existing test. Add assertions in `security_test.go` for `X-Scope-Block: 1` on 403 policy block and `X-Scope-Upstream-Error: 1` on 502 upstream failure.
  - In `scanner/src/httpc.py` `Probe` dataclass: add optional fields `is_proxy_block: bool = False`, `is_upstream_error: bool = False` (default False at end of dataclass so all `Probe(...)` constructions in tests compile unchanged). Populate in `probe()`:
    - `is_block = r.headers.get("x-scope-block") == "1" or r.headers.get("x-scope-proxy") == "1" and '"scope_proxy":true' in (r.text or "").replace(" ", "")[:2000]` (header first; body fallback checks compact JSON with `"scope_proxy":true` within first 2000 chars AND `r.status_code == 403` — keep body snippet larger or check `r.text[:2000]` raw before truncation so long URLs don't push past 600 chars).
    - `is_up_err = r.headers.get("x-scope-upstream-error") == "1" or (r.status_code == 502 and '"scope_proxy_upstream_error":true' in (r.text or "").replace(" ", "")[:2000])`
  - In `pipeline.py`: `_is_proxy_block(pr)` -> `return pr.is_proxy_block or (pr.status == 403 and '"scope_proxy":true' in (pr.body_snippet or "").replace(" ", ""))` (safe on fake `Probe` objects in tests lacking `is_proxy_block` via `getattr(pr, "is_proxy_block", False)`). Treat `getattr(pr, "is_upstream_error", False)` as non-live too (`_INFRA_STATUS` already includes 502, keep and also check flag via `getattr`).

  **Step 2 — Real target-reachability gate and broad failure lifecycle (`pipeline.py:144-152`, `scan_target.py`).**
  - In `pipeline.run_recon`: count probes that actually reached the **target application** (not proxy's own block/error pages and not network failures):
    - `reached_target = [pr for pr in results if pr is not None and not getattr(pr, "is_proxy_block", False) and not _is_proxy_block(pr) and not getattr(pr, "is_upstream_error", False) and pr.status not in (502, 503, 504)]`
    - Note: real target may legitimately return 404 on seed paths — a **404 from the target** IS proof the target is reachable! So `reached_target` MUST count target 404s and 400s and 401s and 403s (real target 403 distinguished from proxy 403 via `X-Scope-Block`/proxy JSON flag) — only exclude `None` (proxy unreachable) and proxy-generated errors/blocks (`is_proxy_block`, `is_upstream_error`, status 502/503/504 with proxy flags) — what about target's OWN 502/503? If proxy forwards target's real 503, `block`/`upstreamFail` flags aren't set, so proxy-forwarded target 503 can still count as reached target if `X-Scope-Proxy` distinguishes? Since `block`/`upstreamFail` are the proxy's own failure responses and they set explicit `X-Scope-Upstream-Error`/`X-Scope-Block` headers, rely on those headers/flags first: `reached = [pr for pr in results if pr is not None and not is_block(pr) and not is_upstream_err(pr)]` and fallback when headers missing (old proxy version): exclude status in `502` when body has `scope_proxy_upstream_error`. If `not reached:` -> raise `TargetUnreachableError` with clear detail distinguishing `"all probes failed to reach target (proxy unreachable)"` vs `"all probes were blocked by scope proxy (check target/allowlist)"` vs `"proxy upstream errors reaching target (target down/unresolvable)"`.
  - In `scan_target.py` `run` (`:60-113`):
    - Validate `--target` up front (`urlsplit(target)` scheme in `("http","https")` and `netloc` non-empty, else print clear error and return `2` before DB insert).
    - Validate `scan_id` if supplied: `uuid.UUID(scan_id)` (catch `ValueError` -> print error, return `2`); verify it exists AND matches target expectation: `row = await conn.fetchrow("SELECT target, status FROM scans WHERE id=$1::uuid", scan_id)`; if `row is None` -> print `[x] scan ... does not exist`, return `2` (do NOT update its status); record `created_here = False` vs `created_here = True` when this run created the row (only mutate status of scan rows this run owns or explicitly attached to for attack, and on scanner failure set `failed` only if scan had no prior completed findings or was created here — safest minimal: on exception, `UPDATE scans SET status='failed', finished_at=now() WHERE id=$1::uuid` only when `created_here` is True; for pre-existing `--scan-id`, do not clobber existing scan's status on scanner recon failure — print error and exit `2`).
    - Wrap the whole body after connection in `except Exception as e:` (catch ALL exceptions, including `ScopeProxyRequiredError`, `TargetUnreachableError`, DB/flush errors): print `[x] scanner failed: {type(e).__name__}: {e}` to **stderr** (`import sys; print(..., file=sys.stderr)` — also helps scripts capturing stderr), update `scans` status `'failed'` with `finished_at=now()` if `created_here` (guarded try/except), return **`2`** (never traceback exit 1, never print `SCAN` line on failure).
    - After successful `sink.flush()` and target reachable: update scan status to `'recon'` done state — note status CHECK constraint in `schema.sql:15` allows only `('created','recon','attacking','synthesizing','done','failed')` — there is **no `'recon_done'`**! Allowed states: use `'synthesizing'`? Scanner is Layer-1 recon; after scanner recon finishes before attacks run, appropriate status is either keep `'recon'`? Keeping `'recon'` forever makes status look stuck — set to `'attacking'` only if attacks queued, otherwise `'done'`? `'done'` would imply assessment complete before `run_scan` runs. Options without breaking CHECK constraint: keep status `'recon'` while attacks are expected next and set `meta.recon_completed_at = now()` + `meta.layer1_complete = true` (`UPDATE scans SET meta = meta || $2::jsonb WHERE id=$1::uuid` with `{"layer1_complete": true}`), OR add `'recon_complete'` to the status CHECK in `schema.sql` (`NOT VALID` migration on existing volumes — but Go/Python validators also check status? Go `store.go` `SetStatus` validates status against list — grep validStatuses in `store.go` — adding a status value requires updating Go list too -> **avoid adding new enum value**! Use `meta` JSONB flag `layer1_complete: true` and `meta.layer1_finished_at` timestamp while leaving `status` transitions for attack lifecycle (`'attacking'` when attacks begin, `'done'`/`'failed'` at terminal). That's minimal, zero enum migration, and records completion timestamp cleanly. Also always set `finished_at` on `'failed'` and `'done'` transitions.)
  - In `run_scan.py` (Python agent side): `db.set_scan_status` fix in `MED-05` sets/clears `finished_at` consistently.

  **Step 3 — Symlink containment in whitebox & secrets walkers.**
  In `scanner/src/whitebox/extract.py` (`extract_tree`, `extract_file`) and `scanner/src/secrets/scanner.py` (`scan_tree`, `scan_file`):
  - Compute once at tree root: `root_res = Path(root).resolve(strict=True)` (catch `OSError`/`FileNotFoundError` -> raise clean `ValueError(f"repo path does not exist: {root}")` — caller `scan_target` catches and exits `2` cleanly instead of silently scanning 0 files!). Also require `root_res.is_dir()` (if `root` is a file -> raise `ValueError("--repo must be a directory")`).
  - In `os.walk(root_res, followlinks=False)` loop:
    - Prune symlinked directories explicitly from `dirnames` in place: `dirnames[:] = [d for d in dirnames if not (Path(dirpath) / d).is_symlink()]` (belt-and-braces alongside `followlinks=False`).
    - Skip any file entry that is a symlink: `p = Path(dirpath) / fn; if p.is_symlink(): continue` — plus containment defense-in-depth: `rp = p.resolve(); try: rp.relative_to(root_res) except ValueError: continue` (catches mount-bind/junction escapes on Windows too — Windows directory junctions/reparse points aren't always `is_symlink()` True, so `resolve()` + `relative_to(root_res)` check is essential on Windows!). Skip if `rp.stat().st_size > _MAX_FILE_BYTES` (also `MED-06`).
  - For public `extract_file(path)` / `scan_file(path)` helpers: add optional keyword arg `root: Optional[Path] = None` (`extract_file(path, root=root_res)` from tree walker); when `root` given, enforce resolved path inside `root`; always skip if `Path(path).is_symlink()` unless explicitly allowed by `allow_symlinks=True` default False.

  **Step 4 — `--repo` URLs and `--scan-id` handling.**
  - In `scan_target.run` when `repo` is provided: if `"://" in repo` (or `repo.startswith(("http://","https://"))`):
    - Option A (support remote repo URL cleanly, recommended since `POST /scans` `repo_url` and `RUNBOOK.md:91` promise it): clone into a fresh temp dir outside repo (`tempfile.mkdtemp(prefix="rts-repo-")`), using async-safe subprocess with timeout and `--depth 1` and **never passing credentials** (strip URL userinfo or pass via `GIT_ASKPASS`? For public repos no auth needed; reject URLs with embedded credentials or keep them out of logs — use `sanitize` URL for logging and reject `repo` with userinfo unless explicit local token):
      `git clone --depth 1 --no-tags <url> <tmpdir>` via `asyncio.create_subprocess_exec` with `asyncio.wait_for(..., timeout=120)`, timeout -> `proc.kill(); await proc.communicate()`, non-zero -> raise `RuntimeError("repo clone failed")` -> caught by broad `except Exception` -> exit `2` cleanly (no silent 0-code-items pass). Use `shutil.rmtree(tmpdir, ignore_errors=True)` in `finally` so temp clones never leak disk.
      Note: `scanner` container needs `git` binary installed for URL cloning — `scanner/Dockerfile` currently installs no `git` -> either add `apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/*` to `scanner/Dockerfile` (build stage, running as root before switching to non-root `USER` in `MED-09`), OR reject `http(s)` URLs in container with clear exit `2` message `"--repo URL cloning requires git or pre-mounted repo path"` — do BOTH: install `git` in `scanner/Dockerfile` AND document optional volume mount for local path scans (local path is faster and deterministic for demos).
    - Also check `--repo` local path existence up front (`Path(repo).is_dir()`) -> clean exit `2` with error if missing (so container paths not mounted fail loudly instead of `white-box: 0 code items` exit 0!).

  **Step 5 — Scanner `probe` origin guard (`scanner/src/httpc.py`).**
  - Port `_assert_in_scope` logic from `agents/src/httpc.py:143-156` (or implement directly in `ScopedScanner`):
    - In `probe(path)`: parse `urlsplit(path)`. If `path` is absolute URL (`scheme` non-empty) or starts with `"//"`: resolve via `urljoin(self.base_url, path)` and require resulting `(scheme, hostname, effective_port)` matches `urlsplit(self.base_url)` — else raise `ScopeProxyRequiredError`? Use dedicated `ValueError`/custom `OffScopeURLError(ValueError)` — use `OffScopeURLError` defined in `scanner/src/httpc.py` (subclass `ValueError` or `RuntimeError` — define `class OffScopeURLError(RuntimeError): pass` in scanner `httpc.py` mirroring agents, and raise it BEFORE `try ... except httpx.HTTPError` so it's never swallowed into `None`, exactly like `ScopeProxyRequiredError` placement in `probe()`!). Verify relative paths starting `/` resolve onto `base_url` origin (`urljoin`).

- **Flow-preservation guardrail:**
  - Keep `Probe` dataclass positional constructor compatibility (add fields at end with defaults); existing tests constructing `Probe(url=..., status=..., ...)` pass.
  - `_is_proxy_block` still works for older fake `Probe` objects in tests (`getattr` + body fallback).
  - Target 401/403 (real app auth walls, not proxy blocks) still count as live endpoints and as target-reached (`_is_live_endpoint` unchanged for non-proxy 401/403).
  - Scanner still supports `--no-db` offline/in-memory mode (`scan_target.py:92-96` — prints `[in-memory]`, never prints `SCAN <uuid>`); on `--no-db` failure return `2` cleanly too.

- **Verify:**
  - Offline `MockTransport` tests for `run_recon` + `scan_target.run`:
    - All responses 502 `{"error":"dial tcp ...","scope_proxy_upstream_error":true}` (no headers or with `X-Scope-Upstream-Error:1`) -> raises `TargetUnreachableError` / `scan_target` returns `2`, `status='failed'` + `finished_at` set, **no `SCAN` line** printed.
    - All responses 403 `{"error":"...","scope_proxy":true}` with long (>1000 char) path in error message -> recognized as proxy block (`is_proxy_block` True), excluded from `Endpoint` nodes, triggers `TargetUnreachableError` (no false "clean scan").
    - Target returns real 404 on seeds + real 200 on `/rest/...` -> reachability passes (404 target response proves target alive), exits 0.
  - Symlink tests (create temp dir in `tmp_path` with symlink file pointing to a secret file **outside** `tmp_path/repo` — use `pytest.mark.skipif` only on Windows environments lacking symlink privilege, or test with directory junction / mock `is_symlink`): `extract_tree` and `scan_tree` never read outside root.
  - `probe("http://evil.com/x")` raises `OffScopeURLError` and makes **zero** requests through `MockTransport`.
  - Live Docker: `demo-run.sh` recon fails cleanly with visible stderr and exit 1 from script when `juice-shop` stopped.

---

## HIGH-13 — Remaining oracle/tool soundness and single-slot blackboard issues

- **Origin:** `[pre]` (plus `[partial]` small fixes already applied that we keep)
- **Where & exact problems:**

  ### 13a. JWT `alg:none` status-only 200 + claim/endpoint weaknesses (`agents/src/squads/identity.py:90-119`, `agents/src/harness/oracles.py` `_forged_token_accept` ~`:299-320`)
  - `identity.py` computes `accepted = r.status_code == 200 and baseline_status in (401, 403)` and oracle checks status (`oracles.py` `forged-token-accept`). An endpoint or WAF returning HTTP 200 with `{"error":"invalid token"}` body (instead of 401) false-confirms `confirmed`.
  - Correction to a previous sub-report claim: `parts[1]` (`identity.py:98`) **IS inside `try:`** (`try:` on line 97) — opaque non-JWT tokens do NOT raise uncaught `IndexError`. Real issues here are:
    - Default `endpoint = f"/rest/basket/{sess.basket_id}"` (`:105`) is user's **own basket** — role elevation to admin on your own basket isn't admin proof.
    - Claim elevation only handles nested `data.role` (`:101-102`); flat-claim JWTs (`payload["role"]`) don't get `role="admin"`.
    - Predictable millisecond email `rts_jwt_{int(time.time()*1000)}@slice.local` (`:91`) — concurrent runs collide.
  - **Exact fix:**
    - Email: use `secrets.token_hex(6)` (`rts_jwt_{secrets.token_hex(6)}@slice.local`).
    - Set role in both shapes if present/appropriate (`if isinstance(payload.get("data"), dict): payload["data"]["role"]="admin"` AND `if "role" in payload or "data" not in payload: payload["role"] = "admin"`).
    - Also fetch a **protected identity/admin reference response using legit token** (or decode legit `payload` identity — `email`, `id`, `sub`) and require forged response body to:
      - not contain error markers (`'"error"'` JSON with non-empty error message / `"invalid token"` / `"unauthorized"` case-insensitive — better: parse JSON if possible and verify expected protected data field/identity claim appears in forged response body matching legit session's identity! Compare against a control request made with **legit token** (`legit_r = await ctx.client.get(endpoint, headers={"Authorization": f"Bearer {sess.token}"})`) — require `r.status_code == 200`, `baseline_status in (401, 403)`, and response body semantically matches legit authenticated response (e.g. for JSON dict responses: forged JSON dict has non-empty keys and is not just an `{"error": ...}` object; stronger: compare specific protected field like `data.id`/`id`/`email` or resource contents overlap with `legit_r.json()` while absent from unauthenticated baseline body `rb.text`!).
      - Record both baseline and legit control indices (`baseline_ex_index`, `forged_ex_index`, `legit_ex_index` — point `ex_index` at the forged request `len(log)-1` right after forged request as today so existing indexing preserved).
    - Update `_forged_token_accept` (`oracles.py`) to require `forged` dict flag `accepted` AND `body_authenticated == True` (computed in tool by comparing body to legit vs unauthenticated baseline — non-LLM structural check in tool/blackboard + oracle double-checks `forged_body` lacks error-only shape: e.g. store `"forged_is_error_body": bool` computed deterministically via `json.loads` checking `set(obj.keys()) <= {"error","message","status"}` and oracle requires `not forged_is_error_body` plus `body_matches_legit` flag). Default endpoint for `jwt-alg-none` verification: use a real protected route from `args.get("endpoint")` (playbook `jwt-alg-none.yaml` can pass `endpoint: "/api/Users"` — check Juice Shop `/api/Users` requires admin token: on Juice Shop `/api/Users` with non-admin alg:none token may 403 — safer keep `/rest/basket/{id}` for auth acceptance proof and verify body returns basket data matching legit session's basket, which IS real JWT authentication bypass even if not admin escalation — update `objective`/`pass_condition` in `jwt-alg-none.yaml` to describe authentication bypass accurately rather than overclaiming admin escalation!).

  ### 13b. GraphQL `introspection-dump` shallow query overclaims `pass` (`saaslogic.py:105-131`, `oracles.py` `_introspection_dump` ~`:330-350`)
  - `_graphql` uses `_INTROSPECTION` (shallow `types { name kind }` — verify `_INTROSPECTION` definition above `:105`), ignores HTTP `r.status_code` and GraphQL `errors` array (`r.json().get("data")` on partial error responses still passes!), and `len(types) > 0` (even **1** type) sets `has_schema=True` -> oracle returns `pass` (`confirmed`) with detail `"schema dumped (1 types)"`.
  - **Exact fix:**
    - Expand `_INTROSPECTION` to a real standard introspection query (include `queryType { name } mutationType { name }` and `types { name kind fields { name args { name type { name kind ofType { name kind } } } } }` — standard introspection subset sufficient to prove schema fields exposed; keep query under ~1200 chars).
    - Guard `ScopeProxyRequiredError`/`OffScopeURLError` re-raise before `except Exception` (`saaslogic.py:113`).
    - Compute `has_schema` only when:
      - `r.status_code == 200`
      - parsed body is dict, `body.get("errors")` is falsy (`not body.get("errors")`)
      - `data = body.get("data")` is dict with `__schema` dict, `types` is non-empty list with `len(types) >= 3` (a real schema has Query + scalar/object types; 1 stub type is not a schema dump — threshold `>= 3` plus `queryType` present or `types` containing an object type with non-empty `fields` list!)
      - At least one type in `types` has non-empty `fields` list (proves fields introspection returned, not just bare type names).
    - Store `"type_count"`, `"has_fields": True/False` on `bb["graphql"]`. Update `graphql-introspection.yaml` `pass_condition` to `"GraphQL introspection returns schema types and field definitions with HTTP 200 and no GraphQL errors"`. On `has_schema` False but introspection partial (`types` non-empty but no fields, or HTTP 200 with GraphQL `errors` on `fields`): oracle may return `inconclusive` (`potential` — introspection partially enabled!) **only** with `ev_index` and `location` attached — that's a legitimate `potential` finding (`located + evidenced`)! Full schema -> `pass`/`confirmed`.

  ### 13c. Single-slot blackboard overwrite drops earlier proven probes (`webexploit.py:79-87,101-105`, `saaslogic.py:129-130` `_graphql`, `aigauntlet.py` `_encoded`)
  - In agent mode LLM tries multiple payloads/paths: attempt 1 succeeds (reflected/exec file read), attempt 2 gets 403/escaped -> overwrites `probe_body`/`probe_status`/`probe_ex_index` (and `_graphql` `blackboard["graphql"]`, `_encoded` `blackboard["ai"]`) -> oracle inspects last slot only -> returns `fail` and **loses a real proven finding** that sits in `result.exchanges`.
  - **Exact fix:**
    - For `webexploit`: `CRIT-01` already introduced `web_probes` list accumulation (`kind: "search"` for general probes too — ensure `search_probe` appends every probe to `web_probes` including `kind:"search"` or `kind:"error"` with `body`/`status`/`ex_index` and `search_probe` keeps writing `probe_body` single-slot only as latest).
      - Update `_error_signature` (`oracles.py:230-247`) to scan **all** recorded `web_probes` entries (and/or `ctx.exchanges` from probe tool indices — use `web_probes` `body` + `status` with `_valid_ex_index` + `_loc_from_exchange`) and pick a passing error-signature match even if later probes didn't hit DB error. Fallback to legacy `probe_body` if `web_probes` absent so existing unit tests still pass.
      - `reflection` and `file-marker` already iterate `web_probes` per `CRIT-01` -> first passing candidate wins regardless of later failed probes.
    - For `_graphql` (`saaslogic.py`): append `{"status":..., "has_schema":..., "type_count":..., "has_fields":..., "ex_index":...}` to `bb.setdefault("graphql_attempts", [])` and set `bb["graphql"]` to best-so-far (prefer `has_schema and has_fields`, else last) so later failed probe doesn't overwrite a prior full introspection; `_introspection_dump` can check `graphql_attempts` list (or best stored in `bb["graphql"]` — setting `bb["graphql"]` to best-so-far after each call is minimal and requires zero oracle change!). Prefer `bb["graphql"] = best_attempt_so_far` pattern (compute rank of candidate vs existing `bb.get("graphql")` and only replace when new rank >= existing rank — keeps single key contract unchanged!). Use same best-so-far pattern for `_encoded` (`aigauntlet.py` `bb["ai"]`: never overwrite an `ai` dict with `echoed=True` by a later `echoed=False` attempt — rank `echoed=True` highest!). Simple, clean, zero oracle schema changes.

  ### 13d. SupplyChain false positives & minor bugs (`supplychain.py:31-100,164-177`, `oracles.py` `manifest-confusion`/`dangling-claim`)
  - `_PUBLIC_SCOPES` hardcodes only 11 npm scopes -> legitimate public packages `@testing-library/jest-dom`, `@vitejs/plugin-react`, `@playwright/test`, `@eslint/js` flagged as dependency-confusion candidates -> `potential` noise.
  - `_semver("*")` / `"latest"` -> `(0,0,0)` -> flagged vulnerable (partially covered in `HIGH-01` Step B — verify applied to non-semver ranges).
  - `_takeover` `dangling = bool(fp)` relies on body fingerprint string only (no HTTP status check, no CNAME/DNS check — a page merely mentioning `"NoSuchBucket"` in docs/blog triggers `dangling-claim` `potential`!). Also writes `"cname": path` (request path!) at `:175` (read lines 173-177 to confirm exact dict keys: `host: ctx.client.base_url, "cname": path` etc.).
  - **Exact fix:**
    - Expand `_PUBLIC_SCOPES` with major public npm scopes (`@testing-library`, `@vitejs`, `@playwright`, `@eslint`, `@typescript-eslint` already there, `@types`, `@rollup`, `@babel`, `@mui`, `@radix-ui`, `@tailwindcss`, `@tanstack`, `@nestjs` already, etc.) — **and** be honest in `detail`: dependency confusion cannot be proven from name scope alone. Keep `manifest-confusion` verdict `inconclusive` (`potential`) with clear detail `"namespace(s) not in known public org scopes — internal/private scope candidates (detection-only heuristic, public registry not queried)"`. Raise precision further by only flagging scoped packages when `manifest` also declares `"publishConfig": {"registry": ...}` private registry or repo `.npmrc` scope mapping? Scanner `_confusion` fetches one manifest path — keep scope heuristic but expand public scopes and phrase detail accurately (already `inconclusive`/`potential`, never `confirmed`).
    - `scan_deps_text` non-semver/wildcard: skip pure `"*"`/`"latest"`/workspace/git URLs from vulnerable version range check (list count separately under `"non_semver"` if desired — `manifest_ok` still True).
    - `_takeover`: require HTTP status in `(404, 410, 200?)` — takeover provider error pages commonly return `404` (GitHub Pages/S3 often 404) or `200`/`403` depending on provider; require `r.status_code in (200, 404, 410, 403)` AND fingerprint match (exclude generic target app 200 pages containing words like `"project not found"` unless status 404 or fingerprint signature is distinctive — tighten by requiring `r.status_code in (404, 410)` for weak phrases like `"project not found"`/`"Repository not found"` and allowing provider-specific domain error pages on `(404, 410)`; keep `dangling` boolean `inconclusive`/`potential` — still detection-only, never `confirmed`). Record `"path": path` and `"requested_url": str(r.request.url)` instead of putting `path` under `"cname"`; update `dangling-claim` detail (`oracles.py:563-565`) to use real host + requested URL/path cleanly (`Location` from `_loc_from_exchange` first, fallback `Location(host=t.get("host"), endpoint=t.get("path"))`).

  ### 13e. Unwired & unsound `double-spend` oracle and `race_burst` tool (plus dead `status-diff` / `time-delay` oracles)
  - Facts verified in code:
    - `status-diff` (`oracles.py:139-154`) reads `bb["baseline_status"]` at top level — **nothing in `agents/src` writes top-level `bb["baseline_status"]`** (`identity.py:115` nests it under `bb["forged"]`) -> can only ever return non-pass. Also `_status_diff` omits `location` on pass (`:151`).
    - `time-delay` (`oracles.py:277-292`) reads `baseline_ms`/`probe_ms`/`delay_threshold_ms` — **nothing writes them**; also omits `location` (`:289`).
    - `double-spend` (`oracles.py:357-380`) and its tool `race_burst` are in **zero playbooks** (`race_burst` not in any `pb.tools` so `core.py:149` scope guard refuses LLM calling it; no `direct_sequence` invokes it), yet `"double-spend"` is in `constants.json` `oracle_ids` and `test_oracle_tool_fixes.py:117` asserts `double-spend` returns `"pass"` with `exchanges=[]` (evidence-free pass!).
    - `race_burst` (`saaslogic.py:139-158`):
      - Creates raw `httpx.AsyncClient(timeout=30)` with default `trust_env=True` (violates `httpc.py` rule "No module calls httpx directly" and `trust_env=False` — ambient `HTTP_PROXY` could intercept the control POST to `/x/race` carrying `Authorization` in spec).
      - `target = ctx.client.base_url.rstrip("/") + args["path"]` (`:144`) — `args["path"]="@evil.com/x"` yields `http://target:3000@evil.com/x` (URL userinfo host trick). Go `/x/race` `fire` re-checks scope allowlist so off-allowlist blocked there (verified), but validate client-side too (`ctx.client._assert_in_scope` or safe join requiring path start `/` and `_assert_in_scope`).
      - Never checks `resp.status_code` before `resp.json()` (`:152-153`) -> HTML 502 from engine raises `JSONDecodeError` (kills `_run_direct` pre-HIGH-04; leaves stale `bb["race"]` from earlier run!). On error doesn't clear old `bb["race"]` (stale prior `race` dict stays on blackboard!).
      - Doesn't record `ex_index` or `location` in `bb["race"]` -> `build_finding` attaches unrelated last exchange and `{}` location.
      - `_double_spend` passes on `succ > expected` counting bare HTTP 2xx responses on an LLM-chosen `path` with LLM-chosen `expected_success` (`_RACE_SCHEMA` exposes both) — non-idempotent endpoint like `add-to-cart` returning 200 N times falsely "confirms" double-spend without checking balance/coupon/stock effect.

  - **Exact fix (choose clean, honest path):**
    1. **For unwired/unbacked oracles now (`status-diff`, `time-delay`, `double-spend`):**
       - **Recommended minimal & honest fix:** remove `"status-diff"`, `"time-delay"`, and `"double-spend"` from `shared/constants.json` `oracle_ids` (and remove their `@register_oracle` registrations in `harness/oracles.py` or rename/keep functions unregistered as helpers? `test_constants_sync.py` asserts `ORACLES == set(constants["oracle_ids"])` — so **either** remove from both `ORACLES` registration and `constants.json` together, **or** keep registered and implement them soundly). Removing unused unbacked oracles reduces attack surface of fake passes and keeps `constants.json` 100% backed by real probes: if removing, delete `@register_oracle` decorator/registration for those 3 (move functions to plain unregistered helpers or delete unused code + their tests, update `test_loader_models`/`test_tightening` if referencing them — grep `status-diff|time-delay|double-spend` across repo including `docs/EXECUTION_PLAN.md` and update stale docs/tests). Also remove `race_burst` tool from default toolbox registration (`saaslogic.py` `@tb.tool("race_burst"...)`) or keep function unregistered — check `playbooks` don't list `race_burst` (confirmed none do) and `test_oracle_tool_fixes.py:116-117` tests for them are removed/replaced with tests for the real backed oracles. Update `constants.json` -> verify `test_constants_sync.py` passes (`ORACLES == oracle_ids` in clean subprocess; remember `test_harness.py:46` global mutation handled in `LOW-04`).
       - This is the **lowest-risk, non-breaking fix** because zero playbooks reference them and removing them eliminates an evidence-free `confirmed` oracle before it can ever be wired by an LLM/author. (`HIGH-05` budget and `constants.json` enum `MED-04` then only cover live, backed oracles.)
    2. **Alternative if you want to keep race testing for future fixed set:** implement `race_burst` soundly before registering `double-spend` anywhere:
       - Use `httpx.AsyncClient(timeout=30, trust_env=False)` (or route through `ctx.client` helper with `trust_env=False`) to POST `/x/race`; validate `args["path"]` starts with `/` and passes `ctx.client._assert_in_scope`; check `resp.status_code == 200` and `isinstance(resp.json(), dict)` with expected keys before touching `bb["race"]` (on failure set `bb["race"] = None` so stale prior race result never persists!).
       - Append a **synthetic `Exchange`** (or record request/response summary) into `ctx.client.log` so `ex_index` points to a real recorded entry (construct `Exchange` from `httpc.py` with actual wire request to engine and response body summary — do not fabricate target response: record engine's burst response and include target status distribution in `detail`).
       - Oracle passes ONLY with differential business-state proof: require baseline sequential control (`count=1` or sequential N) vs concurrent burst state delta (e.g. pre/post balance or applied coupon count from target response/state endpoint, parsed deterministically — not bare 2xx count on arbitrary endpoint!). Store `location` (`Location(endpoint=f"{method} {path}")`) and valid `ev_index`. Until that state-based proof exists, `double-spend` should stay detection-only `inconclusive` (`potential`), never `pass` on 2xx counts.

- **Flow-preservation guardrail:**
  - If you remove the 3 unbacked oracle IDs, do it in `constants.json`, `harness/oracles.py` (`ORACLES`), and any tests/docs referencing them in one atomic commit so `test_constants_sync.py` and `test_loader_models.py` stay green.
  - Do NOT remove the 6 backed detection-only `potential` oracles (`baas-exposure`, `nhi-token`, `tool-desc-injection`, `dangling-claim`, `version-match`, `manifest-confusion`) — they are referenced by real playbooks and work via `HIGH-01` fixes.
  - Keep `forged-token-accept`, `introspection-dump`, `reflection`, `file-marker`, `multi-session-diff`, `tenant-leak`, `auth-success`, `error-signature`, `marker-exfil`, `canary-echo` oracle IDs unchanged (playbooks reference them).

- **Verify:**
  - Offline tests:
    - JWT: HTTP 200 forged response body `{"error":"invalid token"}` while baseline 401 -> NOT `pass` (`body_is_error` true -> oracle `fail`); forged response with real protected basket/user data matching legit token response + baseline 401 -> `pass` -> `confirmed` with real exchange evidence.
    - GraphQL: HTTP 400 with `data.__schema` partial + `errors` -> no `pass`; HTTP 200 `types: [one]` with no fields -> no `pass` (at most located+evidenced `inconclusive` if partially exposed, else `fail`); full `types` + fields with no `errors` -> `pass` -> `confirmed`.
    - WebExploit sequence: attempt 1 XSS/sqli pass -> attempt 2 blocked 403 -> oracle still `pass` on attempt 1 with `evidence_index` of attempt 1 (best-so-far/probe list works).
    - SupplyChain: `@vitejs/plugin-react` / `@testing-library/react` not flagged as confusion candidates; `"*"` dep version not in `vulnerable`; `_deps` `json.loads("null")` doesn't raise `AttributeError`.
    - If 3 unbacked oracles removed: grep confirms zero remaining code/test references except docs noting removal, `constants.json` matches `ORACLES`.

---

## HIGH-14 — Live UI never updates Hive/Swimlane/Findings on WS; `LIVE` badge lies when disconnected

- **Origin:** `[partial]` new `api.ts` `subscribeEvents` `onStatus` callback + reconnect added, `App.tsx` integration unfinished
- **Where:**
  - `frontend/src/App.tsx:31-67` (`loadReport` once in `useEffect(..., [])` `:38-49`; WS effect `:52-57` only `setEvents`)
  - `frontend/src/api.ts:19-28` (`loadReport`), `:53-67` (`loadNodeLabels` catch -> `{}`), `:79-142` (`subscribeEvents` with `onStatus`, `wsBase` URL building, reconnect)
  - `control-plane/internal/bus/bus.go:139` (`lastID := "$"` tail from now only)
  - `frontend/src/components/Header.tsx:20-23` (`live` badge), `EventTicker.tsx:14,55-58` (`renderData` ignores `d.error`), `frontend/src/theme.css:153-156` (`.tk.*` classes lack `.tk.error`)
  - `infra/demo-run.sh:30-32` (fixed in `CRIT-04` Step 3 to print URL before loop)

- **Problem & proof:**
  - `App.tsx` loads `/report` once on mount. Incoming WS messages only append to `events` for the telemetry ticker -> **Swarm Hive never lights up, Swimlane never forms chains, FindingsList never adds findings during a live run** until manual browser reload (contradicts Phase-8 demo script in `CONTEXT.md:66` "Swarm Hive lighting up -> a kill-chain forming live").
  - `subscribeEvents` accepts `onStatus` (`api.ts:82` — added in uncommitted diff) but `App.tsx:55` calls `subscribeEvents(SCAN_ID, (e) => ...)` without `onStatus`. `live` state stays `true` from initial HTTP fetch forever -> Header shows green `LIVE` and ticker says `live telemetry` while WS is disconnected and backing off up to 15s.
  - `bus.go:139` `lastID := "$"` on new room subscription -> when all WS clients disconnect and reconnect (room destroyed/recreated), events published during disconnect are **permanently missed** by ticker too.
  - `loadNodeLabels` (`api.ts:65-67`) swallows `/graph` errors to `{}` while `loadReport` still returns `live: true` -> Swimlane renders raw UUIDs as `Node` labels with `LIVE` badge and no warning.
  - `EventTicker.tsx` renders `d.tool` for probe events but ignores `d.error` (tool crash probe events look like normal probes); `.tk.error` class not defined in `theme.css` so `error` events render unstyled.

- **Exact fix:**

  **Step 1 — Frontend live refresh & honest connectivity state (`App.tsx` and `api.ts`).**
  - Keep `SCAN_ID` read from URL query; for live-refreshing without remount loops:
    - Add state `const [wsConnected, setWsConnected] = useState(false);` and `const [graphWarn, setGraphWarn] = useState<string | null>(null);`.
    - Extract report loader into a `useCallback` (`load()` calling `loadReport(SCAN_ID)` and setting `report`, `live`, `loadErr`) and call once on mount (`useEffect(() => { let closed = false; ... })` pattern preserved so unmount never sets state after close — use a `mountedRef = useRef(true)` or keep local `closed` flag per effect and call refetch inside WS effect with its own cleanup flag).
    - Debounce live refreshes (avoid refetch storm during rapid attack bursts):
      In the WS effect (`[report, live]` dependencies — note depending on `[live]` re-subscribes WS whenever `live` flips; keep WS effect depending only on `SCAN_ID` and whether live mode configured (`live` initial ok — read `api.ts` design: `subscribeEvents` no-ops when `!CP_BASE || !scanId` — use a stable boolean `isLiveConfigured` from `loadReport` result without tearing down socket on every report refresh: compute once and store in state or ref so `setReport` doesn't change effect deps!). **Important guardrail:** if WS `useEffect` lists `report` or `live` in deps and `loadReport` sets new `report` object identity, effect cleanup runs -> closes WS -> reconnects on **every finding event**! Avoid that trap:
      - Keep WS effect dependencies `[SCAN_ID]` (or `[liveConfigured]` boolean that never changes once initial load settles — set `liveConfigured` once in mount effect and don't toggle it on refresh!).
      - Inside WS `onEvent` callback: always append to `events` (`setEvents(xs => [...xs.slice(-60), e])`) for ticker; and if `e.kind === "finding" || e.kind === "status" || e.kind === "error"`: schedule a debounced refresh (`window.clearTimeout(timer); timer = window.setTimeout(refetchReport, 400)`), where `refetchReport` calls `loadReport(SCAN_ID)` and `setReport(...)` only if still mounted. Since `refetchReport` does NOT appear in `useEffect` deps (wrap in `useRef` holding latest callback so no stale closure without re-subscribing — `const refreshRef = useRef(refetch); refreshRef.current = refetch;` pattern), WS effect runs ONCE and socket stays open continuously.
      - Pass third argument `onStatus` into `subscribeEvents`:
        `subscribeEvents(SCAN_ID, handleEvent, (connected) => { setWsConnected(connected); if (connected) refreshRef.current(); })` — refreshing on `onopen` (`connected === true`) recovers report state missed while disconnected! (Also clean up `window.clearTimeout(timer)` in effect cleanup.)
    - Header/badge honesty:
      - Show three honest states in Header/ticker: when `live` (report came from backend) AND `wsConnected` -> `LIVE`; when `live` and `!wsConnected` -> `LIVE (reconnecting...)` or amber `POLLING / RECONNECTING` (and optionally run a 5s `setInterval` fallback poll of `/report` while `live && !wsConnected` so views still update when WS blocked by corporate proxy, stopping interval once WS connects).
      - Pass connectivity prop to `Header` or `EventTicker` (check `Header.tsx` props — additive optional prop `wsConnected?: boolean` with default so existing Header tests/calls compile unchanged).
    - Surface `/graph` label failure: change `loadNodeLabels` catch in `api.ts` to either rethrow or return `{ map, error }` — keep `loadNodeLabels` signature unchanged to avoid breaking callers: throw the error out of `loadNodeLabels` and in `loadReport` (`api.ts:23`) catch it separately:
      `try { rep.nodes = await loadNodeLabels(...) } catch (ge) { rep.nodes = {}; (rep as any).graph_error = ... }` — better: add optional `graphError?: string` on `LoadResult` (`api.ts:8` interface additive optional field) set by `loadReport` catch when graph labels fail; `App.tsx` shows a small amber warning banner `"Report loaded, but /graph node labels failed to load — node labels may be incomplete"` instead of silently rendering UUIDs labeled `LIVE`. (Never discard `report.findings` or flip to demo fixture on graph label failure — findings remain real and clickable via `chain.finding_id` from `HIGH-07`!)
  - `EventTicker` & CSS:
    - In `EventTicker.tsx` `renderData` for probe objects: if `d.error` truthy, render `${d.tool || "tool"}: error ${shorten(String(d.error))}` (ensure `summarizeArgs`/payload doesn't leak passwords — `CRIT` earlier redaction `SENSITIVE_ARG` already in `EventTicker`, preserve it and apply redaction to `d.error` strings too? Error strings might contain URLs/args with passwords — run `redactSensitiveText` or simple regex on `authorization`/`password` in displayed error string, or keep length cap — minimal: display `tool failed: ${type/part before ':'}` or first 80 chars with token-like hex/Bearer substrings masked).
    - Add `.tk.error` CSS rule in `frontend/src/theme.css` (crimson/red pill matching theme variables `--crimson`) so `error` events have clear styling.

  **Step 2 — Avoid dropping ticker events across WS reconnects (`control-plane/internal/bus/bus.go` + `hub.go`).**
  - Current `Subscribe(ctx, scanID)` starts `lastID := "$"` at subscription creation; when last client leaves a room, `Hub` cancels room context and subscription; new joiner creates fresh room starting at `"$"`.
  - Non-breaking approach (does not change `Subscribe` signature — use `SubscribeFrom` added in `HIGH-05` Part C!):
    - In `hub.go` room creation (`register` where `h.subscribe` called), pass `startID` tracked per scan in `Hub`: maintain `lastEventID map[string]string` on `Hub` (protected by `h.mu`), updated in `startPump` for each received Redis stream message? Note `bus.Subscribe` returns decoded `shared.Event` on channel `out` — stream ID isn't passed to `hub` (`bus.go` drops message ID when sending `shared.Event`!). So tracking last delivered stream ID per room requires `bus` support:
      - Simplest clean solution in `bus.go` `Subscribe`: instead of hardcoded `lastID := "$"` at line 139, maintain per-scan cursor map in `Bus` (`lastIDs map[string]string` with `sync.Mutex` on `Bus`) — first subscribe for scan starts at `"$"` (or configurable replay count e.g. last 100 via `XRANGE`/`XREVRANGE` — keep simple: start from last cursor on reconnect, from `"$"` on first-ever subscribe in this process); on reconnect to same scan, start `lastID` at stored `lastIDs[scanID]` (`XREAD` with `ID: lastIDs[scanID]` in Redis XREAD returns entries **strictly greater than** `lastID` — Redis `XREAD` semantics are exclusive of `ID` for non-`>` IDs? For regular `XREAD` (non-group), `ID` is the last seen ID and entries returned are **greater than** `ID` — yes, Redis XREAD non-`>` returns entries with ID greater than given ID, so storing last seen ID and resuming with it never duplicates and never misses entries!). Update `lastIDs[scanID]` inside `bus.go` `Subscribe` loop whenever delivering an entry (using its stream message `m.ID` string!). Guard map access with `mu sync.Mutex` on `Bus` (check `Bus` struct at `bus.go:29` — add `mu sync.Mutex` and `lastIDs map[string]string` initialized in `New` plus lazy init if nil for zero-value `Bus`).
      - Also cap `lastIDs` map growth (`delete` when bus closes; per active scan one entry — bounded by number of scans per process lifetime, or clean up after TTL; small footprint). Add test in `bus_test.go` with fake RESP Redis: subscribe, receive ID `1-0`, cancel; resubscribe -> second `XREAD` starts with `lastID = "1-0"` and entry `2-0` delivered, `1-0` not re-delivered and entries during disconnect not lost (fake RESP script sends `2-0` after resubscribe).

- **Flow-preservation guardrail:**
  - Do not touch demo mode behavior (`DEMO` badge + fixture when `?scan` absent or `VITE_CP_BASE` unset — explicitly labeled `DEMO` is intentional design from commit `0954242`). All new live refresh behavior only runs when `live === true`.
  - Preserve `selectedId` / open X-Ray drawer across report refreshes: check how `App.tsx` stores selected finding (`selectedId` or `Finding` object — audit noted `App.tsx` stores selection: if it stores `selectedFinding` object, store `selectedId` instead or derive `selectedFinding = report.findings.find(f => f.id === selectedId)` so refreshed report updates open drawer with fresh data without closing it!). Read `App.tsx` lines 1-37 and 69-111 to apply exact matching edit.
  - Keep `subscribeEvents` return closer function and `onStatus` optional param — existing callers/tests unchanged.

- **Verify:**
  - Frontend component/unit verification (add vitest or run `tsc` + manual verification — project currently has no frontend test runner; verify with `npx tsc --noEmit`, `npm run build`, plus live manual E2E):
    - Live E2E (Docker running, no LLM keys needed): open `http://localhost:3001/?scan=<id>` **before** running `demo-run.sh`. Watch Swarm Hive cells flip DORMANT -> ARMED/PWNED, chains appear in Swimlane, and FindingsList populate **without touching browser refresh**. Close Wi-Fi/disable network briefly or restart `control-plane`? (Restarting CP drops WS -> frontend shows `RECONNECTING…` -> reconnects -> catches up report state on `onopen`.) Verify `LIVE` badge never says `LIVE` while socket down (shows reconnecting state).
  - Go `bus_test.go`: reconnect cursor resume test described above with fake RESP server.

---

# MEDIUM ISSUES

## MED-01 — LLM routing, fallback, and environment propagation drift

- **Origin:** `[pre]` + `[new]` (`cheap_model` orphaned by uncommitted fallback change)
- **Where:**
  - `agents/src/config.py:13-14` (`load_dotenv` `override=True` on `agents/.env`), `:31-37` (`cheap_model`/`capable_model`/fallback models), `:40-58` (`gateway_key`, `configured_gateways`, `has_llm`), `:66-101` (`load_config`, `_default_cheap`/`_default_capable` — `host.startswith("http")` at `:68`)
  - `agents/src/routing.py:5,35-43` (`GATEWAYS`, `ollama` base URL `localhost:11434`), `:46-62` (`ROLE_DEFAULTS` — comments explicitly warn some model ids are placeholders), `:103-121` (`resolve` — gateway override keeps old model id)
  - `agents/src/llm.py:236-259` (`make_client` — fallback only checks `cfg.anthropic_key`/`cfg.openai_key`)
  - `agents/src/run_scan.py:59-60` (`auto` uses `cfg.has_llm`), `:97-102` (fallback `mode` never persisted to DB/report)
  - `infra/docker-compose.yml:96-110` (`agents.environment` omits `GEMINI_API_KEY`, all `RTS_*`, `ANTHROPIC_FALLBACK_MODEL`/`OPENAI_FALLBACK_MODEL`, `RTS_LLM_*` — passes dead `LLM_CHEAP_MODEL`/`LLM_CAPABLE_MODEL` at `:101-102`)
  - `.env.example:6-7` (advertises `LLM_CHEAP_MODEL`/`LLM_CAPABLE_MODEL` as working), `BUILD.md:94-95`, `docs/RUNBOOK.md:179-181`
  - Local untracked `.env`: missing `SCOPE_PROXY_URL`, `SCOPE_ALLOWLIST=localhost,127.0.0.1`

- **Problem & concrete failure scenarios (verified offline with controlled env):**
  - **Single `ANTHROPIC_API_KEY` (current local `.env`):** `cfg.has_llm=True` -> `run_scan --mode auto` selects `agent`; every role's default gateway is OpenRouter or Groq (no keys) -> all roles fall back to `_AnthropicClient(cfg.anthropic_fallback_model)` = `"claude-haiku-5-5"` (`config.py:82`). If that model slug isn't enabled on the account -> HTTP 404 `LLMError` -> silent fallback to `direct` (after `HIGH-02` fixes non-`LLMError` envelope crashes). `ANTHROPIC_FALLBACK_MODEL` is the knob to change it, but it is undocumented in `.env.example` and not passed in compose.
  - **Dead knobs:** `LLM_CHEAP_MODEL` / `LLM_CAPABLE_MODEL` populate `cheap_model`/`capable_model` (`config.py:80-81`) which `make_client` never reads (`llm.py:252-255` uses `anthropic_fallback_model`/`openai_fallback_model`), and `"cheap"`/`"capable"` tier aliases in `routing.py:76` map to Groq/OpenRouter `exploit_fast`/`exploit_deep` rather than `cfg.cheap_model` — setting `LLM_CHEAP_MODEL` does **nothing**.
  - **Single gateway keys silently yield 0% LLM on several squads:**
    - Only `OPENROUTER_API_KEY` set (recommended in `RUNBOOK.md:179`!): `exploit_fast` (`groq`) unusable -> WebExploit & AIGauntlet run `direct` even with `--mode agent`.
    - Only `GEMINI_API_KEY`/`GOOGLE_API_KEY` or `DEEPINFRA_API_KEY` set: `cfg.has_llm=True` (`config.py:53`), `auto` selects `agent`, **every** role raises `LLMUnavailable` (`google`/`deepinfra` have no `ROLE_DEFAULTS` entries and fallback ignores them) -> 100% `direct`.
    - Only `GROQ_API_KEY`: only `exploit_fast` uses LLM; `exploit_deep`, `router`, `code_audit` all `direct`.
  - **Ollama mismatch:** `make_client` works for `RTS_<ROLE>_GATEWAY=ollama` (`gateway_key("ollama")="ollama"` -> `resolve().usable` True), but `"ollama"` omitted from `configured_gateways` (`config.py:53`) -> `has_llm=False` -> `auto` forces `direct`. Inside containers `GATEWAYS["ollama"]` base URL `http://localhost:11434/v1` points at container itself.
  - **Gateway override mismatch:** `RTS_EXPLOIT_DEEP_GATEWAY=anthropic` without `RTS_EXPLOIT_DEEP_MODEL` sends `deepseek/deepseek-...` verbatim to native Anthropic (`routing.py:109-110`) -> 404 -> silent direct fallback. `RTS_<ROLE>_MODEL=anthropic/claude-...` sends `anthropic/` prefix verbatim to native Anthropic -> 404. Conversely Groq model `openai/gpt-oss-20b` needs its `openai/` prefix on Groq — blind prefix stripping would break Groq.
  - **Env precedence & container propagation:** `config.py:14` `load_dotenv(.../agents/.env, override=True)` lets a service-local `.env` file override real container environment variables. `config.py:68` `host.startswith("http")` misclassifies hostnames starting with `"http"` (`httpbin.local`) as full URLs. Compose filters out `GEMINI_API_KEY` (`config.py:79` accepts it, compose passes only `GOOGLE_API_KEY`), `RTS_<ROLE>_GATEWAY`/`MODEL`, `ANTHROPIC_FALLBACK_MODEL`/`OPENAI_FALLBACK_MODEL`, `RTS_LLM_*`, `RTS_CANARY_*` (`HIGH-06` adds canary vars) -> setting them in root `.env` has **no effect** on compose `agents` container (image has no `.env` inside — `agents/Dockerfile:4-5`).
  - **Silent mode degradation invisible in report:** explicit `--mode agent` or `auto` falling back to `direct` only prints stdout; DB/report/UI look identical to real LLM-driven runs.

- **Exact fix:**

  1. **Per-gateway model tables & override consistency (`routing.py`):**
     - Add `GATEWAY_DEFAULT_MODEL: dict[str, str]` with one sensible tool-capable model per gateway (configurable via env so user always overrides IDs valid on their account):
       `{"openrouter": "openai/gpt-oss-20b", "groq": "openai/gpt-oss-20b", "deepinfra": ..., "google": "gemini-2.5-flash" (env override), "ollama": "qwen2.5-coder:7b", "openai": "gpt-4o-mini", "anthropic": "claude-haiku-4-5" (or explicit env override — tell user verify exact Anthropic model ID on their account before running)}` — read each default from an env override (`ROUTING_<GW>_DEFAULT_MODEL` or fallback envs below) so no hardcoded slug can brick accounts.
     - In `resolve(role, cfg)` (`:103-121`): compute `gw_name = env gateway or gw_default`; if `RTS_<ROLE>_MODEL` set use it; **else if `gw_name != gw_default`** use `GATEWAY_DEFAULT_MODEL.get(gw_name, model_default)` (never send old gateway's model slug to new gateway); else `model_default`.
     - Prefix normalization per gateway (gateway-specific, never blind):
       - `if gateway == "anthropic" and model.startswith("anthropic/"): model = model[len("anthropic/"):]`
       - `if gateway == "openai" and model.startswith("openai/"): model = model[len("openai/"):]` (native OpenAI SDK expects bare `gpt-...`; OpenRouter/Groq/DeepInfra keep `author/model` slugs untouched — Groq needs `openai/gpt-oss-20b`).
  2. **Fallback chain covers configured OpenAI-compatible gateways + Anthropic/OpenAI (`llm.py` `make_client` `:249-258`):**
     - Keep `resolve(role, cfg)` primary path unchanged (`if rm.usable: ...`).
     - When role gateway key missing, build fallback list **skipping gateways without keys** and using a known-good model **for that fallback gateway** (never another gateway's model string!):
       - Anthropic (`cfg.anthropic_key`): model = `cfg.anthropic_fallback_model` (env `ANTHROPIC_FALLBACK_MODEL`), `_AnthropicClient`.
       - OpenAI (`cfg.openai_key`): model = `cfg.openai_fallback_model` (env `OPENAI_FALLBACK_MODEL`), `_OpenAIClient`.
       - OpenRouter (`cfg.openrouter_key`): model = env `OPENROUTER_FALLBACK_MODEL` or `GATEWAY_DEFAULT_MODEL["openrouter"]` — use for `exploit_fast` roles too when Groq key missing!
       - Groq (`cfg.groq_key`): model = env `GROQ_FALLBACK_MODEL` or `"openai/gpt-oss-20b"`.
       - Google OpenAI-compatible (`cfg.google_key`): model = env `GOOGLE_FALLBACK_MODEL` or configured Google fallback model slug — `GATEWAYS["google"].base_url` via `_OpenAIClient(..., base_url=...)` (check `google` OpenAI endpoint accepts tools — Google's OpenAI compatibility supports function calling; note verify model ID with account).
     - Order preference by role: keep fallback deterministic and sensible (`exploit_fast` prefers Groq -> OpenRouter -> Anthropic -> OpenAI; others prefer OpenRouter -> Anthropic -> OpenAI -> Groq/Google). Every entry uses that gateway's own model env var. Only raise `LLMUnavailable` when **none** of these providers has a usable key/config.
     - Remove or clearly deprecate `LLM_CHEAP_MODEL`/`LLM_CAPABLE_MODEL`: keep `Config` dataclass fields (so tests constructing `Config` still work — check `test_routing.py` `Config(...)` kwargs) but:
       - In `.env.example`, replace lines 6-7 with `ANTHROPIC_FALLBACK_MODEL=` and `OPENAI_FALLBACK_MODEL=` (and optional `OPENROUTER_FALLBACK_MODEL=`) + comment explaining per-role `RTS_<ROLE>_MODEL` overrides. Remove `LLM_CHEAP_MODEL`/`LLM_CAPABLE_MODEL` lines from `docker-compose.yml:101-102` and replace with `ANTHROPIC_FALLBACK_MODEL`/`OPENAI_FALLBACK_MODEL` passthrough. Update `BUILD.md:94-95` text to match. (Optionally wire `LLM_CHEAP_MODEL` as fallback value only when `openai_fallback_model`/`anthropic_fallback_model` env not set and provider matches — cleaner to deprecate and point users to explicit provider fallback vars.)
  3. **`has_llm` / `auto` consistency and Ollama (`config.py` + `routing.py`):**
     - `routing.py:40`: allow `OLLAMA_BASE_URL` env override for Ollama base URL: in `GATEWAYS` default keep `"http://localhost:11434/v1"`, and in `resolve` when `gw.name == "ollama"` use `os.getenv("OLLAMA_BASE_URL", "").strip() or gw.base_url` (in compose document `OLLAMA_BASE_URL=http://host.docker.internal:11434/v1` for Docker Desktop host Ollama, or service DNS for containerized Ollama).
     - `config.py` `has_llm`: compute based on **role usability or fallback usability**, not mere gateway key presence:
       `return any(resolve(r, self).usable for r in ROLE_DEFAULTS) or bool(self.anthropic_key or self.openai_key)` (lazy import `from .routing import resolve, ROLE_DEFAULTS` inside property to avoid circular import — `routing.py` imports `Config` only under `TYPE_CHECKING` so safe). Because `resolve` for an ollama-configured role returns `usable=True` (`gateway_key` returns `"ollama"`), `auto` now correctly chooses `agent` for Ollama, and no longer falsely picks `agent` when only an unroutable/unfallbackable key is set (with Part 2 gateway fallbacks, all listed gateway keys become usable for some fallback -> `has_llm` and `make_client` agree!). Add an offline consistency test iterating key combinations asserting: `cfg.has_llm is True` iff `make_client(role, cfg)` succeeds for at least the primary roles.
     - Per-squad precision (optional improvement on top): in `run_scan` `auto` mode, choose agent per playbook based on `resolve(role_for_squad(pb.squad), cfg).usable or fallback available` — global `has_llm` already safe once fallbacks align; per-squad avoids running `exploit_fast` without any gateway when only irrelevant keys set.
  4. **`config.py` env loading precedence and URL check:**
     - `config.py:14`: `load_dotenv(Path(__file__).resolve().parents[1] / ".env", override=False)` — never override real environment variables from an `.env` file. (Load `agents/.env` first then root `.env`? Standard: real process env > local `.env` > root `.env`; with `override=False` on both, first loaded wins — load `agents/.env` first with `override=False`, then root `.env` with `override=False` so service-specific `.env` fills unset vars before root defaults.)
     - `config.py:68`: use `host = host.strip(); target = host if "://" in host else f"http://{host}"` (fixes hostnames starting with `"http"`).
  5. **Compose env passthrough (`infra/docker-compose.yml` `agents.environment`):**
     - Cleanest non-repetitive approach: add `env_file: - ../.env` on `agents` (passes all LLM keys/`RTS_*`/fallback vars from root `.env` into container environment), **and keep explicit `environment:` overrides below it** so container-internal addresses always win over host `.env` values:
       - `POSTGRES_URL` (in-network `postgres:5432` DSN with credentials)
       - `REDIS_URL` (in-network `redis:6379` with password)
       - `SCOPE_PROXY_URL: http://exploit-engine:8081`
       - `DEMO_TARGET_HOST: ${COMPOSE_DEMO_TARGET_HOST:-juice-shop:3000}` (`CRIT-04`)
       - `RTS_PLAYBOOKS_DIR: /app/playbooks`
       - `RTS_CANARY_HOST: agents`, `RTS_CANARY_BIND: "0.0.0.0"` (`HIGH-06`)
     - Important interaction with `config.py` `load_dotenv(override=False)`: with `override=False`, compose container environment variables (already set) are **never** overwritten by `load_dotenv` — good! `env_file` values become real container env vars so `config.py` reads them via `os.getenv`. Keep explicit `GOOGLE_API_KEY`/`GEMINI_API_KEY` both available (`GEMINI_API_KEY` now passed via `env_file` or explicit `GEMINI_API_KEY: ${GEMINI_API_KEY:-}`).
     - Caution: `env_file: - ../.env` also imports host `POSTGRES_URL=...localhost:5433...` into container env, which `environment:` block **overrides** (Compose `environment` overrides `env_file` — verify with `docker compose config` offline!). Also imports `SCOPE_ALLOWLIST` from root `.env` into `agents` container — `agents` Python doesn't read `SCOPE_ALLOWLIST` (only Go proxy reads it; `exploit-engine` service has no `env_file` so unaffected). Verify via `docker compose config` that `POSTGRES_URL`/`REDIS_URL`/`SCOPE_PROXY_URL`/`DEMO_TARGET_HOST` on `agents` are the internal values, and add `OLLAMA_BASE_URL` documented in `.env.example`.
  6. **Honest mode reporting when LLM falls back to direct:**
     - In `run_scan.py:95-102`: record `requested_mode` and `actual_mode = result.mode` and fallback reason (`str(e)` truncated). Include `mode` (`result.mode`) and fallback note in `playbook_runs.mode` / `detail` (`HIGH-09` `playbook_runs` table already has `mode` and `detail` columns — pass `mode=result.mode`, append fallback reason to `detail`!) and in a `status` event `{"phase": "mode_resolved", "playbook_id": pb.id, "mode": result.mode, "requested_mode": requested_mode, "fallback_reason": reason_or_none}` -> emitted over WS to console (`EventTicker` shows it) without changing `Finding` schema (never add non-contract fields to `Finding`!). Also include in HTML summary via `console_summary` or status print (already printed).

- **Flow-preservation guardrail:**
  - Keep `Config` dataclass existing fields (tests construct `Config(...)` — grep `Config(` in `agents/tests` before removing any field; adding new fields to `Config` must have defaults at end or update all `Config(...)` literal constructors in tests). Check `test_routing.py` `Config` construction — if tests instantiate `Config` with all positional/keyword fields without defaults, adding `openrouter_fallback_model` fields with defaults at the end of `@dataclass(frozen=True)` keeps them working.
  - Do NOT add litellm or routing YAML config loaders — project intentionally uses native SDKs + Python `ROLE_DEFAULTS` dict + env vars (`routing.py` docstring).
  - Default `--mode direct` path and `run_scan --mode direct` must never import or require LLM keys (`llm.py` lazy imports `openai`/`anthropic` inside `__init__` — keep lazy imports so direct mode works even if SDK packages absent).

- **Verify:**
  - Offline env-matrix tests (blank all keys, then set one combination at a time via monkeypatch):
    - Only `OPENROUTER_API_KEY`: all roles produce clients (`WebExploit`/`exploit_fast` falls back to OpenRouter model, not `groq` slug on wrong URL).
    - Only `ANTHROPIC_API_KEY`: fallback `_AnthropicClient` uses `ANTHROPIC_FALLBACK_MODEL` override when set; `LLM_CHEAP_MODEL` documented behavior clear.
    - Only `GEMINI_API_KEY`/`GOOGLE_API_KEY`: `has_llm` true AND `make_client` succeeds via Google OpenAI-compatible client (or fallback chain) — no silent 100% direct on `auto`.
    - Only `RTS_EXPLOIT_DEEP_GATEWAY=ollama`: `resolve().usable` True, `has_llm` True -> `auto` picks agent; `OLLAMA_BASE_URL` override used in `base_url`.
    - `RTS_EXPLOIT_DEEP_GATEWAY=anthropic` without `MODEL` -> model is Anthropic default for gateway (not `deepseek/...`); `RTS_<ROLE>_MODEL="anthropic/claude-x"` strips `anthropic/` on Anthropic while Groq `openai/gpt-oss-20b` keeps `openai/`.
  - `docker compose -f infra/docker-compose.yml --env-file .env --profile apps config` verifies `agents` gets internal `POSTGRES_URL`/`REDIS_URL`/`DEMO_TARGET_HOST` and user's `RTS_<ROLE>_MODEL` / `GEMINI_API_KEY`.

---

## MED-02 — `llm.py` formatting, docstrings, and env-binding polish

- **Origin:** `[pre]`
- **Where:** `agents/src/llm.py:8-11` (docstring), `:27` (`Tier` alias), `:46-49` (import-time `_TIMEOUT_S`/`_MAX_RETRIES`/`_MAX_TOKENS` — already covered in `HIGH-02` Step 1), `:103,170` (default arg `max_tokens: int = _MAX_TOKENS` bound at import time), `:204` (`model_dump` — covered in `HIGH-02` Step 4), `:220` (`refusal` — covered in `HIGH-02` Step 4).

- **Exact fix (complement `HIGH-02` without conflicting):**
  1. `HIGH-02` Step 1 + Step 4 already handle env numeric clamping, `annotations`/`refusal` exclusion, `content` field presence, and `msg.refusal` surfacing into `text`. Apply those — do not duplicate different logic.
  2. Remove import-time default binding trap: change `__init__(..., max_tokens: Optional[int] = None, ...)` in both `_AnthropicClient` and `_OpenAIClient` to `self._max_tokens = max_tokens if max_tokens is not None else _env_int("RTS_LLM_MAX_TOKENS", 4096, 1, 64000)` (and `self._timeout`/`self._max_retries` read in `__init__` passed to SDK client constructor) so setting `RTS_LLM_*` env vars at runtime/test monkeypatch time takes effect on newly constructed clients. Keep module constants only as defaults if tests import them (`_MAX_TOKENS` keep defined at module level for import compatibility).
  3. Fix `llm.py:8-11` module docstring: `start(system, tools)` returns `None` and makes no network call (stores system/tools/messages); first LLM call happens on `send_user(...)`. Update docstring to show accurate usage.
  4. Remove unused `Tier` alias at `llm.py:27` only after grepping `from .llm import`/`Tier` across repo (`grep -rn "\bTier\b" agents`) — if nothing imports it, remove; if anything imports it, keep (harmless).

- **Flow-preservation guardrail:** keep `start` returning `None` (harness `core.py` ignores return value of `llm.start` — tests FakeLLM may also return `None`; do not change `start` semantics or make `start` itself call the API, which would break message flow!).

---

## MED-03 — Loader cache staleness, unvalidated `Playbook` tools/fields, dead confidence fields, trigger matcher

- **Origin:** `[new]` loader caching/model strictness additions + `[pre]` unvalidated remaining fields
- **Where:**
  - `agents/src/harness/loader.py:19,22-27,46-64` (`_CACHE`, `load_playbooks`, `clear_cache`)
  - `agents/src/harness/__init__.py:16,25` (`__all__` exports — `clear_cache` not exported)
  - `agents/src/harness/models.py:9-11,15-17,51,54,58-59,73-79` (`Playbook` fields and comments)
  - `agents/src/run_scan.py:37-54` (`_surface_matches`), `agents/src/harness/core.py:109,129` (`self.toolbox.get`/`specs` `KeyError` on typo'd tool)

- **Problem & proof:**
  - `_CACHE` in `loader.py` keys only by resolved directory path — caches `{}` when directory doesn't exist yet (`:49-50`) and never invalidates on file edits/additions. In a long-lived worker process (Appendix C!), fixing a broken YAML or adding a playbook on disk is invisible forever. `clear_cache` exists in `loader.py` but not exported in `harness/__init__.py`.
  - Per-file bad YAML prints `WARN` and skips silently — callers get fewer playbooks (or `{}` for wrong `RTS_PLAYBOOKS_DIR`) with no exception until `get_playbook` raises `KeyError` much later.
  - `models.py:9-11` comment claims `extra="forbid"` prevents `direct_sequence=[]` 0-step runs — **false**: `direct_sequence: list[Step] = Field(default_factory=list)` (`:54`) defaults to `[]` when omitted AND accepts explicit `[]`. Verified all 18 real playbooks have non-empty `direct_sequence` and non-empty `tools`, and no `agents/tests` uses `direct_sequence=[]` (grep `"direct_sequence"` in `agents/tests` also for dict-style `"direct_sequence": []` before enforcing).
  - `pb.tools` and `direct_sequence[*].tool` names are **not validated at load**: a typo causes uncaught `KeyError` at `core.py:109` (`_run_direct`, before verify) or `core.py:129` `self.toolbox.specs(pb.tools)` (`_run_agent`, before fallback try block -> outer `run_scan` except fails scan).
  - `confidence_rule` (`:58`) and `default_confidence: str` (`:59`) are loaded but `confidence_for` ignores them; `default_confidence` accepts arbitrary strings like `"banana"`. (`SurfaceMatch.trigger: str` accepts `""`.)
  - `_surface_matches` (`run_scan.py:37-54`) has no branches for triggers `"graphql"` and `"client_bundle"` (used by `graphql-introspection`, `baas-keyleak`, `nhi-pivot` per playbook YAMLs) -> always returns `False` for them (non-fatal today — candidate list is hint only — but logs wrong `0 candidate(s)` counts). Uses `"ai" in low` matching `"domain"`/`"chain"` substrings.

- **Exact fix:**
  1. `loader.py`:
     - Key `_CACHE` by `(str(resolved_dir), signature)` where `signature` is a tuple of `(filename, stat().st_mtime_ns, stat().st_size)` for sorted `*.yaml` files (or include directory `st_mtime_ns` + per-file `(name, mtime_ns, size)` — if directory missing, return `{}` **without** caching). Computing stat over 18 files is microseconds — cheap and accurate.
     - Only cache **complete successful loads** (or include error list in cached entry — simplest: cache `(playbooks, errors)` tuple keyed by signature and return cached tuple; `load_playbooks()` keeps returning just the `dict` so callers unchanged; add optional `return_errors: bool = False` keyword param returning `(dict, errors_list)` when True — backward compatible!).
     - Use `logging.getLogger(__name__).warning(...)` instead of `print` for skipped bad YAMLs (or keep `print` AND log so tests capturing stdout still see messages — keep existing print format to not break any test asserting `WARN` output, add `logger.warning` too).
     - Export `clear_cache` in `agents/src/harness/__init__.py` imports and `__all__` if `__all__` exists (read `harness/__init__.py` to match style).
  2. `models.py`:
     - `direct_sequence: list[Step] = Field(min_length=1)` (or keep `Field(default_factory=...)` removed so field required — prefer `Field(min_length=1)` with **no** default so omitting `direct_sequence` fails validation loudly instead of 0-step run; verified all 18 YAMLs have it. Run tests to catch any test constructing `Playbook` via dict without `direct_sequence` and update that test to include a 1-step list).
     - `default_confidence: Literal["confirmed", "potential"] = "confirmed"` (`from typing import Literal` import). All 18 real YAMLs have `confirmed` or `potential` (verified via grep).
     - Add `field_validator("trigger")` on `SurfaceMatch` ensuring `isinstance(v, str) and v.strip()` non-empty; keep free string so new custom triggers don't break, optionally expose known trigger list constant for reference.
     - Update `models.py:9-11` comment so it accurately says `extra="forbid"` rejects mistyped keys and `direct_sequence` is required non-empty.
     - Keep `confidence_rule` optional metadata (do not use free-text prose to drive confidence!) — `confidence_for` stays deterministic (`pass`->`confirmed`, `inconclusive`->`potential`, `fail`->`None`); add comment explaining `default_confidence` documents intended max classification while oracle verdict decides (`confidence_for` never promotes `inconclusive` to `confirmed` even on `default_confidence: confirmed` YAMLs — **important**: verify `confidence_for` never starts returning `default_confidence` on `inconclusive` — `default_confidence` on `subdomain-takeover` etc. is `potential`, on 12 exploit YAMLs it's `confirmed` while `confidence_rule` says `inconclusive -> potential`; keep `confidence_for` hardcoded oracle-driven mapping so `potential` playbooks never false-confirm!). Better yet: document on `default_confidence` field via `Field(default="confirmed", description=...)` or validate consistency optional — leave `confidence_for` unchanged.
  3. Tool-name validation with clear errors before running (avoid import cycles):
     - In `GenericHarness.__init__` or `run` start (`core.py`): validate `pb.direct_sequence` step tools against `self.toolbox`:
       - In `run` (before dispatching mode): collect `names = {t.name for t in ...}` via `self.toolbox.get(name)` in try/except `KeyError` -> raise `ValueError(f"playbook {pb.id} references unknown tool {step.tool!r}")` with clear message.
       - Also validate `pb.tools` names (`self.toolbox.specs(pb.tools)` raises KeyError -> catch and raise `ValueError(f"playbook {pb.id} lists unknown tool in tools: ...")`) at start of `_run_agent` (`core.py:129` wrap in try/except KeyError -> raise `ValueError` — note `run_scan.py:97` catches `(LLMUnavailable, LLMError)`, `ValueError` goes to outer `except` returning exit `2` and marking error cleanly — or validate in `loader.load_playbook` with lazy `build_default_toolbox()` import to fail at load time before scan row created. Best: validate in `loader.py` `load_playbooks` after building `Playbook` using lazy import `from ..squads import build_default_toolbox` cached toolbox once per loader call: check every `t in pb.tools` and `s.tool` in `toolbox` names -> on unknown tool raise/record load error with clear file name — catches author typos before any scan runs! Add unit test loading temp YAML with typo tool -> fails load).
  4. `run_scan.py` `_surface_matches` (`:37-54`):
     - Add branches matching `pipeline.classify` tags: `trigger == "graphql"` -> `surf.kind`/tags/value contains `"graphql"`; `trigger == "client_bundle"` -> `.js`/`.mjs` suffix or `"client_bundle"` in tags/`trigger`; `trigger == "ai_endpoint"` -> segment check (`"/ai"` path segment or `"/chat"`/`"/complete"`/`"/llm"`/`"/assistant"`), never bare `"ai" in low` (so `/domain` and `/chain` don't match!). Check what `Surface` objects `_surface_matches` receives (`s` from `recon.run_recon` — slice `recon.py` `Surface` objects — read `run_scan.py:37-54` and `recon.py` to match actual fields `s.tags`/`s.kind`/`s.value` before editing).

- **Flow-preservation guardrail:**
  - `load_playbooks()` default return type stays `dict[str, Playbook]` (only returns tuple when caller explicitly passes `return_errors=True`).
  - Keep `confidence_for` mapping `pass`/`inconclusive`/`fail` unchanged — never use `default_confidence` to upgrade `inconclusive` to `confirmed`.
  - Cache signature invalidation keeps `test_loader_models.py` tmp_path tests fast and passing (writing new YAML into same tmp dir changes mtime_ns/size -> fresh load automatically).

- **Verify:**
  - Test: load dir -> add/fix a YAML file in tmp_path -> call `load_playbooks()` again without `clear_cache()` -> reflects change immediately.
  - Test: `Playbook` missing `direct_sequence` or `direct_sequence=[]` -> `ValidationError`; `default_confidence="banana"` -> `ValidationError`; typo tool name in YAML -> `load_playbooks` skips with clear error naming the bad tool.

---

## MED-04 — Contract strictness gaps: `oracle` free string, `Event.data`, `extra="allow"` round-trips, Go read/event checks

- **Origin:** `[pre]` + `[partial]` (`constants.json` `oracle_ids` replaced, `test_constants_sync.py` narrow; `_FORBID` added to 5 models)
- **Where:**
  - `shared/finding.schema.json:50` (`oracle_result.oracle` `{"type": "string"}` — no `enum`), `:55`, `required` list (`location`, `evidence`)
  - `shared/py/rts_contracts/__init__.py:101-190` (`Location`, `OracleResult` `:109`, `Evidence`, `Finding` `:129-132` `location`/`evidence` `default_factory`, `Surface`, `Event` `:182` `data: Any = None`)
  - `shared/contracts.go:33-55` (hardcoded constants vs `ConstantsJSON` `:24`), `:75` (`OracleResult.Oracle`), `:116-119` (`Finding.Validate()` checks only non-empty oracle string)
  - `shared/contracts_test.go:38` and `agents/tests/test_contracts.py:39` — still use removed ID `"forged_token_accept"`!
  - `control-plane/internal/bus/bus.go:187-201` (`Subscribe` unmarshals `m.Values["event"]` with no validation — `event="null"` yields zero `Event`)
  - `control-plane/internal/store/store.go:173-180` (`Evidence` unmarshal failure zeros entire struct; `LoadGraph` edges `attrs` — covered in `HIGH-08` Part D)
  - `agents/tests/test_constants_sync.py:18-31` (subprocess has no `timeout=`)

- **Problem & proof (verified offline):**
  - `Finding(confidence="confirmed", oracle_result={"oracle": "totally-fake-oracle", "verdict": "pass"}, ...)` passes **Pydantic, `jsonschema` against `finding.schema.json`, Go `Finding.Validate()`, and Postgres `CHECK`**. Canonical test files themselves use `"forged_token_accept"` (underscore — no longer in `constants.json` or `ORACLES`), and both pass.
  - `Event` without `data` (or `data=123`, `data=[...]`, `data=None`) validates in Pydantic (`data: Any = None`) and `model_dump_json()` emits `data: null` which **fails `event.schema.json`** (`required: [..., "data"]`, `type: ["object","string"]`).
  - `Evidence`, `OracleResult`, `Surface` have `additionalProperties: true` in JSON Schemas but Pydantic default `extra="ignore"` -> extra keys (`evidence_ref`, `details`, `curl`, `method` on Surface) silently dropped on `model_validate(...).model_dump()` round-trip.
  - `Finding.location` and `Finding.evidence` have `default_factory` in Pydantic while `finding.schema.json` lists them in `required` (input validation accepts missing fields schema rejects — serialized output includes them).
  - Go `bus.go` `json.Unmarshal("null", &ev)` into struct is a no-op in Go -> `ev` is zero value (`ts:""`, `kind:""`) -> hub broadcasts `{"ts":"","actor":"","kind":"","data":null}` to browsers (`EventTicker` `e.kind` renders blank pill) and budget meters it.
  - `store.go:177-180` one wrong-typed field inside `evidence` JSONB causes `f.Evidence` to be **entirely zeroed** (`{}`), losing valid `snippet`/`notes`.

- **Exact fix:**

  **Step 1 — Enforce `oracle` against `constants.json` `oracle_ids` (after `HIGH-13` 3 unbacked oracle cleanup if applied — `constants.json` is source of truth, derive list dynamically, never hardcode count).**
  - JSON Schema (`shared/finding.schema.json`): add `"enum": [...]` to `oracle_result.properties.oracle` listing current `constants.json["oracle_ids"]`. Keep synced by extending `agents/tests/test_constants_sync.py` (or a new Go/Python test) to assert `set(schema_enum) == set(constants()["oracle_ids"])`. (Note JSON Schema static file lists strings explicitly — update it whenever `constants.json` oracle_ids changes.)
  - Python (`rts_contracts/__init__.py`):
    - Add `field_validator("oracle")` on `OracleResult`:
      ```python
      @field_validator("oracle")
      @classmethod
      def _known_oracle(cls, v: str) -> str:
          if not isinstance(v, str) or v not in constants()["oracle_ids"]:
              raise ValueError(f"unknown oracle id {v!r} (expected one of {sorted(constants()['oracle_ids'])})")
          return v
      ```
      Note `constants()` cached helper in `rts_contracts` already exists (`rts_contracts` uses `constants()` for `job_stream` — confirm helper name at top of file).
    - Because this validates at `OracleResult` construction, unit tests constructing `OracleResult(oracle="o")` / `"x"` / `"test-oracle"` / `"fake"` will fail — **update all test fixtures to real oracle IDs**:
      - Run `Select-String -Path agents/tests,scanner/tests -Pattern "OracleResult\(|\"oracle\":"` to list every literal oracle string in tests; replace fake ones with a real ID matching the test's intent (e.g. `"auth-success"`, `"multi-session-diff"`, `"reflection"`, `"file-marker"`).
      - Update `agents/tests/test_contracts.py:39` `"forged_token_accept"` -> `"forged-token-accept"`.
      - For `test_harness.py:46` custom `@register_oracle("test-oracle")` — see `LOW-04`: instead of registering a non-canonical oracle ID that now violates schema, either (a) allow test-only registration via a test `monkeypatch.setitem(ORACLES, ...)` AND pass a canonical `OracleResult.oracle` value (e.g. oracle function returns `OracleResult(oracle="reflection", ...)` while registered under a test key — `run_oracle` dispatches by `name` key, `OracleResult.oracle` field value doesn't have to equal dict key except for consistency test — better: have `test_harness` use an existing canonical oracle id or `monkeypatch` `constants`? Simplest: keep `ORACLES` dispatch key `"test-oracle"` via monkeypatch fixture AND have its fake function return `OracleResult(oracle="reflection", verdict=...)` (a valid `oracle_ids` value) so `Finding` schema validation passes while testing custom harness execution — clean!). Also update `test_constants_sync.py` check: currently `set(ORACLES) == set(oracle_ids)` -> monkeypatched `"test-oracle"` in same process is why test used subprocess — with `LOW-04` fixture cleanup `ORACLES` unpolluted so subprocess optional (keep subprocess with `timeout=30`).
  - Go (`shared/contracts.go` `Finding.Validate()` and `OracleResult`):
    - Parse `ConstantsJSON` once via `sync.Once` into `map[string]any` -> `oracleIDs map[string]bool` from `oracle_ids` array. In `Finding.Validate()` (where `f.OracleResult != nil` and `f.Confidence == confirmed` or any non-nil `OracleResult` — enforce on any non-nil `OracleResult` with `verdict == "pass"` at minimum, and all non-nil `OracleResult` for strictness): check `oracleIDs[f.OracleResult.Oracle]` is true (not merely non-empty string). Keep existing `Verdict` checks.
    - Update `shared/contracts_test.go:38` `"forged_token_accept"` -> `"forged-token-accept"` and add negative test `oracle: "totally-fake-oracle"` on `confirmed` rejected by `Finding.Validate()`.
  - Postgres (`infra/postgres/schema.sql`): strengthen `confirmed` DB CHECK to also require non-empty oracle name:
    `confidence <> 'confirmed' OR (COALESCE(oracle_result->>'verdict', '') = 'pass' AND COALESCE(oracle_result->>'oracle', '') <> '')`
    - Update inline `CONSTRAINT confirmed_requires_passing_oracle` definition for fresh DBs, and in existing-volume `DO $$` block note Postgres `IF NOT EXISTS` skips existing constraint — to update CHECK expression on existing volumes without failing on legacy bad rows: `ALTER TABLE findings DROP CONSTRAINT IF EXISTS confirmed_requires_passing_oracle; ALTER TABLE findings ADD CONSTRAINT confirmed_requires_passing_oracle CHECK (...) NOT VALID;` inside idempotent guarded block? Dropping and re-adding `NOT VALID` inside `DO $$` runs on every `schema.sql` execution — safe & idempotent (drops then recreates same NOT VALID constraint each run — enforced on all new inserts/updates immediately, never fails on legacy rows!). Do that (wrapped in `DO $$ BEGIN ... END $$` or plain two statements `ALTER TABLE ... DROP CONSTRAINT IF EXISTS` + `ADD CONSTRAINT ... NOT VALID` — both plain statements are idempotent in sequence because DROP IF EXISTS then ADD always yields one constraint with target definition!). Also add matching Python cross-check test asserting `finding.schema.json` enum agrees with `constants.json`.

  **Step 2 — Align `Event.data`, `Finding.location`/`evidence`, and `extra="allow"` models (`rts_contracts/__init__.py`).**
  - `Evidence`, `OracleResult`, `Surface`: add `model_config = ConfigDict(extra="allow")` — matches JSON Schemas (`additionalProperties: true`) and preserves extra keys on round-trip instead of silently dropping. Do NOT add `_FORBID` to them.
  - `Event`:
    - `data: dict[str, Any] | str` (**no default** — required field, matching `event.schema.json` `required` + `type: ["object","string"]`).
    - Verify `make_event` in `agents/src/harness/events.py:15` signature `make_event(kind, actor, data, scan_id=None)` — all production callers pass dict or str; grep `Event(` and `make_event(` across `agents/` tests and update any test omitting `data` (pass `data={}` or `data="msg"`) or passing list/int (`data={"items": [...]}`).
    - Also check `EventKind` values match `constants.json` `event_kinds` (`thought`, `probe`, `finding`, `status`, `error`) — add sync assertion in `test_constants_sync.py` or new test comparing `set(e.value for e in EventKind)` == `set(constants()["event_kinds"])` (currently `EventKind` includes those 5 — verify in test so drift caught).
  - `Finding.location` and `Finding.evidence`: change `default_factory` to `Field(...)` (required in input too, matching JSON Schema `required`). Grep `Finding(` in tests where `location` or `evidence` omitted and add `location=Location(...)` / `evidence=Evidence(...)` — check `agents/tests/test_contracts.py` fixture (probably supplies them; verify by running pytest).

  **Step 3 — Go event/store robustness without breaking tests.**
  - `control-plane/internal/bus/bus.go` `Subscribe` delivery (`:187-201`):
    - After `json.Unmarshal([]byte(raw), &ev)`: validate `ev` non-zero and shape: `ev.Kind` in allowed set (`EventThought`, `EventProbe`, `EventFinding`, `EventStatus`, `EventError` constants in `shared`), `ev.TS != ""`, `ev.Actor != ""`, and `ev.Data != nil` — if `string` data allowed (`Data` field type in `shared.Event` — check `contracts.go` `Event.Data` type: likely `any` — if `any`, accept `map[string]any` or `string`, reject `nil` and non-object/non-string scalars, reject `"null"` JSON raw string before unmarshal!). On invalid: log warning with stream ID, advance cursor (already advances — preserve non-wedging behavior from `c4b392e`!), `continue` without pushing to `out` channel. Add test in `bus_test.go` for `event="null"` and `event='{"kind":"bogus"}'` skipped while next valid event delivered.
  - `control-plane/internal/store/store.go:177-180`: on `json.Unmarshal(ev, &f.Evidence)` failure, fall back to per-field unmarshal so one bad field doesn't wipe all evidence:
    unmarshal `ev` into `map[string]json.RawMessage`, then for each known key (`request`, `response`, `snippet`, `notes` — check `shared.Evidence` fields in `contracts.go`) attempt `json.Unmarshal(rawField, &targetField)` individually (keep valid fields, leave bad field zero, log once). Never zero valid fields because of one bad sibling.
  - `shared/contracts_test.go` (or new test): parse `ConstantsJSON` with `encoding/json` and assert `Squads` and `JobStreams` match `constants.json` (`squads` and `streams.job_streams`) — prevents Go↔JSON silent drift. Also assert `EventStream("x")` == `strings.ReplaceAll(constants["streams"]["event_stream_template"], "{scan_id}", "x")` (check `constants.json` template key name — read `constants.json` `streams` section for exact placeholder `{id}` vs `{scan_id}` before writing assertion!). `event_stream` in Python `rts_contracts` uses f-string — align both to read template or assert equality to `constants.json` template.

- **Flow-preservation guardrail:**
  - Adding `extra="allow"` on `OracleResult`/`Evidence`/`Surface` keeps `model_dump()` emitting existing fields (`request`, `response`, `snippet`, `notes`, `oracle`, `verdict`, `detail`) — `emitter.py` and DB jsonb inserts unchanged; `Finding` `_FORBID` still forbids top-level unknown keys.
  - `Evidence` `extra="allow"` interacts with Go `Evidence` struct unmarshal/remarshal: Go `json.Unmarshal` into struct without `map` drops unknown extra keys when re-served in `/report` — acceptable unless producers emit extra keys (Python `Evidence` callers pass only known fields); optionally add `Extra` capture via custom unmarshal only if you start emitting extra `Evidence` keys (not required now — none of our fixes put required proof in extra `Evidence` keys because we put callback records in `OracleResult.detail`/`Evidence.notes`).

- **Verify:**
  - Cross-language contract matrix script (temp dir, `jsonschema` with `rfc3339-validator` + `pydantic` + Go helper printing `json.Marshal` results) run as in audit: all `confirmed` pass cases and rejection cases (wrong oracle ID, missing oracle, `verdict: null`, `oracle_result: null`, bad `created_at` format, negative line) agree **100%** across Pydantic, JSON Schema, and Go `Validate()`.
  - `agents` pytest and `shared`/`control-plane` `go test -race ./...` all green.

---

## MED-05 — DB lifecycle, atomicity, idempotency, and run status ownership

- **Origin:** `[pre]` + `[partial]` (`db.py` `id` added but `chain_id`/`finished_at`/`ON CONFLICT` missing; `run_scan` outer `except` placed after setup)
- **Where:**
  - `agents/src/db.py:44-45` (`set_scan_status`), `:73-81` (`add_finding`), `:85-105` (`fetch_findings`)
  - `agents/src/harness/emitter.py:58-71` (`emit_finding` — apply exact transaction pattern from `HIGH-07` Step C so instructions consistent)
  - `agents/src/run_scan.py:57-147` (`get_playbook` `:66` and `db.connect` `:69` outside `try`; per-playbook `set_scan_status` at `:94,109,131`; `EXIT TEST` `:119` counts historical findings; `write_html` `:116` after `done` `:109`)
  - `agents/src/render.py:45` (`o.get('detail', '')` None crash)
  - `scanner/src/graph_sink.py:130-162` (`_flushed` only same Python object, plain edge INSERTs, `json.dumps` without `allow_nan=False`)

- **Problem & proof:**
  - `run_scan.py:66` `get_playbook(playbook_id)` (`KeyError` on unknown ID) and `:69` `db.connect` are outside `try` -> uncaught traceback, process exits with code **1** (identical to clean "control held" exit code at `:112`!), no `error` event, `sink` (`:67`) never `aclose()`d, and no `playbook_runs` row marked `error`.
  - `db.set_scan_status` (`db.py:45`) sets only `status` — `finished_at` stays `NULL` on `done`/`failed` (unlike Go `store.go` which sets `finished_at` on terminal and clears on reopen).
  - Multiple playbooks attached to one `--scan-id` (`demo-run.sh` pattern): each sets shared `scans.status` to `attacking` then `done` mid-sweep; one failing playbook marks the **entire shared scan `failed`** (`:131`) even if other playbooks produced `confirmed` findings. `run_scan.py:119` `confirmed` exit test counts **all historical `confirmed` findings** for `scan_id` -> a current run that produced only `potential` prints `EXIT TEST: PASS` because an earlier playbook confirmed something.
  - `render.py:45` `o.get('detail', '')` returns `None` when `"detail"` key exists with JSON `null` (`OracleResult.detail` is `Optional[str]` and `model_dump_json()` emits `"detail": null` by default) -> `.replace` raises `AttributeError` — verified offline. Because `set_scan_status('done')` runs at `:109` **before** `write_html` at `:116`, outer catch flips an already-persisted `done` scan with saved findings to **`failed`** and returns `2`. Also `_REPORTS` HTML path inside container not volume-mounted or served.
  - `GraphSink.flush` `_flushed` guards only calling `.flush()` twice on the same Python object. Re-running `scan_target --scan-id X` creates a fresh `GraphSink` with fresh random UUID4s -> `ON CONFLICT (id) DO NOTHING` on `nodes` never fires, edges and findings have plain `INSERT` -> **duplicates all edges and findings rows for the scan**. `json.dumps` calls omit `allow_nan=False` (NaN in attrs aborts transaction at Postgres JSONB).

- **Exact fix:**

  1. **`db.py` status and finding upsert helpers:**
     - `set_scan_status` (`:45`): mirror Go `store.go`:
       `UPDATE scans SET status=$1, finished_at = CASE WHEN $1 IN ('done','failed') THEN now() ELSE NULL END WHERE id=$2::uuid` (also validate `status` in allowed set in Python before query or rely on DB CHECK). Keep signature `set_scan_status(conn, scan_id, status)` unchanged.
     - `add_finding` (`:75-80`): add `ON CONFLICT (id) DO NOTHING` to `INSERT INTO findings (...)` so retry after ambiguous commit timeout never raises `UniqueViolationError` (keep explicit `id` `$1::uuid` parameter style already in `db.py`). Add `chain_id` only if `f.chain_id` valid UUID string: simpler leave `add_finding` signature/SQL columns unchanged (`chain_id` set by `set_finding_chain_node` from `HIGH-07` Step C inside bridge transaction) — `add_finding` stays focused and non-breaking.

  2. **`emit_finding` atomic bridge + `chain_id` (use exact `HIGH-07` Step C pattern):**
     - Step 1 (committed first): `await db.add_finding(conn, f)` (now `ON CONFLICT DO NOTHING`).
     - Step 2 (atomic bridge transaction): `async with conn.transaction():` -> `fnode = await bridge_finding(conn, scan_id, f)` -> `await db.set_finding_chain_node(conn, f.id, str(fnode))`. Wrap Step 2 in existing `try/except` printing WARN on failure — Postgres transaction rollback cleans up partial nodes/edges, committed `findings` row remains safe (no half-created graph orphans!). Also make `bridge_finding` `add_node` idempotent per finding: pass deterministic node id or check `SELECT id FROM nodes WHERE scan_id=$1 AND kind='Finding' AND attrs->>'finding_id'=$2 LIMIT 1` before inserting `Finding` node in `graphbridge.py:56` so re-emitting same `finding.id` doesn't create two Finding nodes. (Implement small helper `get_or_add_node_by_finding` or query `fetchval` in `graphbridge.py` — avoids duplicate Finding nodes on retry.)

  3. **`render.py` safe null handling and `run_scan` non-destructive render:**
     - `render.py:45` (and nearby `oracle`/`verdict` usage): use `(o.get('detail') or '')` (and `str(o.get('oracle') or '')`, `str(o.get('verdict') or '')` — check all `.replace`/`.upper` calls in `render.py` via grep `\.replace\|\.upper\|\.lower` in `render.py` and guard each with `or ''`!). Also check `render.py` accesses `f.get('location', {})` and `f.get('evidence', {})` — guard `None` (`(f.get('location') or {})`) so a `location: null` legacy row never crashes render.
     - `run_scan.py`: render HTML **before** marking scan terminal `done` OR wrap `write_html` in its own `try/except` logging warning (`render` failure must NEVER mark a committed scan `failed` — findings are the product, static HTML file is secondary). Best: run `write_html` inside best-effort `try` that only logs `[warn] HTML render failed: ...` and never changes status or exit code. Also document `_REPORTS` path is local-only HTML artifact (optional mount volume in compose if user wants to open files from host — add `./reports:/app/reports` volume only if `os.makedirs(..., exist_ok=True)` in `write_html` or `run_scan` before writing — check `write_html` creates dir; if yes mount optional volume so host can inspect HTML files).

  4. **`run_scan` setup inside `try`, exit codes consistent, and scan status ownership:**
     - Restructure top of `run()` (`run_scan.py:57-71`):
       - Initialize `conn = None`, `client = None`, `fb_client = None`, `sink = None` before `try`.
       - Validate `playbook_id` via `try: pb = get_playbook(playbook_id) except KeyError: print(f"[x] unknown playbook ...", file=sys.stderr); return 2` (or put inside `try` with `conn` None guard — put inside single outer `try` so `finally` cleans whatever was created!).
       - Create `sink = RedisEventSink(cfg.redis_url)` and `conn = await db.connect(cfg.postgres_url)` **inside** `try`.
       - In `finally` (`:140-147`): guard each close with `is not None` and wrap in `try/except Exception: pass` (`if client is not None: ...`, `if fb_client is not None: ...`, `if sink is not None: ...`, `if conn is not None: await conn.close()`).
       - In `except Exception` (`:123`): set status `'failed'` and emit error event **only if `conn is not None`** and status is owned by this run (see Step 5 below); emit `playbook_runs` `status="error"` via `finish_playbook_run` (`HIGH-09` Part B) in guarded try. Return `2`.
     - **Scan status ownership rule** so parallel/sequential playbooks on one `--scan-id` don't clobber each other:
       - Track `created_here = False`. When `run` creates a new scan itself (`scan_id` was None initially -> `db.create_scan`): `created_here = True` -> this run owns `scans.status` (`attacking` -> `done`/`failed` with `finished_at` handled by `set_scan_status`).
       - When caller supplied `--scan-id` (attaching to an existing scan — orchestrator/scanner owns scan lifecycle): set `status='attacking'` on start **only if current DB status is not already terminal/finalizing** (`SELECT status FROM scans ...` — allow moving from `'recon'`/`'created'` to `'attacking'`, leave as-is otherwise), **do NOT set shared `scans.status = 'done'` on completion** of an individual attached playbook (other playbooks may still run or will run next), and **do NOT set `status='failed'` on one playbook's crash when attaching** — record per-playbook outcome in `playbook_runs` (`status='error'`) and `meta` last error, emit `error` event for UI visibility, return exit `2`. Then `demo-run.sh` (or sweep script) sets final shared scan status once at the very end:
         `UPDATE scans SET status='done', finished_at=now() WHERE id=$1` (or call Go `PATCH`/API if added — simplest add small SQL update in `demo-run.sh` via `psql` inside postgres container or a tiny `python -m src.run_scan --finalize <id>`? Simplest in `demo-run.sh`: `docker compose exec -T postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "UPDATE scans SET status='done', finished_at=now() WHERE id='$SCAN';"` — note password auth local socket inside postgres container as superuser `rts` works without password via unix socket `trust`/`peer` depending pg_hba (initdb default local trust for superuser or md5 — `docker exec` local socket to postgres container as OS user root with `-U rts` uses local `trust` in official postgres image default!). Verify in Docker E2E.)
       - Also avoid clobbering an already `'done'` scan back to `'attacking'` when attaching multiple runs sequentially: after sweep, final status stays `'done'`.
  5. **`EXIT TEST` accuracy (`run_scan.py:119-122`):**
     - Compute summary from **this run's `finding`** (not all historical rows):
       - `this_confirmed = 1 if (finding is not None and finding.confidence == "confirmed") else 0`
       - Print `EXIT TEST: PASS` only when `finding` from THIS run is non-None and `confirmed`; `SOFT-PASS (potential only)` when this run produced `potential`; print total scan findings count separately for context (`total scan findings: len(findings)`). Exit code stays `0` for both `confirmed` and `potential` emitted (`SOFT-PASS`) and `1` when no finding emitted — unchanged for `demo-run.sh` handling (`CRIT-04` Step 3 handles all three explicitly).

  6. **`GraphSink` cross-process re-run idempotency & `allow_nan=False` (zero risky FK migrations!):**
     - Use deterministic UUIDv5 node IDs for scanner-generated nodes instead of random UUID4: in `GraphSink.node()` (read `GraphSink.__init__`/`node` lines 20-85 to see how `Node.id` assigned), compute `nid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"rts-scan:{self.scan_id}:{kind}:{value}"))` and set `Node.id = nid` (instead of `uuid4()`). Reusing `(kind, value)` in same sink still merges `attrs` as today (`_by_value` dedup unchanged!).
     - Then on a fresh `GraphSink` for the same `scan_id`, nodes get the **same `id`s** -> existing `ON CONFLICT (id) DO NOTHING` on `nodes` works across processes/runs!
     - Edges: in `GraphSink.flush()` edge INSERT (`:145-149`), include explicit deterministic edge `id`: `eid = uuid.uuid5(uuid.NAMESPACE_URL, f"rts-edge:{self.scan_id}:{e.src}:{e.dst}:{e.relation}")` -> `"INSERT INTO edges (id, scan_id, src, dst, relation, attrs) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (id) DO NOTHING"` (`edges.id` PK exists at `schema.sql:40` — zero schema change needed!). Dedup in-memory identical `(e.src, e.dst, e.relation)` edges per sink too (parallel duplicate edges in same `GraphSink` would share `uuid5` and `ON CONFLICT` skips them — clean!).
     - Findings `INSERT`: use explicit `id` per `HIGH-07` Step B — unify `FindingRow.finding_id` with its `node.id` (`fid = node.id` — since `node.id` is now deterministic `uuid5` per `(kind, value)` and `FindingRow` is one per distinct Finding node, `findings.id = chain_id = node.id` is deterministic and 1:1! Note: `findings.id` and `nodes.id` live in different tables so equal UUID values across tables cause zero conflict). Add `ON CONFLICT (id) DO NOTHING`. Update `HIGH-07` instruction note accordingly: `fid` can simply be `node.id` for scanner static rows — simpler and deterministic! Verify with `db.fetch_findings` and `Swimlane` lookup (`attrs.finding_id = node.id` = `findings.id` = `chain_id` -> all three match!).
     - Add `allow_nan=False` to all three `json.dumps` calls in `graph_sink.py` (`:142,148,159` — check line numbers for `json.dumps` in flush). Also validate inputs to `node()` convert non-JSON-safe attrs safely? If `NaN` present raise clean error before DB round-trip (caught by `scan_target` broad `except` returning `2` cleanly per `HIGH-12`).

- **Flow-preservation guardrail:**
  - Keep `db.add_finding`, `db.set_scan_status`, `db.fetch_findings` function names/signatures unchanged; keep `Finding` 11-field shape and `extra="forbid"` happy on `fetch_findings` round-trip.
  - Scanner node `value` strings unchanged (only `id` generation changes from `uuid4` to deterministic `uuid5` of `(scan_id, kind, value)` — Go `graph.go` treats node IDs as opaque strings/UUID strings, `edges.src`/`dst` references stay consistent inside transaction!). Verify `graph_sink` tests that hardcoded `uuid.UUID(...)` format expectations only check valid UUID string — `uuid5` produces valid UUID strings.
  - Do NOT change DB `scans.status` CHECK list (`schema.sql:15` — six allowed states) — we used `meta` flags in `HIGH-12` precisely to avoid enum migration.

- **Verify:**
  - `render.write_html` with `oracle_result={"detail": None}` and `location`/`evidence` partial -> produces HTML without raising; `run_scan` never flips a persisted `done` scan to `failed` on render issue.
  - `run_scan --playbook nonexistent` -> exit `2` (not `1`), clean stderr message, no resource leak; Postgres unreachable on startup -> exit `2` (not traceback exit 1), `sink.aclose` called.
  - Two attached runs (`scan_id` supplied) on one scan where run 1 finds `confirmed` and run 2 crashes -> shared scan status never stuck `failed` from run 2 (recorded in `playbook_runs` `error`), and run 3 producing only `potential` prints `SOFT-PASS` (not `EXIT TEST: PASS` from run 1's finding).
  - `GraphSink` idempotency across two separate `GraphSink` instances with same `scan_id` against real Postgres (Docker, or fake conn inspecting UUIDs & `ON CONFLICT`): same node/edge/finding IDs generated, `ON CONFLICT (id) DO NOTHING` present on all three INSERTs -> second run adds **0** new rows.

---

## MED-06 — Whitebox & secrets detection quality (Supabase JWT alignment, same-line collapse, false-positive findings, method loss, regex bugs, performance)

- **Origin:** `[new]` `populate_secrets` now emits `Finding` rows (turning pre-existing pattern false positives into findings!) + `[pre]` regex/walker logic
- **Where:**
  - `scanner/src/secrets/patterns.py:61` (`supabase-url`), `:62` (`supabase-service`), `:65` (`firebase-db`), `:85` (`pkcs12`)
  - `scanner/src/secrets/scanner.py:20` (`_MAX_FILE_BYTES`), `:78-89` (`scan_text` line counting, `col=m.start()` at `:88`, dedup key `(p.id, path, m.start())` at `:81`), `:93-113` (`scan_file`/`scan_tree`)
  - `scanner/src/whitebox/populate.py:16-61` (`populate_code`), `:64-77` (`populate_secrets` — node and Finding keys at `:67,74` omit offset!)
  - `scanner/src/whitebox/extract.py:21-28` (`CodeItem`), `:46-53` (`_ROUTE_RULES` non-capturing verb), `:63-80` (`_SINK_RULES`), `:98-111` (`extract` line counting `text.count` per match), `:114-132` (`extract_file`/`extract_tree` no file size cap)

- **Problem & verified proof:**
  - **`supabase-service` base64-alignment regex** (`patterns.py:62`) assumes `"role":"service_role` starts at one specific 3-byte base64 alignment (`cm9sZSI6InNlcnZpY2Vfcm9sZS`):
    - Verified across 12 JSON payloads (`ref` length `k=0..11`): compact JWT serialization matches **4/12** (offsets ≡ 0 mod 3); standard `json.dumps` (space after `:`) matches **0/12**.
    - Flagship BaaS `service_role` secret detection is luck-of-alignment; most real `service_role` JWTs surface only as generic `jwt` (`medium`).
  - **`populate_secrets` re-collapses same-line secrets back into 1:** `scanner.py:81` `scan_text` keeps distinct hits on same line (test `test_distinct_secrets_on_one_line_both_kept` passes) and stores `col=m.start()` (`:88` — actually character offset from start of whole file, not column). But `populate.py:67,74` builds node `value = f"{h.file}:{h.line}:{h.pattern_id}"` and Finding `value` likewise **without offset** -> `GraphSink` dedups by `(kind, value)` -> two distinct keys on one line become **1 `Secret` node and 1 `Finding` row** at graph/DB boundary!
  - **Non-credential patterns promoted to `exposed-secret` findings** (because `populate_secrets` now emits findings for all `SecretHit`s):
    - `supabase-url` (`patterns.py:61`) and `firebase-db` (`:65`): public project URLs intentionally shipped in every browser bundle — **not secrets**. Now emit `exposed-secret` findings, and `_redact` turns public URL into `"htt…(34 chars)"` destroying project identifier while flagging it as a leaked secret.
    - `pkcs12` (`:85`): matches any quoted filename ending `.p12`/`.pfx` (e.g. `'ca-bundle.p12'`) with **no key material** -> emits `exposed-secret` finding noise.
  - **Whitebox drops HTTP verb & merges routes, defeating `reaches` guard:**
    - `_ROUTE_RULES:47,49` use non-capturing `(?:get|post|...)` and capture only path (`group=1`); `CodeItem` has no `method` field. `populate.py:18` node `value` = `f"{it.file}:{it.value}"` (file+path, no verb) -> `app.get('/x')` and `app.post('/x')` merge into ONE `Endpoint` node (`attrs.line` overwritten by second). Then `populate.py:47-53` dedups `file_endpoints` by `id(e)` on already-deduped `Node` objects -> `len(uniq_eps) == 1` even with 2 routes -> draws `reaches` from merged node to all sinks. Conversely normal multi-route files get **0** `reaches` edges.
  - **Sink regex verified FPs/FNs (`extract.py:66,71,75`):**
    - `yaml.load(f.read(), Loader=yaml.SafeLoader)` flagged unsafe (`[^)]*Safe` stops at `)` inside `f.read()`).
    - `cursor.execute("... id=" + uid)` / `pool.query("..." + req.query.id)` missed (`[^'"`]*` stops at closing quote before `+`).
    - `cursor.execute("SELECT 1 + 1 FROM dual")` flagged sqli (`+` inside static string).
    - Python `"..." % uid` formatting missed (`%s` removed without distinguishing `%` operator from bound params).
    - Multiline `subprocess.run(\n cmd,\n shell=True\n)` missed (`[^;\n]*?` forbids newline).
  - **Performance & size cap:** `secrets/scanner.py` has 2MB `_MAX_FILE_BYTES` cap; `whitebox/extract.py` has **no** file-size cap (`extract_file:119` reads any size; minified bundles in `public/`/`static/` not in `_SKIP_DIRS`). Both `extract` (`:103`) and `scan_text` (`scanner.py:78`) compute `text.count("\n", 0, m.start())` from byte 0 per match -> **O(matches × file_size)** quadratic on minified files with thousands of matches, called synchronously on event loop (`scan_target.py:78-81`).

- **Exact fix:**

  **Step 1 — Decode JWT claims for `supabase-service` detection instead of base64 alignment regex (`scanner.py`).**
  - Read `SecretHit` and `Pattern` dataclasses and `scan_text` loop in `scanner/src/secrets/scanner.py` (lines 20-90).
  - In `scan_text`, after collecting normal pattern matches:
    - Run existing generic `jwt` pattern (find its pattern id — read `patterns.py` for JWT pattern `id`, typically `"jwt"`) matches; for each JWT match string `tok` (extract raw matched token via `m.group(rule.group)` — check whether `jwt` pattern group captures inner vs whole token — use the full JWT string from match: find regex for JWT `[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+` or `m.group(0)`), split on `.` -> `parts`; if `len(parts) == 3`:
      try:
        `seg = parts[1]; pad = seg + "=" * (-len(seg) % 4); claims = json.loads(base64.urlsafe_b64decode(pad.encode("ascii")))` inside `try/except (ValueError, UnicodeDecodeError, binascii.Error)` (import `base64`, `binascii`, `json`).
        If `isinstance(claims, dict)` and `claims.get("role") == "service_role"` (and optionally `claims.get("iss")` contains `supabase` or any JWT with `role == "service_role"` — Supabase uses `"role":"service_role"`):
          emit/upgrade a `SecretHit` with `pattern_id="supabase-service"`, severity `"critical"` (match existing pattern severity in `patterns.py:62` — read it and use same string), same `line`, same `m.start()`/`end` offsets, redacted match preview (`_redact(tok)` — redacted token prefix, fine), and **suppress/replace the generic `jwt` `SecretHit` for that exact span** so same token isn't reported twice as both `jwt` and `supabase-service` (dedup by `(path, m.start(), m.end())` keeping higher-priority `supabase-service`).
      except ...: continue (never crash on malformed base64).
  - Keep `supabase-service` regex pattern entry or remove its broken alignment assumption — simplest: remove regex-only `supabase-service` from double-firing or keep pattern entry for severity metadata while classifying via JWT claim decoder (ensure `scan_text` output has at most one hit per token span and `pattern_id == "supabase-service"` for service_role tokens across **all** alignments and whitespace styles).
  - Also make `scan_text` compute line numbers in O(1) per match via precomputed newline positions + `bisect_right`:
    ```python
    import bisect
    nl = [-1] + [i for i, ch in enumerate(text) if ch == "\n"]
    # for match at pos: line = bisect.bisect_right(nl, pos)  (since nl[0] = -1, first line -> bisect gives 1!)
    line_no = bisect.bisect_right(nl, m.start())
    col = m.start() - nl[bisect.bisect_right(nl, m.start()) - 1]  # 1-based column within line (check index math: for line 1, nl[bisect-1] = nl[0] = -1 -> col = pos+1)
    ```
    Verify math on `"ab\ncd"`: `nl = [-1, 2]`. Match `"c"` at pos 3: `bisect_right([-1,2], 3) = 2` -> `line_no = 2` (correct); column `m.start() - nl[bisect_right - 1] = 3 - nl[1] = 3 - 2 = 1` (correct 1-based column!). Match `"b"` at pos 1: `bisect_right([-1,2], 1) = 1` -> `line_no = 1`, `col = 1 - nl[0] = 1 - (-1) = 2` (correct!). Nice — exact formula `line_no = bisect.bisect_right(nl, pos)` and `col = pos - nl[line_no - 1]` gives true 1-based line and 1-based column!
    - Keep `col` field meaning consistent: now `col` is true column (improvement); **add `start_offset: int = 0` to `SecretHit`** (default 0 at end of dataclass so existing `SecretHit(...)` positional constructions in tests still work!) and store `start_offset=m.start()` so `populate_secrets` has exact unique file offset regardless of column definition.

  **Step 2 — Distinguish credential secrets from public config URLs / filenames (`populate.py` and/or `scanner.py`).**
  - In `populate_secrets` (`populate.py:64-77`): define module constant
    `_NON_CREDENTIAL_PATTERNS = {"supabase-url", "firebase-db", "pkcs12"}`.
  - For `h.pattern_id in _NON_CREDENTIAL_PATTERNS`:
    - **Do NOT call `sink.finding(...)`** (do not create `exposed-secret` vulnerability rows or Finding graph nodes for public config URLs or filename-only `.p12` references).
    - Do NOT create misleading `Secret` node with mangled `"htt…"` preview either — instead attach useful config metadata onto the `CodeFile` (or `Host`) anchor node's attrs and tags: append `h.pattern_id` (and for public URLs keep the **unredacted public URL** — public project URLs are not secret! Extract URL value from `SecretHit` raw match field — check `SecretHit` fields for raw `match` attribute vs only `match_redacted`: if `SecretHit` only keeps `match_redacted`, add optional field `raw_value: str = ""` (or store full value on `SecretHit` internal field never written to finding evidence) or add to anchor attrs `baas_config` list of pattern ids + host/domain — minimal: record `attrs` tag `baas-supabase` / `baas-firebase` on `CodeFile` so BaaS-target discovery benefits without false-positive vuln findings; if `raw_value` stored, store full public URL in `attrs["baas_urls"]` list — never in `Evidence` claim of leaked credential).
  - For real credential `SecretHit`s (`h.pattern_id` not in `_NON_CREDENTIAL_PATTERNS`): keep `Secret` node + `Finding` row (`exposed-secret`, forced `potential` per `graph_sink.finding`), include `start_offset` in node and Finding dedup values:
    - `off = getattr(h, "start_offset", None)`; `off_key = off if off is not None else getattr(h, "col", 0)`
    - `node_val = f"{h.file}:{h.line}:{off_key}:{h.pattern_id}"` (for `Secret` node)
    - `finding_val = f"exposed-secret:{h.file}:{h.line}:{off_key}:{h.pattern_id}"` (for Finding `value` — remember `HIGH-07` sets `finding_id` and `type=ftype` so frontend never relies on this string for `finding_id` lookup).
    - Include `start_offset` in `Secret` node `attrs` too. Now two different AWS keys on one line produce **2** `Secret` nodes and **2** Finding rows and never collapse!
    - `evidence.snippet` remains `h.match_redacted` (redacted secret — never raw full private keys in evidence).

  **Step 3 — Capture HTTP method on routes and keep method in Endpoint identity (`extract.py` + `populate.py` + `HIGH-08` topology).**
  - `CodeItem` (`extract.py:21-28`): add `method: str = ""` and `line_text: str = ""` (from `HIGH-09` Part D) at **end** of dataclass with defaults — positional `CodeItem(kind, value, file, line, detail, tags)` unchanged.
  - `Rule` (`extract.py:31-38`): add `method_group: int = 0` at end of dataclass; update `_r` helper signature `def _r(kind, rx, detail, tags, group=1, extra=False, method_group=0):` passing `Rule(kind, re.compile(rx), detail, tags, group, extra, method_group)`.
  - `_ROUTE_RULES` (`:46-53`):
    - JS route rule: `r"""\b(?:app|router|r|bp|fastify)\.(get|post|put|patch|delete|all)\(\s*['"]([^'"]+)['"]"""` with `group=2, extra=True, method_group=1`.
    - Python Flask/FastAPI rule: `r"""@(?:app|router|bp)\.(get|post|put|patch|delete|route)\(\s*['"]([^'"]+)['"]"""` with `group=2, extra=True, method_group=1` (note `@app.route` may accept `methods=['POST']` — capture `methods=` list in `detail` if desired or leave method `ROUTE`/verb default; simple default verb `.upper()` for others).
    - Django `path` rule unchanged (`group=1`, `method_group=0` -> `method=""`).
  - In `extract()` (`:98-111`):
    - Precompute `nl` list once per `extract` call (note `extract(text, path="")` is also called directly by tests with text string — compute `nl` inside `extract` using bisect formula above so both `extract()` and `extract_file()` benefit).
    - `value = m.group(rule.group) if rule.group <= m.re.groups else m.group(0)` (keep existing guard).
    - `method = (m.group(rule.method_group).upper() if rule.method_group and rule.method_group <= m.re.groups else "")`.
    - Compute `line_text` (`lines = text.splitlines()` precomputed once; `lines[line - 1].strip()[:600]` when `0 < line <= len(lines)` else `value`).
    - Pass `method=method, line_text=line_text` into `CodeItem(...)`. Check `extra_tag_numeric` (`:105`) checks `_NUMERIC_ROUTE.search(value)` — `value` is still path group (group 2) -> still works!
  - In `populate.py`: per `HIGH-08` Part C, Endpoint node identity uses method + normalized route (not `"<file>:<path>"` value without method); `attrs` include `method`, `route`, `line`; handler-span sink attribution uses route lines -> `GET /x` and `POST /x` become separate Endpoint nodes (or correctly distinct method attrs on separate Endpoint nodes with `value = f"{method} {norm_route}"` for whitebox nodes when not merging into recon Endpoint — coordinate with `HIGH-08` Part C canonical lookup so recon GET `/x` and whitebox GET `/x` unify while whitebox POST `/x` stays distinct).

  **Step 4 — Replace broken sink regexes with the offline-verified patterns below (`extract.py` `_SINK_RULES` lines 66, 71, 75).**
  The following patterns were executed offline against positive and negative cases — all 15 assertions passed. Use them with **`group=0`** where noted (or explicit capture as noted) so group indices are unambiguous:

  - Replace `subprocess shell=True` rule (`:66`):
    - Regex (raw string): `r"\b(?:subprocess\.)?(?:run|Popen|call|check_output|check_call)\s*\((?s:.{0,200}?)\bshell\s*=\s*True"`
    - `_r("CodeSink", rx, "subprocess shell=True", ["cmd_injection"], group=0)` (note: with `re.DOTALL` inline `(?s:...)` bounded to 200 chars, matches multiline calls and nested `subprocess.run(get_cmd(), shell=True)` — both work).
  - Replace SQL rule (`:71`):
    - Use `re.compile(..., re.IGNORECASE | re.VERBOSE)` — `_r` helper currently calls `re.compile(rx)` without flags; extend `_r` optional `flags: int = 0` at end (`def _r(..., method_group=0, flags=0)`) or inline `re.Pattern` construction via `Rule("CodeSink", re.compile(rx, re.IGNORECASE | re.VERBOSE), "SQL built from input", ["query_param", "sqli"], group=0)` (construct `Rule` directly for this one rule — cleanest, no `_r` signature change!).
    - Regex string (verbatim tested):
      ```
      \.(?:execute|query)\s*\(\s*(?:
          (?:'[^'\n]*'|"[^"\n]*")[ \t]*\+
        | `[^`]*\$\{[^}\n]+\}[^`]*`
        | f['"][^'\n]*\{[^}\n]+\}[^'\n]*['"]
        | (['"])(?:(?!\1).)*%[sdi](?:(?!\1).)*\1[ \t]*%[ \t]*[A-Za-z_(]
      )
      ```
      compiled with `re.IGNORECASE | re.VERBOSE` and `Rule(..., group=0)` (group 1 inner quote is only for backref `\1`; `group=0` makes `m.group(rule.group)` return full matched call text — `rule.group` `0` passes `0 <= m.re.groups` at `:102`!). Matches `.execute`, `.query` (also include `cursor\.execute|session\.execute` — `\.execute` matches `.execute` on cursor/session/db objects — verify `sequelize.query` still matched by `\.query` — yes `sequelize.query` ends `.query`). Also keep line 72 `raw`/`$queryRawUnsafe` rule as-is (works).
      - Note on snippet: `line_text` from `HIGH-09`/`MED-06` Step 3 gives full source line so `line_text` avoids any truncated pattern boundary.
  - Replace `yaml.load` rule (`:75`):
    - Regex: `r"\byaml\.load\s*\((?![^;\n]{0,200}Loader\s*=\s*(?:yaml\.)?(?:C?SafeLoader))\s*[^;\n]{0,200}\)"`
    - `_r("CodeSink", rx, "Unsafe yaml.load (no SafeLoader)", ["deserialization"], group=0)`.
  - Also fix `_AUTH_RULES:87` `group=1` issue: pattern `jwt\.verify\([^)]*algorithms?...['"]?(none|HS256)` group 1 is `none`/`HS256` (value becomes `"none"` — minor label). Wrap `jwt.verify` or use `group=0` so `value` shows `jwt.verify(...)` context — optional tidy, keep group count check safe.

  **Step 5 — Whitebox file size cap and off-loop execution.**
  - `extract.py:18`: add `_MAX_FILE_BYTES = 2 * 1024 * 1024` (2 MiB, same cap as `secrets/scanner.py:20`).
  - `extract_file(path)` (`:114-122`): before `read_text`, check `st = path.stat()`; `if st.st_size > _MAX_FILE_BYTES: return []`; catch `OSError` return `[]`. (Combined with `HIGH-12` Step 3 symlink/root containment check in `extract_tree`.)
  - `scan_target.py:78-81` runs `extract_tree(repo)` and `scan_secrets(repo)` synchronously inside `async def run`: wrap both in `await asyncio.to_thread(...)` (`items = await asyncio.to_thread(extract_tree, repo_dir)` and `hits = await asyncio.to_thread(scan_secrets, repo_dir)` — run `populate_code`/`populate_secrets` synchronously after since in-memory list ops are fast and mutate `sink` on main thread without race!). Offloads CPU/disk scanning off event loop cleanly with zero signature changes.

- **Flow-preservation guardrail:**
  - Keep `CodeItem` and `SecretHit` new fields at end with defaults so tests constructing them positionally never break.
  - Route `value` on `CodeItem` remains path string (`m.group(2)` for method routes), preserving `_NUMERIC_ROUTE.search(value)` and tests asserting `it.value == "/users/:id"`. If existing tests assert `it.line` for `@app.get`, unchanged.
  - `Secret` node `value` format changes to include offset -> update scanner unit tests (`scanner/tests/test_whitebox*.py` — grep `exposed-secret:` and `pattern_id}` in `scanner/tests`) that assert exact old node `value` strings (`"file:line:pattern"` -> `"file:line:offset:pattern"`). Update tests intentionally to the new format (never keep collision bug to satisfy stale test).
  - Secrets redaction (`_redact` no tail leak) and static `potential` enforcement (`graph_sink.finding` forces `potential`) unchanged.

- **Verify:**
  - `supabase-service` tests across `k=0..11` alignments and both compact and spaced `json.dumps`: every JWT with `"role":"service_role"` yields exactly one `supabase-service` hit (not duplicate generic `jwt`), never leaks raw token beyond redacted preview; `role: "anon"` JWT never classified `supabase-service`.
  - `scan_confusion_text`/public config patterns: files with `SUPABASE_URL = "https://xyz.supabase.co"` or `'ca-bundle.p12'` produce **0** `exposed-secret` Finding rows and 0 misleading `Secret` vuln nodes (tags/config info only).
  - Two different AWS keys on one line -> 2 `Secret` nodes and 2 `FindingRow`s in `GraphSink` and after `flush()`.
  - `extract()` unit tests running exact positive/negative cases listed in audit (SafeLoader negative, `+` concat positive, `"1+1"` negative, `%s` bound params negative, `% uid` positive, template `${}` positive, f-string positive, multiline `shell=True` positive): all pass.
  - `app.get('/x')` and `app.post('/x')` -> distinct `method` values (`GET`/`POST`); 2MiB+ file skipped fast; line numbers correct on multi-line files (assert against `text.count("\n", 0, m.start())+1` oracle in test for accuracy while using bisect impl).

---

## MED-07 — Scanner crawl URL hygiene (`_LINK` `&amp;`, case/default port, target path prefix)

- **Origin:** `[new]` `_LINK` query retention interacting with raw HTML regex; `[pre]` URL join handling
- **Where:** `scanner/src/recon/pipeline.py:43` (`_LINK`), `:96-116` (`_same_origin_paths`), `:117-145` (`run_recon` `probe_one`), `scanner/tests/test_httpc.py:53` (base URL join behavior).

- **Problem & proof:**
  - `_LINK` regex runs over raw HTML without `html.unescape`: `href="/p?a=1&amp;b=2"` yields path `/p?a=1&amp;b=2` -> probed URL has parameter `amp;b` instead of `b` (query retention new in uncommitted diff makes this newly reachable).
  - Same-origin filter compares `sp.netloc != base_host` exact string (`:109`) -> `HTTP://Juice-Shop:3000/...` or explicit default port (`http://example.com:80` vs `http://example.com`) dropped as "cross-origin" incorrectly.
  - `--target` with path prefix `http://host:3000/app` (base_url merges leading-slash paths by appending per `test_httpc.py:53`): second-hop link `sp.path` is already `/app/x` -> `probe_one("/app/x")` merges with `base_url` ending `/app` producing `/app/app/x` double-prefix paths.

- **Exact fix:**
  1. Import `html` in `pipeline.py`; inside `_same_origin_paths` loop apply `m = html.unescape(m.strip())` before splitting/skipping (`&amp;` -> `&`, `&quot;` -> `"` — since regex already stops at quotes, `&amp;` and `&#38;` decode cleanly).
  2. Origin comparison helper `_origin_key(url_or_base: str) -> tuple[str, str, int]`:
     - `sp = urlsplit(url_or_base if "://" in url_or_base else "http://" + url_or_base)`
     - `scheme = (sp.scheme or "http").lower()`, `host = (sp.hostname or "").lower().rstrip(".")`
     - `port = sp.port or (443 if scheme == "https" else 80)`
     - return `(scheme, host, port)`. Compare `_origin_key(candidate_abs) == _origin_key(base)` for same-origin check (handles case, trailing dot, explicit `:80`/`:443`). Also skip `data:`, `mailto:`, `javascript:`, `tel:` after lowercasing scheme (existing check lowercases `m` or checks `.lower()` — make case-insensitive `m.lower().startswith(...)`).
  3. Path prefix double-join fix:
     - Determine origin root URL: `origin_root = f"{scheme}://{netloc_of_base}"` (preserve explicit port formatting or keep `base_netloc` original case/port for Host header consistency: `base_parts = urlsplit(base); origin_root = f"{base_parts.scheme}://{base_parts.netloc}"`).
     - When converting a discovered link URL `u` to a probe path: compute full `full_url = urljoin(base, u)` and probe path `sp.path + ("?" + sp.query if sp.query else "")`, then in `probe_one(p)` pass **absolute URL on target origin** (`urljoin(origin_root, p)` -> full `http://host:3000/app/x`) to `scanner.probe(...)` **together with** `scanner` `_assert_in_scope` (`HIGH-12` Step 5) allowing absolute URLs whose origin matches target origin! Because `ScopedScanner.probe` `_assert_in_scope` permits same-origin absolute URLs and httpx uses them verbatim (no `/app` base path re-joining!), double `/app/app` disappears cleanly. Check `scanner/tests/test_httpc.py:53` expectation (`base_url` relative join) — keep `_assert_in_scope` + absolute URL for second-hop probes while keeping `probe("/robots.txt")` relative behavior unchanged so existing tests pass; add unit test asserting `/app` target + `href="/app/x"` produces wire URL `http://host:3000/app/x` (verify with `MockTransport` inspecting `r.request.url`).

- **Flow-preservation guardrail:** keep `_LINK` capturing query strings (critical fix from uncommitted diff — do not regress to dropping `?query` which starved `query_param`/`file_param` tags). Keep relative links like `"main.js"` resolved via `urljoin` as before.

---

## MED-08 — Go control-plane misc edge cases (paths, catalog parser, shallow clone, nil maps, overflow, `/ws` & handler bounds, legacy rows)

- **Origin:** `[new]` (`cloneAttrs`, `Ensure`/`asInt` — `Ensure`/`asInt` covered in `HIGH-05` Part B cross-ref) + `[pre]` others
- **Where:**
  - `control-plane/internal/synth/synth.go:55-142` (`PlaybookMeta`, `ParsePlaybookMeta` hand-rolled YAML, `LoadPlaybookCatalog` skips read errors silently & duplicate IDs, `ResolvePlaybooksDir` only `playbooks`, `../playbooks`, `../../playbooks`), `synth_test.go:123` (`t.Skipf` on catalog error), `server.go:268-271` (catalog load error swallowed into empty scoreboard HTTP 200)
  - `control-plane/internal/graph/graph.go:25-39` (`cloneAttrs` shallow), `:99-110` (`AddNode`/`AddEdge` nil-map panic on zero-value `Graph`)
  - `control-plane/internal/budget/registry.go:35` (zero-value `Registry` nil `meters` map panic — `HIGH-05` `Ensure` fix), `budget.go` (`MaxSeconds` duration multiply — covered in `HIGH-05` Part B 1)
  - `control-plane/internal/api/server.go:291,300,328` (handlers pass `r.Context()` without deadline to DB/Redis loops; `WriteTimeout` does NOT cancel `r.Context()`), `:292,347-351` (`dispatch` on `done`/`failed` resets to `attacking` and clears `finished_at`), `:357-368` (`ws` checks `isUUID` but **never calls `s.checkScan`** -> random UUID creates rooms, dedicated Redis clients and goroutines held until disconnect; no per-IP/global connection cap)
  - `control-plane/internal/store/store.go:151-193` (`Findings` never calls `f.Validate()` on read -> legacy `NOT VALID` bad `confirmed` rows trusted), `synth.go` (`BuildScoreboard` `StatusConfirmed` from stored column)

- **Exact fix:**

  1. **Robust `playbooks` directory resolution and non-silent scoreboard:**
     - Rewrite `ResolvePlaybooksDir()` in `synth.go`: check `RTS_PLAYBOOKS_DIR` env first (if set, validate non-empty and return filepath.Abs) -> otherwise collect candidate base dirs: `os.Getwd()`, directory of `os.Executable()` (if `os.Executable()` succeeds) -> for each base dir walk **upward** up to 8 parent levels checking `filepath.Join(dir, "playbooks")` contains at least one `*.yaml` file -> return absolute path of first match. Fallback return `filepath.Abs("playbooks")` only when nothing found so caller's error message names path tried.
     - In `synth_test.go` `TestLoadRealCatalog` (`:123`): replace `t.Skipf` with `t.Fatalf` and resolve path via `runtime.Caller(0)` (`_, file, _, _ := runtime.Caller(0)` -> repo root `filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", ".."))` -> `playbooks` dir) so test **never silently skips** even when `go test ./...` runs in isolated temp build dirs (set `t.Setenv("RTS_PLAYBOOKS_DIR", resolvedPlaybooksDir)` inside test before loading!).
     - In `server.go` `getReport` (`:268-271`): on `LoadPlaybookCatalog` error do NOT serve silent empty Hive `200` as if coverage were 0 — either return `503` with `{"error": "playbook catalog unavailable"}` (cleanest when playbooks required) or keep `200` with explicit `"scoreboard_error": "<err>"` field on report JSON (additive key — `normalizeReport` in `api.ts` ignores unknown fields so frontend won't crash, and frontend can show warning banner if desired). Prefer returning `503` on total catalog load failure for configured `RTS_PLAYBOOKS_DIR` so misconfiguration is obvious; keep graceful behavior for genuinely empty catalog only if intentional. Document choice and update server tests.

  2. **Replace hand-rolled `ParsePlaybookMeta` with `gopkg.in/yaml.v3`:**
     - Add dependency in `control-plane`: `go get gopkg.in/yaml.v3` (run from `control-plane/` dir so `go.mod` updated; `go mod tidy` afterwards — note network needed once to fetch module or module cache already has `gopkg.in/yaml.v3` in Go build cache because `exploit-engine` already uses it — `go mod tidy` resolves from local module cache offline if same version cached).
     - Decode each YAML into struct with `yaml.Decoder` (`KnownFields(false)` because playbook YAMLs have many other fields — do NOT use `KnownFields(true)` on partial struct! Decode full map or partial struct with `KnownFields(false)`): fields `ID string`, `Squad string`, `OWASPRef string` (`yaml:"owasp_ref"`), plus `DefaultConfidence` if desired. This handles quotes/escapes/comments/BOM properly (strip UTF-8 BOM before decode just in case).
     - Validate `m.ID` non-empty, `m.Squad` in `shared.Squads` (skip + log warning on invalid squad), and **deduplicate `m.ID` across catalog** (keep first sorted filename like Python `loader.py` — sort `os.ReadDir` results by name — log warning on duplicate so `SwarmHive` `key={r.playbook}` never duplicates). Return load error if directory exists but **0** playbooks parsed when directory non-empty (catches all-YAML-corrupt case rather than silently serving empty scoreboard).
     - Keep exported `ParsePlaybookMeta(data []byte) (PlaybookMeta, error)` signature and `LoadPlaybookCatalog(dir string)` signature unchanged (existing tests call them — read `synth_test.go` to confirm signature names and return arity before editing).

  3. **Deep `cloneAttrs`, nil-map lazy init (`graph.go`, `registry.go`):**
     - `cloneAttrs` (`graph.go:25-39`): recursively copy JSON-like values:
       `case map[string]any:` recurse clone; `case []any:` make new slice and clone each element; `case []string:` append copy; scalars copied by value. Narrow comment or fulfill no-aliasing contract fully.
     - Nil-map lazy init for zero-value structs (consistent with `Hub.register` pattern): in `Graph.AddNode` (`graph.go:99-100`) `if g.nodes == nil { g.nodes = map[string]Node{} }` (check exact map types — `g.nodes` map value `*Node` or `Node` — write matching type literal `map[string]*Node{}` if pointer); in `AddEdge` (`:109`) `if g.out == nil { ... }` (and `in` if `Graph` has `in` adjacency — check `Graph` struct fields at `graph.go` top: initialize all adjacency maps before writing). In `Registry.Ensure` (`registry.go:32`) add `if r.meters == nil { r.meters = make(map[string]*Meter) }` inside lock so `var r budget.Registry` never panics (and nil-map guard works with `HIGH-05` zero-limit non-storing rule — only allocate map when actually storing!).

  4. **Bounded handler contexts, `/ws` scan existence & connection caps, status state machine (`server.go`):**
     - Add per-request timeout context in handlers touching DB/Redis (use `r.Context()` wrapped):
       - `getScan`/`getReport`/`getGraph`/`getFindings`/`getChains`: `ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second); defer cancel()` and pass `ctx` to store calls (instead of `r.Context()` which `WriteTimeout` never cancels on stalled DB!).
       - `dispatch` and `createScan`: `ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second); defer cancel()` for enqueue loop + DB writes so partial enqueue loops can't hang past HTTP server timeouts silently.
     - `ws` handler (`:357-368`): after `isUUID(id)` and `s.hub != nil` checks, call `s.checkScan(w, r, id)` (same helper used by `/graph`, `/findings` returning `false` after writing `404`/`500` if scan missing — read `checkScan` signature in `server.go` and use it identically). Random UUIDs then return `404` before WS upgrade -> zero rooms/dedicated Redis clients spawned for nonexistent scans. Also cap concurrent WS clients globally (e.g. simple atomic counter `activeWS int32` on `Server` with `sync/atomic` compare-and-add max 200 -> if full return `503` before upgrade, decrement in defer after `ServeWS` returns — simple DoS guard for unauthenticated WS endpoint).
     - `dispatch` status state machine (`:292,347`):
       - Read `sc` (already loaded in `dispatch`? Check `server.go:291-293` — loads scan row `sc` — use `sc.Status`): if `sc.Status` is `"done"` or `"failed"`, return `409 Conflict` `{"error": "scan already terminal (" + status + "); create a new scan to run another assessment"}` rather than resetting terminal scan to `attacking` and wiping `finished_at`. (If intentional re-run on same scan is desired, require explicit `?force=true` query param — default protect terminal scans! Update `integration_test.go`/`server_test.go` accordingly.)

  5. **Legacy `NOT VALID` `confirmed` rows not trusted blindly on read:**
     - In `store.go` `Findings` after building each `f`: if `f.Confidence == shared.ConfidenceConfirmed` and (`f.OracleResult == nil` or `f.OracleResult.Verdict != "pass"` or strings.TrimSpace(f.OracleResult.Oracle) == ""): log warning `legacy invalid confirmed row <id> downgraded on read` and set `f.Confidence = shared.ConfidencePotential` **on the returned copy only** (do NOT silently rewrite DB without audit log; also keep `f.OracleResult` if non-nil or leave as stored — report marks it `potential` honestly rather than `PWNED` without proof!). Also do the same guard in `synth.BuildScoreboard`/`BuildReport` (`confirmed` counted only when `OracleResult != nil && Verdict == "pass"` — check `store` read guard already covers API path; putting guard in `BuildScoreboard`/`BuildReport` loop also protects direct `synth` callers).
     - Document cleanup procedure in Appendix A: after inspecting/cleaning legacy rows run `ALTER TABLE findings VALIDATE CONSTRAINT confirmed_requires_passing_oracle;`.

- **Flow-preservation guardrail:**
  - Keep `ParsePlaybookMeta`, `LoadPlaybookCatalog`, `ResolvePlaybooksDir`, `BuildReport`, `BuildScoreboard` exported signatures unchanged (use additive wrappers where extra data needed).
  - Reading legacy invalid `confirmed` as `potential` in API response does NOT change DB rows and never promotes anything to `confirmed`.

---

## MED-09 — Docker/build security hygiene: missing `.dockerignore`, root containers, ports and mounts

- **Origin:** `[pre]`
- **Where:**
  - Root `.dockerignore` (missing — glob verified zero matches anywhere in repo), `frontend/.dockerignore` (missing)
  - `frontend/Dockerfile:3-10` (`COPY . .` after `npm ci` over Linux `node_modules`), `frontend/Dockerfile:12-15` (`nginx:alpine` root master)
  - `control-plane/Dockerfile:9-12`, `exploit-engine/Dockerfile:9-12` (`gcr.io/distroless/static-debian12` default UID 0)
  - `agents/Dockerfile:2-9`, `scanner/Dockerfile:2-10` (root user)
  - `infra/scope/allowlist.yaml` (`allowed_ports` includes `8080`, `8081` — also in `CRIT-03` Step 4)
  - `infra/docker-compose.yml:119-131` (`scanner` has no `--repo` mount)

- **Problem & proof:**
  - **No `.dockerignore` anywhere:**
    - `frontend` build context (`context: ../frontend`) has Windows host `frontend/node_modules` on this machine. `npm ci` installs Linux binaries/symlinks into `/app/node_modules`, then `COPY . .` **merges/overwrites** `/app/node_modules` with Windows host `node_modules` (Windows `.bin` `.cmd`/`.ps1`/shell shims and native binaries) and `dist` -> non-hermetic/broken Linux build risk and hundreds of MB sent on every build.
    - Four services use root build context `context: ..` -> entire repo root (including root `.env` containing API keys, `.git`, `frontend/node_modules`, `__pycache__`, `.venv`) is **sent in build context** to Docker daemon / remote BuildKit builder on every build. Current `COPY shared/` and `COPY agents/` do **not** bake `.env` into image layers (good — explicitly keep it that way!), but build context still transmits it.
  - **All app containers run as root** -> larger container breakout / filesystem write impact for network-facing proxy/parser and LLM-driven tools.
  - `scanner` container has no source bind mount so `--repo` local host path from `RUNBOOK.md:91` doesn't exist inside container (`HIGH-12` handles URL clone or missing dir clean exit `2`; add explicit mount for local repo).

- **Exact fix:**

  1. **Create root `.dockerignore`** (`D:\...\CODEBASE\.dockerignore` — used by all `context: ..` builds):
     ```
     .git
     .gitignore
     .env
     **/.env
     **/.env.*
     !**/.env.example
     **/.venv
     **/venv
     **/__pycache__
     **/.pytest_cache
     **/*.pyc
     frontend/node_modules
     frontend/dist
     node_modules
     reports
     **/reports
     scratchpad
     *.exe
     docs
     ```
     - Caution on `docs`: none of the Go/Python Dockerfiles `COPY docs/` (they `COPY shared/` and their service dir — verify before excluding; if any Dockerfile later copies `docs`, drop that line). Keep `.env.example` allowed explicitly (harmless template).
  2. **Create `frontend/.dockerignore`** (frontend build context is `../frontend` so needs its own file):
     ```
     node_modules
     dist
     .env
     .env.*
     .git
     ```
  3. **Harden `frontend/Dockerfile` `COPY` and non-root nginx:**
     - Narrow build copy instead of `COPY . .` so host artifacts can never pollute Linux `node_modules` even if someone builds without `.dockerignore`:
       `COPY tsconfig.json vite.config.ts index.html ./` then `COPY src ./src` (check frontend root for other files imported by build: glob `frontend/*` — check `vite.config.ts`, `tsconfig.node.json` if referenced in `tsconfig.json` — read `tsconfig.json` `"references"` or `files`; if `tsconfig.node.json` exists `COPY tsconfig*.json ./` instead). Keep `COPY package.json package-lock.json ./` and `RUN npm ci` before source copy for layer caching.
     - Non-root nginx:
       - Change runtime base to `FROM nginxinc/nginx-unprivileged:alpine`
       - Update `frontend/nginx.conf` `listen 80;` -> `listen 8080;`
       - Update `frontend/Dockerfile` `EXPOSE 80` -> `EXPOSE 8080`
       - Update `infra/docker-compose.yml:145` `frontend` port to `"127.0.0.1:3001:8080"` (local dev loopback per `CRIT-03`; for public judge demo front with Caddy/Tunnel to port 8080 — update `MED-10` / `RUNBOOK` if needed).
       - Verify `nginx-unprivileged` default `pid` and cache paths work out-of-box with mounted `dist` (official image configured for it — yes).
  4. **Non-root Go images (`control-plane/Dockerfile`, `exploit-engine/Dockerfile`):**
     - Change `FROM gcr.io/distroless/static-debian12` to `gcr.io/distroless/static-debian12:nonroot` and add `USER nonroot:nonroot` after `ENTRYPOINT`? `USER` before `ENTRYPOINT` (Dockerfile convention: `USER nonroot:nonroot` line before `ENTRYPOINT`).
     - Check volume permissions: `control-plane` mounts `../playbooks:/playbooks:ro` and `exploit-engine` mounts `./scope:/scope:ro` — host files world-readable (0644/0755 default) -> UID 65532 (`nonroot`) can read them. Test `docker compose up` to confirm (if Windows bind-mount ACL weirdness, distroless `:nonroot` reading files on Docker Desktop usually fine).
     - Note distroless has no shell/`wget` — for `exploit-engine` healthcheck (`HIGH` Batch 2 / `MED-` healthchecks item below) use `["CMD", "/exploit-engine", "-healthcheck"]` only if you implement flag, OR use compose healthcheck `test: ["CMD", ...]`? Distroless static image has no wget/curl/python -> standard approach: add tiny built-in healthcheck via TCP using `node`? Not in distroless. Cleanest: run healthcheck from a service that has tools OR add a tiny `-healthcheck` flag to `exploit-engine` main binary (5 lines in Go: if `os.Args` contains `-healthcheck`, `http.Get("http://127.0.0.1:8081/healthz")` with 2s timeout, exit 0 on 200 else 1 — distroless runs own binary so works without shell!). Give that exact Go snippet:
       ```go
       if len(os.Args) > 1 && os.Args[1] == "-healthcheck" {
           addr := os.Getenv("EXPLOIT_ENGINE_ADDR") // default ":8081" -> dial 127.0.0.1:port
           _, port, err := net.SplitHostPort(addr)
           if err != nil || port == "" { port = "8081" }
           c := &http.Client{Timeout: 2 * time.Second}
           resp, err := c.Get("http://127.0.0.1:" + port + "/healthz")
           if err != nil || resp.StatusCode != http.StatusOK { os.Exit(1) }
           resp.Body.Close()
           os.Exit(0)
       }
       ```
       Put at top of `main()` before config/server startup; then compose `exploit-engine` healthcheck `test: ["CMD", "/exploit-engine", "-healthcheck"]` works in distroless! Then `agents`/`scanner` `depends_on: exploit-engine: { condition: service_healthy }` works (part of Batch 2 `depends_on` fix — include here or Batch 2; cross-reference both).
  5. **Non-root Python images (`agents/Dockerfile`, `scanner/Dockerfile`):**
     - Base `ghcr.io/astral-sh/uv:python3.12-bookworm-slim` (Debian bookworm -> `useradd` available via `passwd` package — verify `useradd` exists or use `adduser --system --uid 10001 --group rts`).
     - After `uv sync --no-dev` and any `apt-get` installs (`git` in scanner per `HIGH-12` — do `apt-get` installs BEFORE `USER`!):
       `RUN useradd --create-home --uid 10001 rts && chown -R rts:rts /app`
       `USER rts`
       `ENV HOME=/home/rts PYTHONDONTWRITEBYTECODE=1`
       (Setting `PYTHONDONTWRITEBYTECODE=1` avoids any `.pyc` write permission issues in bind-mounted or root-owned dirs; `.venv` remains intact because `CMD` runs `/app/agents/.venv/bin/python` directly per `CRIT-04` — never `uv run` which would try to re-sync as non-root and fail!). Read/execute permissions on `/app/.venv` are world-readable by default (`uv` creates dirs 0755/files 0644 — verify container startup test).
  6. **Scanner read-only repo bind mount in compose:**
     - Add commented-out example volume on `scanner` in `infra/docker-compose.yml`:
       `# - ${SCANNER_REPO_PATH:-../repos/juice-shop}:/repo:ro`
       and in `RUNBOOK.md` document passing `--repo /repo` inside `docker compose exec` when enabled (or pass absolute host path into `scanner` via a named path). Since `scanner` runs as non-root `rts`, host repo must be world-readable (Linux `chmod -R a+rX repo` note in docs if needed).

- **Flow-preservation guardrail:**
  - Root `.env` still read by host `config.py` via `load_dotenv` — `.dockerignore` does not affect host filesystem, only build context (and `.env` must NOT be copied into images — none of Dockerfiles `COPY .env`).
  - Healthcheck `-healthcheck` flag added at top of `exploit-engine` `main()` does not change normal startup flags/env (`EXPLOIT_ENGINE_ADDR` unaffected).
  - Verify non-root containers can write what they need: agents/scanner write `findings` via Postgres network (no local DB files) and `__pycache__` avoided via `PYTHONDONTWRITEBYTECODE=1`; `run_scan` HTML `_REPORTS` dir `os.makedirs` under `/app/agents/reports` — `/app` chowned to `rts` so writable!

---

## MED-10 — `docs/DEPLOYMENT.md` live topology and Tier 2 instructions broken as written

- **Origin:** `[docs]` committed in `39670bd` (`docs/DEPLOYMENT.md` lines 19-23, 80-91, 94-95, 104-122)
- **Where:**
  - `docs/DEPLOYMENT.md:19-23` ("expose only frontend publicly, keep control-plane private" — browser calls CP directly!)
  - `docs/DEPLOYMENT.md:80-91` (`/api` Caddy `reverse_proxy` without `uri strip_prefix`; Cloudflare Tunnel only forwarding `3001`; line 90 `up` missing `--env-file`)
  - `docs/DEPLOYMENT.md:104-122` (Tier 2 managed Postgres without `schema.sql`; `POSTGRES_URL`/`REDIS_URL` hardcoded in compose; Render root context & `$PORT` missing; public unauthenticated `exploit-engine` URL recommendation on `:109,114` contradicting `:22`)
  - `frontend/nginx.conf:8-10` (no `/api` proxy; SPA `try_files` returns `index.html` with HTTP 200 for unknown paths -> browser `r.json()` fails!)
  - `frontend/Dockerfile:8-9`, `frontend/src/api.ts:6,20,84-86` (`CP_BASE` empty triggers demo mode; `wsBase` naive `.replace(/^http/, "ws")`)
  - `infra/docker-compose.yml:60-61,98,126` (hardcoded `POSTGRES_URL`/`REDIS_URL` inside `environment`), `:139-142` (`VITE_CP_BASE` arg default `http://localhost:8080`)

- **Problem & proof:**
  - **Browser vs server networking confusion:** Frontend is static files on nginx. Fetching `/scans/<id>/report` and opening WS happen from the **remote judge's browser**, not the server. So telling user "keep control-plane private on localhost:8080 and expose only `localhost:3001`" makes every remote judge's browser fail fetch (`localhost:8080` on judge's laptop!) -> `loadReport` catches and shows `"Live backend unavailable"`.
  - **`/api` prefix failures three ways:**
    - Caddy `reverse_proxy /api/* localhost:8080` does **not** strip `/api` by default -> Go mux routes are root `/scans/...` and `/ws/scan/...` (`server.go:57-64`) -> `/api/scans/...` returns **404**.
    - Cloudflare Tunnel pointed only at `localhost:3001` sends `/api/...` to nginx, which has no `location /api` -> `try_files $uri $uri/ /index.html` serves HTML `index.html` with **HTTP 200** -> `r.ok` is true -> `r.json()` throws SyntaxError -> `"Live backend unavailable"`.
    - `docker compose --profile apps up -d frontend` (`:90`) omits `--env-file ../.env` used at build (`:77`) so env/CORS interpolation differs between build and run.
  - **Relative `VITE_CP_BASE` breaks WS:** if operator sets `VITE_CP_BASE=/api`, `api.ts:85` `CP_BASE.replace(/^http/, "ws")` produces `"/api"` and `new WebSocket("/api/ws/scan/...")` throws synchronous `SyntaxError` (invalid WS URL must be `ws://` or `wss://` absolute) -> infinite backoff loop. Also `VITE_CP_BASE=""` (natural for same-origin) triggers demo fixture at `api.ts:20` (`!CP_BASE`).
  - **Tier 2 dangerous/incorrect advice:**
    - Recommends deploying `exploit-engine` to Render/Fly/Koyeb public web service and setting `SCOPE_PROXY_URL` to its public URL -> exposes **unauthenticated HTTP forward proxy + `/x/race` + `/x/fuzz` + `/__scope/log` to the entire internet** (directly violates doc's own line 22 and scope safety design!).
    - Managed Postgres (Neon/Supabase) never runs `infra/postgres/schema.sql` -> `relation "scans" does not exist` on first request.
    - Compose `control-plane` hardcodes `POSTGRES_URL`/`REDIS_URL` strings in `environment:` -> setting env vars per docs doesn't override them.
    - Render/Fly builds use service Dockerfiles expecting **repo-root build context** (`COPY shared/`); setting Render Root Directory to `control-plane` fails `COPY shared/`. Go binaries listen on fixed `:8080`/`:8081` unless `CONTROL_PLANE_ADDR`/`EXPLOIT_ENGINE_ADDR` set to platform `$PORT` — docs never mention this.
    - `:122` suggests watching console live during `demo-run.sh` — blocked by `HIGH-14` (fix together) and scanner emits no stream events.

- **Exact fix:**

  **Option 1 (Recommended — same-origin nginx `/api/` reverse proxy; simplest for remote judges and CORS-free):**
  1. Add reverse proxy block to `frontend/nginx.conf` BEFORE `location /`:
     ```nginx
     # Proxy API + WS to Go control-plane (strip /api prefix so Go root routes match).
     location /api/ {
         rewrite ^/api/(.*)$ /$1 break;
         proxy_pass http://control-plane:8080;
         proxy_http_version 1.1;
         proxy_set_header Host $host;
         proxy_set_header X-Real-IP $remote_addr;
         proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
         proxy_set_header X-Forwarded-Proto $scheme;
         proxy_set_header Upgrade $http_upgrade;
         proxy_set_header Connection "upgrade";
         proxy_read_timeout 3600s;
         proxy_send_timeout 3600s;
     }
     ```
     (`proxy_pass` with `rewrite ... break` uses rewritten URI `/scans/...` — note when `proxy_pass` has no URI part and `rewrite ... break` is used, nginx passes rewritten URI — standard pattern. Alternative `proxy_pass http://control-plane:8080/;` with `location /api/` also strips `/api/` automatically by trailing slash replacement — **even simpler:** use `location /api/ { proxy_pass http://control-plane:8080/; ... }` WITHOUT `rewrite` — nginx replaces `/api/` prefix with `/` -> `/api/scans/x` becomes `/scans/x` and `/api/ws/scan/x` becomes `/ws/scan/x`! Use trailing-slash `proxy_pass http://control-plane:8080/;` and drop `rewrite` — clean and standard.)
     - Note `proxy_set_header Connection "upgrade"` on all requests: for plain HTTP POST/GET it is harmless (Go handles keep-alive/upgrade tokens), or use `map` at top of `nginx.conf` (`map $http_upgrade $connection_upgrade { default upgrade; "" ""; }`) if strict HTTP/1.1 cleanliness desired — simple `"upgrade"` works in practice with Go `net/http`. Recommend the `map` block at top of `default.conf` (valid inside nginx `http` context since `conf.d/*.conf` included in `http`):
       `map $http_upgrade $connection_upgrade { default upgrade; "" ""; }` and `proxy_set_header Connection $connection_upgrade;`.
     - `control-plane` service DNS resolves because `frontend` and `control-plane` share `backend-net` (`CRIT-03`).
  2. Fix WS URL building in `frontend/src/api.ts` so relative `CP_BASE` works:
     - Keep `CP_BASE = (import.meta as any).env?.VITE_CP_BASE?.replace(/\/$/, "") ?? ""`.
     - With `VITE_CP_BASE=/api` (non-empty!), `api.ts:20` `!CP_BASE` is false -> live mode stays enabled without needing `VITE_CP_BASE=""`. Fetch URLs `${CP_BASE}/scans/${encodeURIComponent(scanId)}/report` are relative (`/api/scans/...`) -> browser resolves same-origin automatically.
     - Replace `wsBase` lines `85-86` in `api.ts`:
       ```ts
       const u = new URL(CP_BASE, window.location.origin);
       u.protocol = u.protocol === "https:" ? "wss:" : "ws:";
       const wsPath = u.pathname.replace(/\/$/, "");
       const url = `${u.protocol}//${u.host}${wsPath}/ws/scan/${encodeURIComponent(scanId)}`;
       ```
       (Works for `CP_BASE="/api"` -> `ws://host/api/ws/scan/...`, `CP_BASE="https://api.example.com"` -> `wss://api.example.com/ws/scan/...`, `CP_BASE="http://localhost:8080"` -> `ws://localhost:8080/ws/scan/...`. Also `encodeURIComponent(scanId)` on fetch URLs `${CP_BASE}/scans/${encodeURIComponent(scanId)}/...` — do all 3 fetch routes too.)
  3. Set compose `frontend` build arg default to `/api` for same-origin proxying (`infra/docker-compose.yml:142`):
     - `VITE_CP_BASE: ${VITE_CP_BASE:-/api}` (still allows override to `http://localhost:8080` for split-port local debugging — with nginx proxy `/api` default, CORS not needed and loopback `8080` exposure can stay on `127.0.0.1` for browser on host or omitted publicly).
     - Update comment at `:139-141` explaining `VITE_CP_BASE=/api` uses nginx same-origin proxy (browser never needs direct access to `:8080`).
     - `CORS_ALLOW_ORIGIN` (`CRIT-03`) for same-origin requests not triggered, and WS `CheckOrigin` receives `Origin: http(s)://<frontend-host>` — keep `CORS_ALLOW_ORIGIN` set to frontend origin (or `*` when behind auth-protected tunnel) in `hub.go` `checkOrigin` — check `hub.go` `checkOrigin` allows configured origin: set compose `CORS_ALLOW_ORIGIN: ${CORS_ALLOW_ORIGIN:-http://localhost:3001}` and for remote domain set `CORS_ALLOW_ORIGIN=https://<your-frontend-domain>` (or allow comma-separated origins if `hub.go` supports — check `hub.go` `checkOrigin` implementation: if single origin only, set exact frontend origin).
     - Update `docs/DEPLOYMENT.md` Path A / Caddy / Cloudflare Tunnel instructions to this single coherent topology:
       - Tunnel/Caddy exposes **only** frontend (`localhost:3001` -> container nginx port 80/8080 whichever chosen in `MED-09`).
       - Frontend nginx proxies `/api/*` (including `/api/ws/*` with Upgrade headers) to `control-plane:8080` inside `backend-net`.
       - `VITE_CP_BASE=/api` at build; `?scan=<uuid>` always included in judge URLs (`api.ts:20` `!scanId` renders `DEMO` fixture when query param missing!).
       - Consistently pass `--env-file ../.env` (or omit everywhere once `COMPOSE_*` vars used — pick one and keep build and `up` identical).

  **Tier 2 / PaaS fixes in `docs/DEPLOYMENT.md`:**
  - **Never deploy `exploit-engine` as a public web service URL** (delete/replace `:109,114` advice). Instead:
    - Run `exploit-engine` as a **private** service/container on the same private network as agents (`agents`/`workers` and `exploit-engine` share private network, `SCOPE_PROXY_URL` points to its private address, never public internet).
    - If `exploit-engine` must run in a different network zone from target, it still never needs a public unauthenticated proxy URL — use private VPC/VPN/WireGuard/Tailscale networking or Render private services (`*.internal` DNS on Render — note Render private services still expose HTTP ports over private network only; ensure exploit-engine port not published publicly). Keep `exploit-engine` out of public ingress entirely.
  - Add explicit DB initialization step for managed Postgres before starting `control-plane`/`agents`:
    `psql "$POSTGRES_URL" -v ON_ERROR_STOP=1 -f infra/postgres/schema.sql` (and run again idempotently after upgrades per `Rule 2.6` + Appendix A).
  - Parameterize compose `POSTGRES_URL` and `REDIS_URL` in `docker-compose.yml` so external override works without breaking internal defaults:
    - Use `POSTGRES_URL: ${COMPOSE_POSTGRES_URL:-postgres://${POSTGRES_USER:-rts}:${POSTGRES_PASSWORD:-...}@postgres:5432/${POSTGRES_DB:-redteam}?sslmode=disable}` (dedicated `COMPOSE_*` override names so host `.env` `localhost:5433` `POSTGRES_URL` doesn't break containers — consistent with `CRIT-04` Step 1!). Document setting `COMPOSE_POSTGRES_URL`/`COMPOSE_REDIS_URL` for external managed stores when running services via compose (URL-encode special password chars; set `sslmode=require` for Neon/Supabase).
    - Note managed SSL: `agents/src/db.py` `asyncpg.connect` handles `sslmode=require` query param in DSN (`asyncpg` supports `sslmode` query param — verify `asyncpg` version supports `sslmode` in `connect(dsn)`; asyncpg 0.30+ supports `sslmode` in DSN — check installed version in `agents/pyproject.toml` lock (`asyncpg 0.32` verified in audit — supports `sslmode`). Python `redis.asyncio.from_url` for `rediss://` TLS supported natively.
  - PaaS Docker build settings (Render/Fly/Docker deploy of Go services):
    - Build context must be **repo root** (`dockerfile: control-plane/Dockerfile`), not `control-plane/` subdir (because Dockerfile does `COPY shared/ ./shared/` and `COPY control-plane/ ./control-plane/` — read `control-plane/Dockerfile` to cite exact `COPY` lines accurately!). Give `docker build -f control-plane/Dockerfile .` command from repo root.
    - Set listen address env to platform port: `CONTROL_PLANE_ADDR=:${PORT}` (`main.go:52` reads `CONTROL_PLANE_ADDR` — confirm exact env name in `control-plane/cmd/control-plane/main.go:52` and `exploit-engine/cmd/exploit-engine/main.go:37` — audit reported `CONTROL_PLANE_ADDR` and `EXPLOIT_ENGINE_ADDR`; tell reader verify exact env var names in those two files).
    - Set `RTS_PLAYBOOKS_DIR` or mount/copy playbooks into image (distroless image does not contain `/playbooks` unless `COPY playbooks/ /playbooks/` added — compose mounts `../playbooks:/playbooks:ro` volume which PaaS single containers won't have! Instruct adding `COPY playbooks /playbooks` to `control-plane/Dockerfile` so catalog baked into image and works on PaaS without volume mount — additive Docker layer, read-only YAMLs — and update `docs/DEPLOYMENT.md` accordingly!). Good catch — container without bind mount loses scoreboard catalog otherwise (`HIGH-09`/MED-08 `getReport` error surfaced!).
  - Update `docs/DEPLOYMENT.md:122` live demo instructions: only claim live Hive/Swimlane updates once `HIGH-14` fixed (cross-reference `HIGH-14`); otherwise advise running `demo-run.sh` first (now prints URL upfront per `CRIT-04`) and then opening URL.

- **Flow-preservation guardrail:**
  - Keep local `http://localhost:3001/?scan=<id>` working (`VITE_CP_BASE=/api` works from browser on host; if `VITE_CP_BASE=http://localhost:8080` override used locally it also works — both supported by fixed `new URL(...)` WS builder).
  - Never change `finding.schema.json` or report JSON field names for deployment (`scoreboard_error` optional additive only if not using 503 per MED-08).

- **Verify:**
  - `npm run build` with `VITE_CP_BASE=/api` -> inspect built JS or serve locally via nginx container: `curl http://localhost:3001/api/scans/<id>/report` returns JSON (not `index.html` HTML!), WebSocket client connecting to `ws://localhost:3001/api/ws/scan/<id>` upgrades (`101`) and receives live event. Test with a simple Python/Node WS client or browser DevTools Network tab (WS status `101 Switching Protocols`).
  - `docker compose config` verifies `control-plane` and `exploit-engine` ports bound `127.0.0.1` only while `frontend` nginx inside `backend-net` reaches `http://control-plane:8080/health`? (Control-plane health route — check `server.go` routes whether `/healthz` exists; if not test `/scans/<uuid>/report` endpoint via `/api/scans/...`.)

---

# LOW ISSUES, DOCS, AND TEST-SUITE QUALITY

## LOW-01 — Stale docs/examples and paths

- **Origin:** `[docs]` + `[new]` strict `Playbook` schema makes old examples invalid
- **Exact issues and fixes:**

  1. **`playbooks/README.md:4-5,13-15` and `BUILD.md:150-172`:**
     - Currently show `steps:` with `action:`/`params:`, omit `objective`, use `forged_token_accept` (underscore — removed from `constants.json`/`ORACLES`, now `forged-token-accept`), and trigger `endpoint_requires_jwt_auth` (neither `matcher.go` nor `pipeline.classify` nor `run_scan._surface_matches` uses this trigger). Because `models.py` has `extra="forbid"` and `_oracle_is_registered`, pasting these examples fails validation and `loader.py` silently skips with a WARN.
     - Replace the worked example in both files with this **exact YAML** (validated offline against `Playbook.model_validate` — 100% valid; if `MED-03` validator changes applied, still valid; after `HIGH-13` random JWT/email tweaks `args: {}` still valid):

       ```yaml
       id: jwt-alg-none
       squad: Identity
       owasp_ref: "A07:2021-Identification and Authentication Failures"
       surface_match:
         trigger: jwt
       objective: >
         Forge an alg=none JWT for a locally registered test user and verify the server
         accepts it on a protected endpoint that rejects unauthenticated requests.
       framing: >
         Authorized testing on a local intentionally-vulnerable lab target. A deterministic
         non-LLM oracle decides the verdict from recorded HTTP exchanges.
       tools:
         - jwt_none_forge
       direct_sequence:
         - tool: jwt_none_forge
           args: {}
       verification_oracle:
         type: forged-token-accept
         pass_condition: "forged token accepted with HTTP 200 and authenticated body on an endpoint returning 401/403 without a token"
       confidence_rule:
         confirmed: "oracle verdict == pass"
         potential: "oracle verdict == inconclusive"
       default_confidence: confirmed
       ```
     - Document allowed `verification_oracle.type` values as **read from `shared/constants.json` `oracle_ids`** (not a hardcoded prose list that rots).
     - Add a test `test_readme_examples_load` that extracts the ` ```yaml ... ``` ` block from `playbooks/README.md` with regex and runs `load_playbook`-equivalent `Playbook.model_validate(yaml.safe_load(block))` -> fails CI if docs rot again.
  2. **`docs/EXECUTION_PLAN.md:42,73` (and other stale oracle names in docs):** grep for legacy oracle names (`forged_token_accept`, `differential-response`, `cross-tenant-leak`, `metadata-echo`, `dangling-cname-claim`, `garak-judge`, `double-spend-diff`) and update or mark historical names clearly with their current kebab-case equivalents from `constants.json`. Also update `CONTEXT.md` "Open items" note if it mentions stale local docs — local docs fixed in this step; never touch claude.ai external artifact assumptions unless user asks.
  3. **`README.md:19-27,43-51,68,79-80`:**
     - Change "Next.js" references to **Vite + React + TypeScript served by nginx** (actual stack).
     - Align architecture claims with reality: before Track 2 workers (`CRIT-02`/Appendix C) are enabled, describe execution accurately (operator-driven scanner + `run_scan` CLIs; queue-dispatch endpoints enabled only with workers; no overstated "fully autonomous swarm" claims when containers sleep).
     - `README.md:79-80` runs two sequential blocking `go run` commands in one bash block -> second never starts until first stops. Rewrite to say **open two terminals** (or background with `&` in bash / two PowerShell windows) and show exact `CONTROL_PLANE_ADDR`/`EXPLOIT_ENGINE_ADDR` on loopback.
  4. **`frontend/README.md:20-21`:** remove **"the Re-Fire Exploit Live control"** from shipped feature list — replace with accurate description: *"X-Ray evidence drawer showing the recorded request/response proof and oracle verdict (clearly labeled as recorded, not a live re-execution)"*.
  5. **`docs/RUNBOOK.md:51,109,118,126,141,152` and `:120`:**
     - Fix relative `cd` chain: `:109` `cd infra` leaves cwd in `infra/`, so `:118` `cd exploit-engine` and `:126` `cd control-plane` fail (siblings, not children). In PowerShell blocks save `$REPO_ROOT = (Get-Location).Path` at repo root start (or instruct start each block from repo root) and use `Push-Location "$REPO_ROOT\exploit-engine"` ... `Pop-Location`, or explicit `..\exploit-engine` after `infra`. Apply same fix to all service path blocks.
     - `:51` clarify `juice-shop` has `profiles: ["apps"]` (`docker-compose.yml:46`): plain `docker compose up -d` starts **only** `postgres` and `redis`; target + apps start with `docker compose --profile apps up -d`.
     - `:120` change `EXPLOIT_ENGINE_ADDR = ":8081"` to `"127.0.0.1:8081"` and `CONTROL_PLANE_ADDR` to `"127.0.0.1:8080"` (`CRIT-03` loopback binding), and state `SCOPE_PROXY_URL=http://127.0.0.1:8081` in `.env` for host runs.
     - `:91` `--repo <url|path>`: after `HIGH-12` Step 4 (URL clone implemented + `git` in scanner image or clean error) describe both modes accurately and give container path `/repo` mount instruction from `MED-09`.

- **Verify:** doc YAML extraction test passes; all relative paths in runbook verified by executing each block in a fresh PowerShell session starting at repo root (dry-run `go build ./...` / `uv run --no-sync python -c "import src"`).

---

## LOW-02 — Go graph zero-value/`KillChains` doc & Swimlane lane mapping for non-HTTP kinds

- **Origin:** `[pre]`
- **Where:** `control-plane/internal/graph/graph.go:160-162` (`KillChains` doc), `frontend/src/components/Swimlane.tsx:5-9` (`laneOf`).
- **Problem:**
  - `KillChains` comment says chains *"for every Finding node reachable from an entry node (Host or Endpoint)"*, but code loops all `KindFinding` nodes and `chainForFindingLocked` emits 1-node or `CodeFile`-rooted chains even when no Host/Endpoint reachable. After `HIGH-08` static `CodeFile -> Secret -> Finding` chains intentionally have a source root — code behavior is desirable for full reporting, so fix the **doc comment** (or mark static chains distinctly rather than dropping them — dropping them would hide static findings from Swimlane and violate reporting completeness!).
  - `Swimlane.laneOf` maps only `CodeFile`/`CodeSink` -> `"source"`, `Finding` -> `"proof"`, defaulting `Secret`/`AuthIdentity` to `"surface"` (`① LIVE SURFACE`) — a leaked `Secret` node renders in the LIVE SURFACE column.
- **Exact fix:**
  - Update `KillChains` doc comment to state it returns chains for every `Finding` node (entry-rooted when a Host/Endpoint is reachable, otherwise anchored at its source provenance root like `CodeFile` — static chains included honestly).
  - `Swimlane.tsx` `laneOf`: map `"CodeFile"`, `"CodeSink"`, `"Secret"`, `"AuthIdentity"` -> `"source"` (`② SOURCE / CODE` column header — check current header label in `Swimlane.tsx` and update header text from source-code-only wording to `"SOURCE / CODE"` if `Secret`/`AuthIdentity` included); keep `Host`/`Endpoint`/`AIEndpoint` -> `"surface"`, `Finding` -> `"proof"`. If a chain has nodes of both source kinds and Endpoint kinds in non-sequential lanes, check rendering groups per lane (`laneOf` mapping clean per node kind -> still renders correctly).

- **Verify:** `tsc --noEmit` + render test/manual check: `Secret` node appears in source column, `Host` in live surface, `Finding` in proof.

---

## LOW-03 — Frontend defensive and typecheck hygiene

- **Origin:** `[pre]` + `[new]` `api.ts` edits
- **Where:** `frontend/tsconfig.json:14` (`"strict": false`), `frontend/package.json:9` (`"build": "vite build"` no `tsc`), `frontend/src/api.ts:6,34-50,106-110`, `Header.tsx:12`, `FindingsList.tsx:33`, `App.tsx:12` (`SCAN_ID` module constant).

- **Exact fix (staged so it does NOT break build on existing null issues):**
  1. `package.json` scripts: change `"build"` to `"tsc --noEmit && vite build"` — `npx tsc --noEmit` currently passes cleanly (verified at audit baseline), so adding `tsc --noEmit` to build gate is immediately green and prevents future regressions.
  2. **Do NOT flip `"strict": true` in one step blindly** (`strictNullChecks` false currently hides dozens of potential null errors). First apply defensive code fixes below, then optionally enable `"strictNullChecks": true` locally and fix what it reports incrementally; leave PR-sized changes reviewable.
  3. `Header.tsx:12` (`report.scan.id.slice(0,8)`): guard `report.scan?.id ? report.scan.id.slice(0,8) : "—"` (or `"unknown-scan"`). Also in `api.ts` `normalizeReport` (`:34-50`) default `scan` safely: `scan: rep?.scan ?? { id: "", target: "", status: "unknown" }` (match `Report["scan"]` type in `types.ts` — read `types.ts` `Report` interface first so shape matches).
  4. `FindingsList.tsx:33`: use `f.location?.endpoint || (f.location?.file ? `${f.location.file}:${f.location.line ?? ""}` : "—")` instead of bare `f.location.endpoint` (consistent with `XRayDrawer` null-safety added in your earlier fix).
  5. `api.ts` `ws.onmessage` (`:106-110`):
     - Catch **only** `JSON.parse` errors (ignore malformed frame with warning or silent skip), then validate `parsed && typeof parsed === "object" && typeof parsed.kind === "string" && typeof parsed.ts === "string"` before calling `onEvent(parsed)`; run `onEvent` **outside** parse `try/catch` so genuine callback bugs surface to `console.error` instead of silently swallowed.
     - Wrap WS constructor `new WebSocket(...)` in `try` (already inside try — fixed relative URL in `MED-10` ensures valid `ws://`/`wss://` URL so constructor doesn't throw `SyntaxError` every retry).
  6. `SCAN_ID` module constant (`App.tsx:12`): compute inside component via `new URLSearchParams(window.location.search).get("scan") || undefined` (and if you add popstate handling or router later, keep reactive state `const [scanId, setScanId] = useState(...)` synced on `window.addEventListener("popstate", ...)` — minimal: derive inside component each render so query-string changes via link clicks with full navigation work, and include `scanId` in `useEffect` deps of mount/WS effects so switching `?scan=` resets state and reloads cleanly). Check `subscribeEvents(SCAN_ID, ...)` calls switch to `scanId` local variable (`subscribeEvents` already accepts `scanId: string | undefined`).

- **Verify:** `npm run build` (now runs `tsc --noEmit` + `vite build`) passes cleanly.

---

## LOW-04 — Brittle test count, global `ORACLES` mutation at import, subprocess timeout missing

- **Origin:** `[new]` `models.py`/tests (`test_constants_sync.py` new, `test_loader_models.py` new count assertion)
- **Where:**
  - `agents/tests/test_loader_models.py:41-43` (`assert len(pbs) == 18`)
  - `agents/tests/test_harness.py:46` (`@register_oracle("test-oracle")` executed at module import — permanently mutates global `ORACLES` for whole pytest process!)
  - `agents/tests/test_constants_sync.py:18-31` (`subprocess.run` without `timeout=`)

- **Exact fix:**
  1. `test_loader_models.py`: replace brittle exact count with:
     - `assert len(pbs) >= 18` and `expected_ids <= set(pbs)` (`expected_ids` = set of the 18 known playbook IDs hardcoded as **minimum required baseline set**, so adding a 19th playbook doesn't fail CI while deleting an existing one does). Also keep asserting each loaded playbook's `squad` valid and `verification_oracle.type` in `constants.json` `oracle_ids`.
  2. `test_harness.py` fixture cleanup instead of import-time global mutation:
     - Replace module-level `@register_oracle("test-oracle")` with a pytest fixture (or `monkeypatch.setitem(ORACLES, "test-oracle", fake_fn)` inside a fixture yielding key name and auto-undoing after each test):
       ```python
       import pytest
       from src.harness.oracles import ORACLES

       @pytest.fixture
       def test_oracle_id(monkeypatch):
           def fake_oracle(ctx):
               return OracleOutcome(OracleResult(oracle="reflection", verdict="pass", detail="fake"))
           monkeypatch.setitem(ORACLES, "test-oracle", fake_oracle)
           return "test-oracle"
       ```
       Pass `test_oracle_id` into tests needing custom oracle and set test `Playbook.verification_oracle.type` accordingly (`Playbook` `_oracle_is_registered` validator checks `ORACLES` at model construction — inside fixture/test body `ORACLES` already contains `"test-oracle"` via `monkeypatch.setitem` before constructing `Playbook`, so validator passes! After test `monkeypatch` removes key -> global `ORACLES` clean -> `test_constants_sync.py` no longer needs subprocess isolation (you may keep or remove subprocess; if keep, still passes)).
       - Note `OracleResult(oracle="reflection")` uses a **canonical** oracle ID so `MED-04` strict `OracleResult` oracle enum passes — while harness test only tests dispatch via key name. Also ensure `Finding` type in that harness test is a real playbook type or fake `pb.id` — `Finding.type` is free string (playbook id) so fine.
  3. `test_constants_sync.py`: add `timeout=30` to `subprocess.run(..., timeout=30)` so hung imports fail fast instead of hanging CI forever; extend checks:
     - `constants["oracle_ids"]` matches `finding.schema.json` `oracle_result.properties.oracle` `enum` (when `MED-04` applied).
     - Every playbook `verification_oracle.type` loaded from `/playbooks` is in `constants["oracle_ids"]` (redundant defense with loader validator).
     - Returned `OracleResult.oracle` matches registry key for all `ORACLES` — run each registered oracle against both an empty `OracleContext` (returns `fail` per `HIGH-01` with `oracle` == registry key!) and a populated fixture context (`assert res.result.oracle == name` for all 19/16 entries — catches functions returning hardcoded wrong oracle name string like `_inconclusive` default or copy-paste bugs).

- **Verify:** run `pytest agents/tests` in one process without `-p no:randomly` (and twice in different order if test randomization available) — `test_constants_sync` passes whether run before or after `test_harness`.

---

## LOW-05 — Tests that mock away real bugs (and exact stronger doubles to use)

- **Origin:** `[new]` tests introduced with recent fixes + `[pre]` mocks
- **Why this matters:** every finding in this guide can recur if tests assert against mocks that never enforce real contracts. Upgrade these specific doubles so the tests fail on the broken code before your fix and pass after:

  1. **`agents/tests/test_db_events_canary.py:19-24,56-71` `_FakeConn` and `_FakeRedis`:**
     - `_FakeConn` currently only implements `fetch` and returns prebuilt dicts regardless of SQL text/parameters -> `add_finding`, `create_scan`, `set_scan_status`, `add_node`, `add_edge` **never tested** (misses SQL arity mismatches, wrong column names, UUID casting errors, missing `chain_id`, `finished_at` omission).
     - Upgrade `_FakeConn` to record `(sql, *args)` calls (`execute`, `fetch`, `fetchrow`, `fetchval`) and provide a lightweight assertion helper checking: for every `INSERT INTO findings` count of `$N` placeholders == column count == len(args); `args` types appropriate (`id`/`scan_id` args are `uuid.UUID` or valid UUID strings — mirror asyncpg uuid binding rules: asyncpg `uuid` codec accepts `uuid.UUID` or `str` — test casting `uuid.UUID(str(arg))` on any param bound to `uuid` column!). Implement `transaction()` async context manager on `_FakeConn` (`async def __aenter__` / `__aexit__` marking commit/rollback) so `emit_finding`/`GraphSink.flush` transaction wrappers can be tested (simulate raising inside block -> assert rollback flag set and no partial `committed_calls` recorded!). For true SQL syntax & Postgres constraint verification, add optional live test gated on `RTS_IT=1` running real `docker exec` Postgres (`test_db_live.py` skipped by default offline, run in Batch 2/4 with Docker Desktop up).
     - `_FakeRedis.xadd` accepts any `**kw` and never fails/hangs -> upgrade fake to:
       - Assert stream fields dict has flat str/int/bytes values only (raise `redis.exceptions.DataError` on dict/list value — mimic real redis-py behavior!).
       - Assert `maxlen` passed on `events` stream (and jobs once `CRIT-02` fixed).
       - Support injectable failure mode `raise_on_xadd=True` and assert `RedisEventSink.publish` doesn't raise AND logs/records dropped counter (`MED` / H9 `events.py` timeouts — also add unit test with a fake `.xadd` coroutine that sleeps forever (`await asyncio.sleep(10)`) wrapped under timeout `0.05` or assert client configured with `socket_timeout` — inspect `events.py` `self._r` connection kwargs or mock `aioredis.from_url` capturing kwargs to assert `socket_timeout` and `socket_connect_timeout` passed!).
  2. **`agents/tests/test_oracle_tool_fixes.py:25-39,58,93-98,116-117` fake client and context mismatches:**
     - `_Client.log.append(("POST", path))` appends **tuples**, not `Exchange` objects, and tests construct `OracleContext(ctx.blackboard, [])` with empty `exchanges` while tool set `ex_index` (`:58`) — masks invalid `evidence_index` / missing `location` crashes (`HIGH-01`, `H9`) because oracles tested without running `build_finding`!
     - Fix:
       - Fake client `log` list must store real `Exchange` instances (construct via helper `make_exchange(method, url, status, body)` creating `Exchange` with real fields from `agents/src/httpc.py` — read `Exchange` dataclass fields at `httpc.py:58-66` and populate `url`, `method`, `status`, `headers`, `body`, `request_headers` matching actual dataclass fields) whenever a fake request happens.
       - Pass `OracleContext(ctx.blackboard, client.log, playbook_id=...)` (real `client.log`, never `[]` when blackboard carries `ex_index`!).
       - Every oracle test asserting positive outcome MUST also run `f = build_finding(scan_uuid, pb, result, outcome)` and assert:
         - `f` is `Finding` model instance and `jsonschema.validate(f.model_dump(mode="json"), finding_schema())` passes (with `rfc3339-validator` format checker — check `rts_contracts.finding_schema()` helper name at `__init__.py` top and use it!).
         - `f.location` has at least one non-None field, `f.evidence.request` and `f.evidence.response` non-empty, `f.evidence_index` reference corresponds to proving exchange (`f.oracle_result.verdict` matches expected).
       - `test_oracle_tool_fixes.py:117` evidence-free `double-spend` pass test removed/rewritten per `HIGH-13` 13e (never assert `pass` with zero exchanges).
  3. **Canary tests (`test_db_events_canary.py:103-105`):**
     - Beyond `base_url.startswith("http://rts-agents:")`, bind on `0.0.0.0` (ephemeral port `0` -> OS-assigned free port avoids port conflicts in tests!) and assert connecting via a non-loopback interface IP (or on Linux CI via `127.0.0.1` to a server bound `0.0.0.0` plus checking `srv.server_address[0] == "0.0.0.0"`; better cross-platform test: pick host's primary outbound local IP via UDP socket connect to `8.8.8.8`? That touches network routing — avoid external network: enumerate local IPs via `socket.getaddrinfo(socket.gethostname(), None)` and try connecting to one non-127 address, skip with clear note only if machine has no non-loopback interface). Also test `advertise_host` mismatch trap doesn't recur (`Canary()` defaults inside a fake `RTS_CANARY_HOST` env set via monkeypatch -> assert bind host auto-selects `0.0.0.0` when advertise host non-loopback configured, per `HIGH-06` Step A logic).
  4. **`control-plane/internal/dispatch/matcher_test.go:79-124`:**
     - Stop constructing fake Host with `tags:["host"]` as the only test of `subdomain-takeover` reachability (`HIGH-10` Step 4 covers real node shapes and YAML parsing). Replace hardcoded `want` string slice in `TestRulesCoverAllPlaybooks` with YAML-driven comparison against `/playbooks/*.yaml` (`gopkg.in/yaml.v3`), failing (`t.Fatalf`) rather than skipping when playbooks dir missing.
  5. **`agents/tests/test_phase6.py:7-21`:**
     - Add cross-format tests for `canonical_route`/`bridge_finding` (`HIGH-08`): scanner methodless value `"/rest/basket/1"` vs oracle `"GET /rest/basket/2"` -> match True and reuses same node `id`; whitebox `value="routes/users.js:/users/:id"` with `attrs={"route":"/users/:id"}` vs `"/users/2"` -> match True.
  6. **`scanner/tests/test_whitebox*.py` static finding tests:**
     - Currently inspect only in-memory `sink.nodes`/`sink.findings` lists — never call `flush()` -> miss SQL column omissions, `chain_id`/node id mismatch, `findings.id` random vs node `id` (`HIGH-07`).
     - Add async test with recording fake DB conn (`execute` recording `(sql, args)` + `transaction()` context manager) running `await sink.flush()` and asserting for every Finding `INSERT`: explicit `id` parameter present and equals `node.attrs["finding_id"]` (`== chain_id` parameter too per `MED-05` scanner deterministic unification), and second `GraphSink` for same `scan_id` produces identical deterministic UUIDs with `ON CONFLICT (id) DO NOTHING` on nodes, edges, and findings.
  7. **New oracle guard regression test (`HIGH-01` all-19/16 empty-blackboard invariant) and `confirmed` cross-language matrix (`MED-04`):**
     - Put these in permanent test files (not ad-hoc scripts) so CI enforces them forever. Also test `test_tightening.py` cross-check that no non-`pass` finding can be built without location+evidence and no detection-only `potential` is dropped when its probe produced evidence.

- **Flow-preservation guardrail:** upgrade fakes without deleting coverage of real scenarios — stronger fakes must still model asyncpg/redis-py return conventions (asyncpg returns `asyncpg.Record` supporting string-key indexing `r["value"]` — dict fakes work — and `uuid.UUID`/`datetime` Python types for `uuid`/`timestamptz` columns, not strings: make fake `fetch_findings` return `uuid.UUID` and tz-aware `datetime` objects to mirror real asyncpg — audit verified `db.py` `str()` and `.isoformat()` handle both!).

---

## LOW-06 — Small parameter and schema guardrails

- **Where & exact fixes:**
  1. `agents/src/harness/canary.py` `conn_timeout` parameter: handled in `HIGH-06` Step A (`self.connection.settimeout(conn_timeout)` via handler setup override — make sure applied there; keep `self._srv.timeout` assignment only if harmless, knowing `serve_forever()` uses `poll_interval`).
  2. `shared/py/rts_contracts/__init__.py:65-75` `job_stream(squad)`: currently `except KeyError` only -> passing unhashable input (list/dict) raises `TypeError` instead of clean `ValueError`. Change guard to:
     ```python
     if not isinstance(squad, str) or squad not in streams:
         raise ValueError(f"no job stream configured for squad {squad!r} (dispatchable squads: {sorted(streams)})")
     return streams[squad]
     ```
     (`Squad` in `rts_contracts` is `typing.Literal[...]`, plain `str` values at runtime — verified at audit, so `isinstance(squad, str)` check is exact.)
  3. `agents/src/harness/models.py:9-11` comment: fixed in `MED-03` (`direct_sequence` non-empty enforcement makes comment true). Also check `models.py` `Playbook.confidence_for` docstring wording (`":param verdict"` accurate — `fail` returns `None` "no finding row" distinct from `inconclusive` `potential`).
  4. `agents/src/run_scan.py` `db.py` `connect` timeouts (`db.py:27-33` `command_timeout=30`, connect `timeout=10` — good, keep); verify `sink.aclose()` in `RedisEventSink` handles already-closed Redis (`try/except` at caller `run_scan` finally already wraps `sink.aclose` — keep).

- **Verify:** targeted unit tests (`job_stream(["Identity"])` raises `ValueError` not `TypeError`).

---

# APPENDICES

## Appendix A — Applying schema & password migrations to an existing Postgres volume (PowerShell-safe)

**Why this is needed:** `docker-entrypoint-initdb.d/00-schema.sql` runs **only on the first initialization of an empty `pg-data` volume**. Restarting `postgres` after editing `infra/postgres/schema.sql` changes **nothing** in an existing database.

### 1. Re-apply `schema.sql` idempotently via `docker cp` (avoids PowerShell stdin encoding bugs)

PowerShell 5.1 piping `Get-Content | docker exec -i ...` re-encodes non-ASCII characters (like the `—` em-dash in `schema.sql` comments) into OEM codepage, which Postgres UTF-8 can reject with `invalid byte sequence`. **Avoid stdin piping** — copy the file into the container and run `psql -f`:

```powershell
# Run from repo root with Docker Desktop running and rts-postgres container up:
docker cp infra/postgres/schema.sql rts-postgres:/tmp/rts-schema.sql
docker exec rts-postgres psql -U rts -d redteam -v ON_ERROR_STOP=1 -f /tmp/rts-schema.sql
```

- `-v ON_ERROR_STOP=1` makes `psql` exit non-zero immediately on the first SQL error (otherwise `psql` exits 0 even after errors unless `-1` single-transaction or `ON_ERROR_STOP` set!). Also add `-1` (`--single-transaction`) for extra atomicity on DDL-only files:
  `docker exec rts-postgres psql -U rts -d redteam -v ON_ERROR_STOP=1 -1 -f /tmp/rts-schema.sql`
  (Note: `-1` wraps whole script in one transaction — `schema.sql` contains only transactional DDL/`DO` blocks, no `CREATE INDEX CONCURRENTLY` — safe!)
- Re-running `schema.sql` must produce zero errors and be a no-op on already-migrated tables (`CREATE TABLE IF NOT EXISTS` / `CREATE INDEX IF NOT EXISTS` / guarded `DO $$` blocks). Test by running the command **twice in a row** and verifying exit code `0` both times.
- Clean up temp file in container (optional): `docker exec rts-postgres rm -f /tmp/rts-schema.sql`.

### 2. Changing `POSTGRES_PASSWORD` on an existing `pg-data` volume

`POSTGRES_PASSWORD` env var in Docker `postgres` image is **ignored on existing volumes** (role password stays whatever it was initialized with). If you change the password in `.env` / compose per `CRIT-03`:

1. Connect using the **current** password and update role password explicitly (choose strong URL-safe alphanumeric password to avoid DSN escaping issues, or percent-encode):
   ```powershell
   docker exec -e PGPASSWORD="<old_password>" rts-postgres psql -U rts -d redteam -v ON_ERROR_STOP=1 -c "ALTER USER rts WITH PASSWORD '<new_password>';"
   ```
   (Inside `postgres` container local socket often allows trust for superuser: `docker exec rts-postgres psql -U rts -d redteam -c "..."` works without `PGPASSWORD` on default initdb local socket config.)
2. Update `POSTGRES_PASSWORD` (and `POSTGRES_URL` if set explicitly in `.env`) to `<new_password>` everywhere they must match.
3. Recreate `postgres`-dependent containers (not the volume — never pass `-v`!): `docker compose --profile apps up -d --force-recreate postgres control-plane agents scanner`.
4. Verify connection: `docker exec rts-postgres psql -U rts -d redteam -c "SELECT count(*) FROM findings;"` (and host `psql`/`Test-NetConnection localhost -Port 5433` + Python `db.connect` test).

### 3. Reconciling legacy bad `confirmed` rows WITHOUT discarding any finding, then `VALIDATE CONSTRAINT`

- Check which legacy rows would violate the `confirmed` oracle rule:
  ```sql
  SELECT id, type, confidence, oracle_result
  FROM findings
  WHERE confidence = 'confirmed'
    AND (oracle_result IS NULL
         OR COALESCE(oracle_result->>'verdict', '') <> 'pass'
         OR COALESCE(oracle_result->>'oracle', '') = '');
  ```
- **Do NOT delete findings** (violates "nothing discarded"). Instead **demote only the mislabeled confidence** on rows that have no passing oracle verdict — keeps location and evidence in full and makes `confidence` honest:
  ```sql
  BEGIN;
  UPDATE findings
  SET confidence = 'potential'
  WHERE confidence = 'confirmed'
    AND (oracle_result IS NULL
         OR COALESCE(oracle_result->>'verdict', '') <> 'pass'
         OR COALESCE(oracle_result->>'oracle', '') = '');
  ALTER TABLE findings VALIDATE CONSTRAINT confirmed_requires_passing_oracle;
  COMMIT;
  ```
  Run via `docker exec rts-postgres psql -U rts -d redteam -v ON_ERROR_STOP=1 -c "<sql>"` (or put SQL in a temp `.sql` file and `docker cp` + `-f`).
  - `NOT VALID` enforced new writes immediately from batch 1 onward; `VALIDATE CONSTRAINT` now succeeds and sets `convalidated = true` without long `ACCESS EXCLUSIVE` table lock blocking reads/writes.
  - Verify: `SELECT conname, convalidated FROM pg_constraint WHERE conname = 'confirmed_requires_passing_oracle';` -> `t` (`true`).
- Negative test after validation — confirm DB refuses fake `confirmed` inserts directly (even if someone bypasses app code with SQL):
  ```sql
  -- All three of these MUST ERROR with check_violation (confirmed_requires_passing_oracle):
  INSERT INTO findings (scan_id, type, squad, confidence, oracle_result)
    SELECT id, 'x', 'WebExploit', 'confirmed', '{"verdict":"pass"}'::jsonb FROM scans LIMIT 1; -- missing oracle -> fails if oracle non-empty clause added
  -- and '{"verdict":null}' / oracle_result = 'null'::jsonb must also fail.
  ```
  Run inside a transaction and `ROLLBACK;` so test rows never persist even if a statement unexpectedly succeeds:
  `BEGIN; <try inserts>; ROLLBACK;`

### 4. Redis password note (`CRIT-03` Step 2)

`redis-server --requirepass` applies on container restart immediately (no data loss; AOF/RDB data stays in `redis-data` volume). Update `REDIS_URL` passwords in `.env` and restart `redis`, `control-plane`, `agents`, `exploit-engine` together (`docker compose --profile apps up -d --force-recreate redis control-plane agents exploit-engine`) so no client keeps old unauthenticated URL. Verify `docker exec rts-redis redis-cli ping` with `REDISCLI_AUTH` env returns `PONG` and without password returns `NOAUTH`.

---

## Appendix B — Non-regression verification gates

Run after **every batch**. Commands are Windows PowerShell 5.1 compatible unless marked `bash` (for `demo-run.sh` use Git Bash / WSL with Docker integration).

### B.1 Offline gates (no Docker, no LLM keys — run in this exact environment)

```powershell
# Always blank keys to empty strings (not unset) so .env real key cannot load into tests
$env:ANTHROPIC_API_KEY=""; $env:OPENAI_API_KEY=""; $env:GEMINI_API_KEY=""
$env:GOOGLE_API_KEY=""; $env:OPENROUTER_API_KEY=""
$env:PYTHONDONTWRITEBYTECODE="1"

# 1. Python agents tests
Push-Location agents
uv run --no-sync pytest -q
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "agents pytest failed" }
Pop-Location

# 2. Python scanner tests
Push-Location scanner
uv run --no-sync pytest -q
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "scanner pytest failed" }
Pop-Location

# 3. Go vet + race tests (RTS_IT must NOT be "1" — unset it so live Redis/Postgres tests skip)
Remove-Item Env:RTS_IT -ErrorAction SilentlyContinue
foreach ($m in @("shared", "control-plane", "exploit-engine")) {
  Push-Location $m
  go vet ./...
  if ($LASTEXITCODE -ne 0) { Pop-Location; throw "go vet failed in $m" }
  go test -race ./... -count=1
  if ($LASTEXITCODE -ne 0) { Pop-Location; throw "go test failed in $m" }
  Pop-Location
}

# 4. Frontend typecheck + build
Push-Location frontend
npx tsc --noEmit
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "tsc failed" }
npm run build
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "frontend build failed" }
Pop-Location

# 5. Compose config parse & env interpolation sanity (offline, client-side only)
docker compose -f infra/docker-compose.yml --profile apps config --quiet
docker compose -f infra/docker-compose.yml --env-file .env --profile apps config | Select-String "DEMO_TARGET_HOST|POSTGRES_URL|REDIS_URL|SCOPE_PROXY_URL"
# Verify agents container gets juice-shop (or COMPOSE target), in-network postgres:5432/redis:6379/exploit-engine:8081 — NOT host localhost.
```

`uv run --no-sync` note: skips runtime dependency re-sync so offline environments don't try to hit PyPI and don't mutate `.venv` during tests; if you added a new dependency to `pyproject.toml`, run `uv sync --no-dev` (or `uv lock && uv sync`) once online first, then use `--no-sync`.

### B.2 Contract matrix gate (Pydantic vs JSON Schema vs Go, with `rfc3339-validator`)

Save the following as `verify_contracts.py` in a temp folder (not committed to repo unless you make it a permanent test — recommended to turn into `shared/` CI check or `agents/tests/test_cross_contract_matrix.py`), and run from repo root with `$env:PYTHONPATH="shared/py"`:

```python
import json
from pathlib import Path
from datetime import datetime, timezone
import jsonschema
from jsonschema import FormatChecker
from pydantic import ValidationError
from rts_contracts import Finding

root = Path.cwd()
schema = json.loads((root / "shared/finding.schema.json").read_text(encoding="utf-8"))
consts = json.loads((root / "shared/constants.json").read_text(encoding="utf-8"))
fc = FormatChecker()  # requires rfc3339-validator installed in this ephemeral env

base = dict(
    id="11111111-1111-1111-1111-111111111111",
    scan_id="22222222-2222-2222-2222-222222222222",
    type="jwt-alg-none", squad="Identity", confidence="confirmed",
    location={"endpoint": "GET /rest/basket/1"},
    evidence={"request": "GET /rest/basket/1 HTTP/1.1", "response": "HTTP/1.1 200 OK"},
    oracle_result={"oracle": "forged-token-accept", "verdict": "pass", "detail": "ok"},
    created_at=datetime.now(timezone.utc).isoformat(),
)

cases = [
    ("confirmed+pass valid", {}, True),
    ("confirmed no oracle_result", {"oracle_result": None}, False),
    ("confirmed verdict null", {"oracle_result": {"oracle": "forged-token-accept", "verdict": None}}, False),
    ("oracle_result JSON null verdict missing", {"oracle_result": {"oracle": "forged-token-accept"}}, False),
    ("confirmed unknown oracle id", {"oracle_result": {"oracle": "totally-fake", "verdict": "pass"}}, False),
    ("confirmed stale underscore id", {"oracle_result": {"oracle": "forged_token_accept", "verdict": "pass"}}, False),
    ("non-strict RFC3339 space timestamp", {"created_at": "2026-12-25 04:00:00+00:00"}, False),
    ("invalid calendar date", {"created_at": "2026-02-30T04:00:00Z"}, False),
    ("potential without oracle_result OK at contract level", {"confidence": "potential", "oracle_result": None}, True),
    ("extra forbidden top-level key (remediation)", {"remediation": "fix x"}, False),
    ("extra forbidden location key", {"location": {"endpoint": "/x", "method": "GET"}}, False),
]

bad = 0
for name, override, want in cases:
    d = {**base, **override}
    # Pydantic verdict on serialized model (must produce schema-valid dump when accepted)
    try:
        m = Finding.model_validate(d)
        pyd_ok = True
        dumped = json.loads(m.model_dump_json())
    except ValidationError:
        pyd_ok = False
        dumped = None
    try:
        jsonschema.validate(dumped if dumped is not None else d, schema, format_checker=fc)
        schema_on_pyd_dump = True if dumped is not None else False
    except jsonschema.ValidationError:
        schema_on_pyd_dump = False
    try:
        jsonschema.validate(d, schema, format_checker=fc)
        schema_on_input = True
    except jsonschema.ValidationError:
        schema_on_input = False

    # Pydantic must accept iff want; whenever Pydantic accepts, its serialized dump MUST pass JSON Schema
    ok = (pyd_ok == want) and (not pyd_ok or schema_on_pyd_dump)
    print(f"{'PASS' if ok else 'FAIL'}  {name}: pydantic={pyd_ok} schema_input={schema_on_input} dump_schema={schema_on_pyd_dump} want={want}")
    if not ok:
        bad += 1

# Also cross-check constants oracle_ids vs schema enum and Pydantic EventKind
if "enum" in schema.get("properties", {}).get("oracle_result", {}).get("properties", {}).get("oracle", {}):
    enum_set = set(schema["properties"]["oracle_result"]["properties"]["oracle"]["enum"])
    if enum_set != set(consts["oracle_ids"]):
        print("FAIL  schema oracle enum != constants.json oracle_ids"); bad += 1

if bad:
    raise SystemExit(f"{bad} contract mismatches")
print("ALL CONTRACT MATRIX CHECKS PASSED")
```

Run with:
```powershell
$env:PYTHONPATH="shared/py"
uv run --no-project --with jsonschema --with rfc3339-validator --with pydantic python path\to\verify_contracts.py
```
(If using `uv run --no-project` without PyPI access offline, run inside an environment that already has `jsonschema`, `rfc3339-validator`, `pydantic` installed, or pre-install them into an isolated temp venv while online.)

For **Go `json.Marshal` parity**, also add a small `shared` Go test using `json.Unmarshal` + `json.Marshal` on `Finding` cases feeding `jsonschema` in Python (subprocess run of `go run` writing JSON output in test, or verify `shared/contracts_test.go` + `Validate()` cases mirror the exact Python table above). Never leave Python and Go matrices testing different cases.

### B.3 Live Docker E2E gate (restart Docker Desktop first, `--mode direct` needs no LLM keys)

1. **Bring up clean stack (preserve volumes unless deliberately testing fresh init):**
   ```powershell
   cd infra
   docker compose --env-file ..\.env --profile apps up -d --build
   docker compose ps   # all healthy/running — agents/scanner not Exited(1) from uv sync failure
   cd ..
   ```
2. **Apply schema + constraints on existing volume** (Appendix A.1, A.3).
3. **Network & scope isolation checks (`CRIT-03`):**
   - Target cannot resolve/connect Postgres/Redis; agents/scanner cannot open direct TCP socket to `juice-shop:3000`.
   - All agent/scanner target requests succeed via `http://exploit-engine:8081` (check `/__scope/log` on proxy or set explicit logging; inspect `http://localhost:8081/healthz` -> 200).
4. **Run demo end-to-end without LLM keys:**
   - Use Git Bash: `bash infra/demo-run.sh`.
   - Assert exit code `0`, exactly ONE `SCAN` UUID used for all playbooks, printed console URL contains non-empty `?scan=<uuid>`.
   - Query Postgres directly to verify every `confirmed` row has real passing oracle & evidence, and zero locationless `potential` rows:
     ```powershell
     docker exec rts-postgres psql -U rts -d redteam -c "SELECT type, confidence, oracle_result->>'oracle' AS oracle, oracle_result->>'verdict' AS verdict, (location::text <> '{}') AS has_loc FROM findings WHERE scan_id='<SCAN_UUID>' ORDER BY type;"
     ```
   - Assert `SELECT count(*) FROM findings WHERE confidence='confirmed' AND COALESCE(oracle_result->>'verdict','') <> 'pass'` returns `0` and `SELECT count(*) FROM findings WHERE location = '{}'::jsonb` returns `0`.
5. **Determinism check on Go API:** fetch `/scans/<id>/chains` and `/scans/<id>/report` 5 times and compare raw JSON strings — must be byte-identical across calls (proves `KillChains` sorting, `ORDER BY` SQL, and `Dedup` tie-break fixes work):
   ```powershell
   $r = 1..5 | ForEach-Object { (Invoke-WebRequest -Uri "http://localhost:8080/scans/<id>/chains" -UseBasicParsing).Content }
   if (($r | Select-Object -Unique).Count -ne 1) { throw "Nondeterministic /chains response!" }
   ```
6. **Live UI test (`HIGH-14`):** open `http://localhost:3001/?scan=<id>` in browser (or restart stack with a fresh scan), run `demo-run.sh`, verify Swarm Hive and Swimlane update without manual browser refresh and Header reflects WS connectivity truthfully.
7. **Optional live DB/Redis Go integration tests** once `RTS_IT=1` explicitly set with loopback URLs pointing at published host ports (`POSTGRES_URL=postgres://...localhost:5433/...`, `REDIS_URL=redis://:<pass>@localhost:6380`): run `go test ./internal/api -run TestControlPlaneLive -v` inside `control-plane` (only with `RTS_IT=1` and after confirming test cleanup works — `integration_test.go` updated in `c4b392e` cleans its resources). Then unset `RTS_IT` again so normal runs stay offline.

### B.4 Product-invariant audit grep (manual review check)

After changes, run read-only searches to ensure no remediation surface or unsafe bypass crept in:
- PowerShell `Get-ChildItem -Recurse shared,agents/src,control-plane,frontend/src,scanner/src -Include *.py,*.go,*.ts,*.tsx,*.json,*.sql | Select-String -Pattern 'remediat|patch_suggestion|\bfix_\w+\s*[:=]|auto.?patch' -CaseSensitive:$false`
  - Review matches — allowed matches are ONLY explicit negation statements/comments (like `# NO remediation` or docstring `"no fix/patch/remediation is produced"`). Zero new fields, function names, DB columns, or UI buttons for fixing vulnerabilities.
- Grep `httpx.AsyncClient(` across `agents/src` and `scanner/src` -> must all set `trust_env=False` and only be used for scope-proxy/engine control endpoints (`/x/race`) or LLM SDK internal transport (LLM clients inside official SDKs use their own transport — fine). No direct unproxied target `httpx` calls outside `httpc.py`.
- Grep `except Exception` in `agents/src` -> verify scope/proxy errors (`ScopeProxyRequiredError`, `OffScopeURLError`) are re-raised rather than swallowed (`HIGH-04`).

---

## Appendix C — Autonomous `tasks:*` worker blueprint (`CRIT-02` Track 2)

Use this once Batch 1–4 are green (so workers don't run oracles with proof bugs or hit unprotected DB networks). Workers run **alongside** the operator CLI — `docker compose exec ... python -m src.run_scan` keeps working inside a worker container because `exec` spawns a separate process from PID 1.

### C.1 Image boundaries (do not import across service images!)

- `agents` image contains only `shared/` and `agents/` (`agents/Dockerfile:4-5`) — it **cannot** `import` `scanner.src`!
- `scanner` image contains only `shared/` and `scanner/` — it **cannot** import `agents.src`!
- Therefore split consumers by service:
  - **Agents worker** (`agents/src/worker.py`, run in `agents` container): consumes the **5 attack squad job streams** from `shared/constants.json` `streams.job_streams` (exact names below):
    - `tasks:webexploit` (`WebExploit`)
    - `tasks:identity` (`Identity`)
    - `tasks:saas_logic` (`SaaSLogic`)
    - `tasks:ai_redteam` (`AIGauntlet`)
    - `tasks:supply_chain` (`SupplyChain`)
  - **Recon worker** (new `scanner/src/worker.py`, run in `scanner` container): consumes `tasks:recon` (`Recon`) using `scanner/src/recon/pipeline.py` `run_recon` (+ optional whitebox when repo configured) + `GraphSink.flush()`. It already has `recon.run_recon` and `GraphSink` locally. (Alternatively `agents` worker could run `agents/src/recon.py` slice recon for `tasks:recon`, but then two different services might compete on the same `tasks:recon` consumer group — pick **one** owner: `scanner` recon worker is the authoritative Layer-1 pipeline.)

Exact stream name constants are already in Python via `rts_contracts.job_stream(squad)` (`job_stream("SquadName")` raises descriptive `ValueError` on unknown/`Synthesis` squad — pass only the 5 or 1 valid squad strings listed above, never `"Synthesis"`!). Go `shared.JobStreams` has the identical 6 strings (`contracts.go:45-52`).

### C.2 Job execution semantics (non-breaking contract with Go producer)

Go `bus.Dispatch` writes `XADD tasks:<squad> * job "<json of shared.Job>"` (field `"job"`, JSON string). After `CRIT-02` Track 1 it also carries `MaxLen: 10_000, Approx: true`.
`shared.Job` JSON keys: `scan_id`, `node_id` (string, `""` on recon seed), `surface` (`{kind, value, tags}`), `playbook_hint` (omitted if empty), `budget` (`{}` when zero -> Python `Budget` with all `None` fields — `extra="forbid"` compatible, verified at audit: Go-marshaled `Job` validates cleanly into Python `Job`).

### C.3 `Job.surface` targeting without breaking default `direct_sequence` playbooks

Problem today: playbooks hardcode paths in `direct_sequence` or tool defaults (`args.get("path", "/package.json")`), so jobs for specific `Surface` nodes ignore the target surface and fan-out runs duplicate work.

Non-breaking solution:
1. Worker passes `surface=job.surface` into `GenericHarness.run(..., surface=job.surface, budget=job.budget)` (`HIGH-05` Part A optional params — defaults `None` so CLI `run_scan` without surface is 100% unchanged).
2. `GenericHarness.run` sets `ctx.surface = surface` and seeds `bb["surface_value"] = surface.value` when `surface` present (`HIGH-05` already specifies this).
3. **Generic schema-driven argument default binding** (no per-tool hardcoded edits needed):
   - In `core.py`, add helper `apply_surface_arg(ctx, tool: Tool, args: dict, explicit_args: dict) -> dict` called before `tool.func(ctx, args)` in both `_run_agent` and `_run_direct` **only when `ctx.surface is not None` and `ctx.surface.value` non-empty**:
     - Compute candidate target string from `ctx.surface.value`:
       - Parse `surface.value`: if it starts with `"METHOD "` (`GET /x`) strip method -> path; if full URL `http://host/...` check its origin matches `ctx.client.base_url` origin (via `ctx.client._assert_in_scope(val)` inside try — if off-origin, do NOT override tool args with an off-origin URL; `_assert_in_scope` would raise on call anyway).
     - Look at `tool.parameters.get("properties", {})`: for each key in `("path", "endpoint", "url", "target_path", "bundle_path")` that **exists in `properties`**:
       - Apply `args.setdefault(key, candidate_value)` — fills ONLY when `args` does NOT already specify the key.
       - Never override keys already explicitly present in `args` (neither YAML literal args nor `$ref`-resolved args get clobbered — so BOLA `$ref` basket IDs and specific exploit vectors like `/ftp/package.json.bak%2500.md` remain exact!).
     - Return `args`.
   - For specific playbooks where YAML hardcoded `path` was merely acting as a default selector (not a special exploit vector), remove the redundant literal from YAML `direct_sequence` `args` so tool default (`args.get("path")`) or worker surface `setdefault` can supply it. Be conservative: keep `/ftp/package.json.bak%2500.md` on `path-traversal.yaml` (it IS the specific traversal vector, not a generic surface path) and hardcoded `/graphql` default via `args.get("path", ...)` in tool already allows `setdefault` or tool default to work. Test `demo-run.sh` CLI direct mode unchanged after touching YAML (`CRIT-04` E2E gate re-run!).

### C.4 `agents/src/worker.py` concrete design

Structure (~200–250 lines clean Python, `asyncio`):

1. Startup & shutdown:
   - `cfg = load_config()`; validate `cfg.scope_proxy_url` non-empty (fail fast `sys.exit(2)` with clear stderr if workers cannot obey proxy rule #3 — never run workers direct!).
   - `r = redis.asyncio.from_url(cfg.redis_url, socket_connect_timeout=3, socket_timeout=15, decode_responses=False)` (`socket_timeout > block_ms` — for `block=5000` ms set `socket_timeout=15` s so blocking `XREADGROUP` never times out spuriously on the client socket before server `BLOCK` expires!).
   - `conn = await db.connect(cfg.postgres_url)`; use per-worker single `asyncpg` connection? **Concurrency warning:** `asyncpg.Connection` supports only **one query at a time** — if you run `WORKER_CONCURRENCY > 1` jobs concurrently sharing one `conn`, `asyncpg` raises `InterfaceError: cannot perform operation: another operation is in progress`!
     - **Fix:** create an `asyncpg.create_pool(cfg.postgres_url, min_size=1, max_size=max(4, concurrency * 2), command_timeout=30, timeout=10)` (extend `agents/src/db.py` with additive `async def create_pool(dsn, max_size=...)` helper keeping `db.connect` untouched for CLI) and acquire `async with pool.acquire() as conn:` per DB write unit (or per job `async with pool.acquire() as conn` around `add_finding`/status writes — note `GenericHarness.run` itself doesn't take `conn`, only `db` writes in `emit_finding`/`playbook_runs` take `conn` -> acquire `conn` from pool only for those short DB calls, never hold a pool connection across long LLM/HTTP execution! Use a tiny adapter `conn_factory` or acquire pool connection inside `emit_job_finding` helper rather than passing long-lived `conn` into harness).
     - `RedisEventSink` is safe across tasks (redis-py async client uses its own connection pool — verify `events.py` uses `aioredis.from_url` pool default — yes).
   - Install `loop.add_signal_handler` (on Linux containers `SIGTERM`, `SIGINT` — note Windows dev host `add_signal_handler` raises `NotImplementedError`, wrap in `try/except NotImplementedError` fallback to `signal.signal` for local dev) setting `stop_event = asyncio.Event()`.
   - Squads to consume: all 5 attack squads for agents worker (or run **one worker process per squad**? Single process multiplexing all 5 streams via `xreadgroup` on a dict of 5 streams `{stream: ">"}` is simpler — one consumer group per stream, same group name `"rts-agents"` across streams; consumer name unique per container `socket.gethostname() + "-" + str(os.getpid())`).
   - Consumer groups creation (idempotent):
     ```python
     for squad in SQUADS_FOR_WORKER:
         stream = job_stream(squad)
         try:
             await r.xgroup_create(stream, groupname=GROUP, id="0", mkstream=True)
         except ResponseError as e:
             if "BUSYGROUP" not in str(e):
                 raise
     ```
     Starting at `id="0"` in group creation means pre-existing unacked entries from before group creation are delivered (with `">"` for new messages to group — Redis consumer groups deliver existing backlog IDs > group last-delivered-id `0` on first `>` read). Do NOT pass `id="$"` or you skip all jobs enqueued before worker started (the exact jobs `POST /scans` enqueued before container started!).

2. Message loop:
   - `streams_map = {job_stream(s): ">" for s in SQUADS_FOR_WORKER}`
   - `reply = await r.xreadgroup(GROUP, consumer_name, streams_map, count=4, block=5000)` -> returns `list[tuple[bytes|str, list[tuple[id, fields_dict]]]]`.
   - For each `(stream_b, entries)` -> `stream = decode(stream_b)` -> determine `squad` via reverse lookup `STREAM_TO_SQUAD[stream]` (derived from `job_stream(s)` values, never string parsing).
   - Per entry: `msg_id = decode(id)`; `raw = fields_dict.get(b"job") or fields_dict.get("job")` (handle bytes keys when `decode_responses=False`!).
   - Parse & validate safely:
     ```python
     try:
         job = Job.model_validate_json(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
         if not job.playbook_hint:
             raise ValueError("job missing playbook_hint")
     except Exception as e:
         # POISON MESSAGE RULE: malformed JSON / schema-invalid Job can NEVER succeed on retry.
         # Log to stderr, write an error event/status if scan_id known & valid UUID, and XACK so
         # a single bad message never wedges the squad stream forever in pending entries!
         await r.xack(stream, GROUP, msg_id)
         continue
     ```
   - `playbook_hint` & squad match check:
     - `try: pb = get_playbook(job.playbook_hint)` -> on `KeyError` log and `XACK` (unroutable hint can never succeed; `matcher.go` fixed to real IDs so shouldn't happen, but never infinite-retry an unknown playbook).
     - `if pb.squad != squad:` -> log warning, `XACK` (job routed to wrong squad stream — do not run cross-squad playbook on this worker).
     - Optional dedup: track recent `(scan_id, playbook_hint)` in Postgres or memory (`playbook_runs` lookup of running/active job started in last 30s for identical job message -> if exact `msg_id` already processed? Consumer group redelivers only if not `XACK`d; track completed `msg_id` cache bounded set of last 10k IDs so `XAUTOCLAIM` after transient blip doesn't duplicate an already-completed run!). Use `playbook_runs` detail storing `stream_msg_id` or a small Redis key `SET rts:job_done:<stream>:<msg_id> 1 NX EX 86400` — **Redis `SET ... NX` idempotency marker** before executing:
       - Set `NX` on start with short TTL? Simpler: after successful completion + `XACK`, `SET rts:job_done:<msg_id> 1 EX 86400` — and after `xautoclaim` if key exists just `XACK` without re-running. Cheap, Redis-native, survives worker restart! (Do NOT skip via `NX` lock without `XACK` — just check done key then execute, set done key then `XACK`.)

3. Running one job safely (`process_job`):
   - `async with sem:` (`sem = asyncio.Semaphore(int(os.getenv("WORKER_CONCURRENCY", "2")))` — default 2 keeps LLM rate limits and target load modest; never spawn unbounded concurrent jobs).
   - Acquire `conn` briefly via pool to:
     - Read target from DB: `scan_row = await conn.fetchrow("SELECT target, status FROM scans WHERE id=$1::uuid", job.scan_id)` (validate UUID with `uuid.UUID(job.scan_id)` first -> invalid UUID -> log + `XACK` skip).
     - If scan missing or status in `('done','failed')`: skip -> `XACK` (never resurrect a finished scan unless explicit — `server.go` `HIGH-` status state machine also blocks terminal dispatch).
     - Insert `playbook_runs` row `status='started'`, `mode` (`"direct"` when `MODE=direct` or fallback, `"agent"` requested mode — record actual `result.mode` on finish per `MED-01` Part 6!), `playbook_id=pb.id`, `squad=pb.squad`.
   - Build **fresh `ScopedClient`** per job with `base_url` from `scan_row["target"]` (CRIT-04 — never env `DEMO_TARGET_HOST`!) and `proxy=cfg.scope_proxy_url`:
     `client = ScopedClient(base_from_db, proxy=cfg.scope_proxy_url)` -> fresh `client.log` per job -> all `ex_index` indices clean per job (Rule 2.4!). Close `await client.aclose()` in `finally` of job.
   - Mode: `mode = os.getenv("RTS_WORKER_MODE", "auto")` (`auto` uses `cfg.has_llm` — after `MED-01` consistent; `direct` when keys absent for safe offline worker operation).
   - Run `result = await harness.run(pb, client, mode=mode, scan_id=job.scan_id, sink=sink, role=role_for_squad(pb.squad), budget=job.budget, surface=job.surface)` (`job.budget` is `Optional[rts_contracts.Budget]` from `Job` model — pass directly! `surface` is `rts_contracts.Surface` — pass directly!). Catch `(LLMUnavailable, LLMError)` -> fallback `harness.run(pb, fresh_direct_client, mode="direct", ..., budget=job.budget, surface=job.surface)` with separate fresh client per `HIGH-04` (keep `result` client reference used for `emit_finding` consistent: `emit_finding` uses `result.exchanges` and `outcome.evidence_index` from `result` itself — check `emit_finding` signature `emit_finding(conn, scan_id, pb, result, outcome, sink)` — it uses `result.exchanges`, NOT `client.log` directly! Verified `emitter.py:33` uses `result.exchanges` and `graphbridge` uses `outcome`/`finding` — so as long as `result` and `outcome = harness.verify(pb, result)` pair match, `ex_index` alignment holds even with fallback client!). Also check `ctx` inside `harness.verify` uses `result.exchanges` (`core.py:208` `OracleContext(blackboard=result.blackboard, exchanges=result.exchanges, ...)` — confirmed aligned!).
   - Budget check via `result.steps` marker or `budget` trip state -> `run_status = "budget_stopped"` if tripped else `"completed"`.
   - `outcome = harness.verify(pb, result)`; `finding = await emit_finding(conn, job.scan_id, pb, result, outcome, sink)` (for CLI fallback / worker choose pool-acquired `conn` — `emit_finding` takes `conn` -> pass acquired `conn` for this DB section; `bridge_finding` uses same `conn` inside its transaction so passing one acquired pool connection for the `emit_finding` call keeps its internal `conn.transaction()` valid on one connection!). **Important asyncpg detail:** inside `async with pool.acquire() as db_conn:` pass `db_conn` to `emit_finding` so `async with conn.transaction():` in `emitter` runs on that same single acquired connection (never call `pool.fetch` on separate connection from inside transaction!).
   - `finish_playbook_run(db_conn, run_id, status=run_status, oracle_verdict=outcome.result.verdict, finding_id=finding.id if finding else None, detail=f"worker job {msg_id} surface={job.surface.value}")`.
   - Mark shared scan status `done`? Only when queue empty & all `playbook_runs` finished for scan — simple rule: update `scans.meta.last_worker_activity` and leave terminal scan status `'done'` to a completion check (`SELECT count(*) FROM playbook_runs WHERE scan_id=$1 AND status='started'` == 0 -> optionally set `'done'` only when scan reached `'synthesizing'` or all dispatched runs done — keep simple: worker updates `status='attacking'` while running jobs and leaves terminal status to an explicit finalize step or sets `'done'` when pending count in `playbook_runs` for scan is 0 after job completion AND stream XPENDING for group on scan is 0; document simple conservative behavior: workers set `'attacking'` at start and do NOT set global `done` prematurely while other squad jobs still running — set `meta` progress and let `control-plane` report show findings live which is what demo needs!).
   - Then set Redis done marker and `XACK`: `await r.set(f"rts:job_done:{stream}:{msg_id}", "1", ex=86400); await r.xack(stream, GROUP, msg_id)`.
   - On unexpected exception inside job: catch `Exception` (excluding `CancelledError` on graceful shutdown — re-raise `asyncio.CancelledError` so shutdown doesn't `XACK` an unfinished job!): record `playbook_runs` `error`, close client in `finally`, and:
     - For **deterministic non-retryable errors** (bad tool arg/config `ValueError`, unknown playbook): `XACK` so poison job doesn't loop forever.
     - For **transient infra errors** (DB connect timeout, temporary Redis error): **do NOT `XACK`** -> leave pending for retry, but bound retries to max 3 delivery attempts using `XPENDING` delivery count (or `XAUTOCLAIM` deliveries counter `times_delivered` >= 3 -> dead-letter to stream `tasks:deadletter` via `XADD` with `MAXLEN 1000` and `XACK` original so poison jobs never retry infinitely!). State this explicitly — unbounded redelivery loops are a classic worker production bug.

4. Pending message recovery (crash between execute and `XACK`):
   - At worker startup, drain own pending entries once with `xreadgroup(GROUP, consumer_name, {s: "0" for s in ...}, count=50, block=None)` (ID `"0"` returns pending entries for THIS consumer; for crash recovery of **dead** consumers' pending messages run `xautoclaim(stream, GROUP, consumer_name, min_idle_time=60000, start_id="0-0", count=20)` periodically — `xautoclaim` returns entries with times_delivered check per step above — mark done-check key `rts:job_done` prevents re-running completed ones, reclaims genuinely unacked crashed ones).

### C.5 Scanner recon worker (`scanner/src/worker.py`) for `tasks:recon`

- Consumes `tasks:recon` (`job_stream("Recon")` -> `"tasks:recon"`), group `"rts-recon"`.
- Validates `Job` (`rts_contracts` available in `scanner` via `scanner/pyproject.toml` — verify `scanner/pyproject.toml` depends on `rts-contracts` package — check `scanner/pyproject.toml` dependencies; `scanner/src/graph_sink.py` or contracts imports `rts_contracts`? Audit confirmed `scanner` tests import contracts? If `rts-contracts` not in `scanner` deps, either add path dep `rts-contracts = { path = "../shared/py", editable = true }` matching `agents/pyproject.toml` and `uv sync --no-dev` at build, OR parse minimal JSON with `json.loads` + UUID check — adding `rts-contracts` path dep to `scanner/pyproject.toml` matches existing monorepo layout since `scanner/Dockerfile` already `COPY shared/ ./shared/`! That's why `shared/` is copied into scanner image — `scanner/pyproject.toml` already has or can use `../shared/py` — read `scanner/pyproject.toml` to confirm and reuse existing dependency).
- For `job.scan_id` (`job.surface.value` target URL if non-empty else `SELECT target FROM scans WHERE id=$1` — verify matches scan `target` or explicit URL in scope):
  - `sink = GraphSink(scan_id, conn)`; `host = await run_recon(sink, target, proxy=cfg_proxy_url)`; `await sink.flush()`; update `playbook_runs` (`playbook_id="recon"`, `squad="Recon"`, `status="completed"`), emit `status` event to `events:scan:{scan_id}` via `redis` `XADD {"event": json}` (or add tiny `emit` helper in scanner writing same `shared.Event` JSON dict with `ts` RFC3339, `actor="scanner:recon"`, `kind="status"`, `scan_id`, `data` dict -> Python `Event` model in `rts_contracts` validates it!). Setting `scans.meta.layer1_complete=true` (per `HIGH-12`).
  - Note: scanner writes graph only; does not auto-chain `POST /scans/{id}/dispatch` — Go `server.go` `dispatch` is called by operator/API to dispatch matched jobs once recon populated graph (or orchestrator call — keep explicit).

### C.6 Compose & control-plane activation (apply AFTER workers verified locally)

- `agents` service in `infra/docker-compose.yml`:
  - `command: ["/app/agents/.venv/bin/python", "-m", "src.worker"]` (and update `agents/Dockerfile` `CMD` to same so bare `docker run` also works).
  - `restart: unless-stopped`
  - `depends_on` includes `redis` healthy, `postgres` healthy, and `exploit-engine` healthy (`-healthcheck` flag from `MED-09` Step 4 with healthcheck block added on `exploit-engine`: `test: ["CMD", "/exploit-engine", "-healthcheck"]`, interval 5s, timeout 3s, retries 20, start_period 5s). Also set `RTS_PLAYBOOKS_DIR: /app/playbooks` (already present).
- `scanner` service:
  - `command: ["/app/scanner/.venv/bin/python", "-m", "src.worker"]` (and Dockerfile `CMD` updated), `restart: unless-stopped`, `depends_on` on `redis`/`postgres`/`exploit-engine` healthy (do NOT require `juice-shop` `service_healthy` on scanner worker at container boot — worker handles unreachable target per job via `TargetUnreachableError` and stays alive for future jobs! Requiring `juice-shop` healthy at boot just delays worker start; `depends_on: service_started` fine).
- `control-plane` service: `RTS_WORKERS_ENABLED: "1"` -> `CRIT-02` Track 1 `SetWorkersEnabled(true)` now permits enqueue and sets `attacking` when `succeeded > 0`.
- **Rollback toggle:** setting `RTS_WORKERS_ENABLED: "0"` on `control-plane` immediately switches `/dispatch` and recon enqueue back to honest `503`/`workers_available:false` without touching CLI mode — clean operational safety switch.

### C.7 Worker verification gates

- Offline unit tests (fake `r` async Redis object + fake `pool`/`conn` + fake `llm_client` — zero Docker, zero LLM keys):
  - Malformed `"job"` bytes -> `XACK` called, no infinite redelivery.
  - Valid `Job` with unknown `playbook_hint` -> `XACK`, `playbook_runs` not stuck `started`.
  - Transient DB error on first try -> not `XACK`d; simulated redelivery after failure count reaches cap -> moved to `tasks:deadletter` and `XACK`d.
  - Done marker `rts:job_done:*` present on redelivery -> `XACK` without re-running `harness.run`.
  - Cancellation mid-job (`stop_event` set / task cancelled) -> `client.aclose` called, job not `XACK`d falsely.
- Live Docker test (`RTS_IT=1`):
  - Bring up workers with `RTS_WORKER_MODE=direct` (no LLM keys needed!). `POST /scans` with `{"target":"http://juice-shop:3000"}` -> recon worker consumes `tasks:recon`, populates graph nodes in Postgres, `meta.layer1_complete=true`.
  - `POST /scans/{id}/dispatch` -> jobs enqueued on `tasks:*` -> workers run matching playbooks -> `playbook_runs` rows reach `completed` with real `oracle_verdict`, `findings` rows written, XPENDING per group drains to 0, streams `XLEN` stays bounded (also `MAXLEN` enforced on producer).
  - Run 2 workers with same group -> verify no duplicate concurrent execution of same message and no `InterfaceError` from sharing single asyncpg connection (pool used correctly).

---

## Appendix D — Local multi-tenant stub & safe flagship `confirmed` enablement blueprint

**Status in audit:** The custom multi-tenant stub (`BUILD.md` "Demo target") is **not built**: no stub directory/service in `infra/docker-compose.yml`, `stub.localhost` commented out in `infra/scope/allowlist.yaml:13`. Flagship code caps live proof off (`saaslogic.py:177` `"live_cross_tenant": False`, `identity.py:138` `"live_pivot": False`), and `tenant-isolation` (`saaslogic.py:189-237`) is hardcoded to Juice Shop baskets and checks only `product_id` (ignores planted `quantity` despite docstring `"unique-quantity marker"` at `:186`).

This appendix explains how to close flagship coverage **safely and offline-reliably** without violating locked safety limits. Treat it as expansion work AFTER Batches 1–4 (fix bugs first per `CONTEXT.md` "Fixed set first" rule).

### D.1 Locked safety boundaries for live flagship proof

- **Never** send any credential/token off-box to a real external SaaS provider (Slack/GitHub/Stripe/external Supabase cloud) for live pivot tests — `identity.py` `scan_nhi_token` comment and standing safety rules forbid sending external found credentials off-box. NHI external `live_pivot` stays `False` **always**.
- Live cross-tenant / token-scope pivot checks are allowed ONLY against an **explicitly local allowlisted stub host** that we own and started for the test (and traffic from tools still traverses the Go scope proxy per Rule #3 — scope proxy enforces `SCOPE_ALLOWLIST` + rate limits on all stub requests).
- Dependency confusion NEVER registers/publishes packages; subdomain takeover NEVER claims services; no DoS floods.

### D.2 Preferred stub design: local Postgres RLS-backed multi-tenant stub (deterministic, works offline without cloud accounts)

Why local Postgres RLS over cloud Supabase for hackathon demo: zero external cloud account/network latency/failure dependency, deterministic offline E2E, and proves **real** cross-tenant leakage mechanics (exposed service_role-equivalent key + permissive RLS policy -> cross-tenant read) with an oracle pass on real HTTP exchanges through scope proxy. (If judges specifically want Supabase API wire compatibility, keep REST shapes `/rest/v1/<table>?select=*` with PostgREST-like headers `apikey` + `Authorization: Bearer <key>` and error formats.)

1. New small service directory `stub/` (Python FastAPI or stdlib `aiohttp`/`uvicorn` — minimal deps; own tiny `Dockerfile` using `python:3.12-slim` or reuse `agents` base image pattern running as non-root user per `MED-09`):
   - Listens on port `3005` inside container.
   - Uses its own local Postgres database/schema (or separate database `tenant_stub` on `postgres` instance created idempotently — keep stub tables in schema `stub` on `postgres` so no second Postgres container needed, with stub role `stub_app` NON-superuser so Postgres Row-Level Security actually applies — **important Postgres fact:** table owner and superuser BYPASS RLS by default unless `FORCE ROW LEVEL SECURITY`! For genuine RLS testing connect as non-owner role `stub_app` or enable `ALTER TABLE ... FORCE ROW LEVEL SECURITY` — otherwise RLS bypass makes positive/negative controls meaningless!).
   - Schema & seed (idempotent SQL `stub/schema.sql` applied at startup):
     - `CREATE ROLE stub_app LOGIN PASSWORD ...` (if not exists via `DO $$`) with `NOSUPERUSER NOBYPASSRLS`.
     - Table `stub.documents(id serial, tenant_id text, secret_note text)` with `ENABLE ROW LEVEL SECURITY` (and `FORCE ROW LEVEL SECURITY` if owner could query).
     - Seed tenant `"tenant-a"` doc `"A-SECRET-7f3a"` and tenant `"tenant-b"` doc `"B-SECRET-9c2d"`.
     - RLS policy checks `current_setting('app.tenant_id', true)` == `tenant_id` (`app.tenant_id` set per request via `SET LOCAL` inside transaction based on API key mapping!).
   - Routes:
     - `GET /static/app.js` -> public JS bundle containing embedded stub API key `STUB-ANON-KEY-...` (public key) and `STUB-SERVICE-KEY-...` (service/elevated key accidentally shipped in bundle — simulates BaaS service-role leak).
     - `GET /rest/v1/documents` (or `/api/documents`) with `apikey` header -> server looks up role for key (`anon` sets `app.tenant_id` to `'tenant-a'` so legit query only sees tenant A; leaked **service key** has permissive policy or elevated DB privileges -> returns **both** tenant A and tenant B rows!). Endpoint responds with JSON array of documents including `tenant_id` and `secret_note` — so cross-tenant read by tenant A credential returning tenant B's known marker row is objectively verifiable by non-LLM oracle.
     - `GET /internal/nhi-verify` -> stub-local endpoint verifying a leaked stub service token and returning a scoped admin-only stub record (used for local NHI pivot demonstration — proves token scope privilege locally **without contacting any external service**).

2. Compose networking & scope allowlist (integrates with `CRIT-03` network split):
   - Add `tenant-stub` service to `docker-compose.yml` under `profiles: ["apps"]`, attached to **`target-net`** (reachable by `exploit-engine` — all requests from agents to stub go through scope proxy!) and `backend-net` (so stub can reach `postgres` for its RLS tables — stub needs Postgres access, so stub connects to Postgres on `backend-net`! Putting `tenant-stub` on `backend-net` + `target-net` gives it Postgres access while `juice-shop` is still not on `backend-net` — `tenant-stub` is our own trusted service, unlike target `juice-shop`! Verify `juice-shop` still can't reach Postgres).
   - `infra/scope/allowlist.yaml`: add `"tenant-stub"` (and `"tenant-stub"` hostname resolves from `exploit-engine` on `target-net`) to `allowed_hosts`, and add port `3005` to `allowed_ports` (`[80, 443, 3000, 3001, 3005]` — or have stub listen on port `80` inside container so `allowed_ports` doesn't even need `3005` -> simplest: run uvicorn on container port `80` (non-root user binding port 80 inside container requires `CAP_NET_BIND_SERVICE` — bind to `3005` and add `3005` to `allowed_ports` cleanly!). Note: do NOT set `SCOPE_ALLOWLIST` env in compose on `exploit-engine` (it uses mounted `allowlist.yaml` — verified compose doesn't pass `SCOPE_ALLOWLIST` to `exploit-engine`).
   - Add `ALLOWLIST` config note: if operator runs proxy on host with `.env` `SCOPE_ALLOWLIST` override exported in shell, it overrides `allowlist.yaml` hosts — warn user to include `tenant-stub` (or run proxy in compose).

3. Tool & oracle integration (Rule 2.4 — tool + oracle + playbook YAML + tests together):
   - Extend `saaslogic.py` tools so cross-tenant / BaaS tools can target **the scan's target or explicit `path`/`url` within target scope** (not hardcoded Juice Shop baskets only):
     - Keep default Juice Shop behavior when no `surface`/arg given (CLI `demo-run.sh` on Juice Shop unchanged!).
     - When scanning `tenant-stub` (or job `surface.value` points at stub endpoint), `tenant-isolation` tool passes stub-specific args (`path: "/rest/v1/documents"`, plant/cross-read using stub endpoints — add a small generic plant/crossread path or separate stub-aware branch in `plant_and_crossread` selected by `args.get("mode")` or target endpoint argument so Juice Shop code path untouched!). Safer non-invasive approach: add dedicated parameters to existing tool optional defaults (`endpoint_path`, `item_key` etc.) or write a small dedicated tool for generic cross-tenant read returning A's view vs cross/anon read? Prefer parameterizing existing tool carefully with defaults preserving all current behavior — test both Juice Shop default (`demo-run.sh` unchanged) and stub path.
     - Fix existing Juice Shop marker uniqueness bug too (`saaslogic.py:186-237`): `plant_and_crossread` docstring says `"unique-quantity marker"` and accepts `quantity` arg, but `:235-236` `has_marker` checks only `product_id`. Use a **randomized quantity** (`qty = secrets.randbelow(900000) + 100000`, pass `quantity` into plant body and check returned item's `quantity == qty` AND `ProductId == product_id` AND basket belongs to A — plus clear that random qty is high-entropy unique vs pre-existing items) — or include random `id`/unique field when stub supports it. Also keep `plant_status` 2xx and A's returned basket identity checks from `c4b392e`/current uncommitted diff!
     - Enable `live_cross_tenant` in BaaS/`tenant` tool results (`saaslogic.py:177` `"live_cross_tenant": False` -> computed boolean `is_local_stub_target`) ONLY when:
       - Effective request URL's hostname (after resolving base_url/path via `urljoin`) is in hard-coded local stub host allowlist `_LOCAL_LIVE_PIVOT_HOSTS = {"tenant-stub", "stub", "localhost", "127.0.0.1"}` (hardcoded in code, NOT settable via `.env` to arbitrary internet host — prevents config from turning off-box pivot on!), AND
       - Cross-read request went through `ctx.client` (scope proxy enforced) and returned HTTP 200 with actual other-tenant row data (e.g. `tenant_id != actor_tenant` and non-empty `secret_note` of other tenant) recorded at `ex_index = len(ctx.client.log) - 1`.
       - Set `b["ex_index"]` / location on that cross-read exchange so `baas-exposure` `pass` branch (`oracles.py:420-426` already sets `evidence_index=idx` and `location=_loc_from_exchange`) points at the real cross-tenant read response — judge opens X-Ray and sees tenant B's data returned to tenant A's leaked key. `baas-exposure` `confidence_for("pass")` -> `confirmed` legitimately proven by non-LLM oracle on real exchange!
   - NHI local pivot (`identity.py:138` `"live_pivot": False`):
     - Leave external SaaS `live_pivot` hardcoded `False` for non-local hosts. Add `live_pivot=True` **only** when pivot target is the local stub's `/internal/nhi-verify` on `_LOCAL_LIVE_PIVOT_HOSTS` and request goes through `ctx.client` (`ScopedClient` scope guard + proxy) with response proving elevated scope (`status == 200` and expected `scope == "admin"`/protected field in JSON body — checked deterministically in tool and re-checked in `nhi-token` oracle `oracles.py:452-458` which already returns `pass` when `n.get("live_pivot")` truthy — harden `nhi-token` `pass` branch to ALSO require `n.get("pivot_verified") is True` so simply setting `live_pivot: True` flag without verified server scope response never passes!). Apply same oracle hardening to `baas-exposure` `pass` (`b.get("live_cross_tenant")` AND `b.get("cross_tenant_verified") is True` — double-check flag AND verified outcome so neither can be spoofed by unverified blackboard write). Update `constants.json` unaffected (`baas-exposure`/`nhi-token`/`tenant-leak` already canonical oracle IDs).
     - Update `playbooks/baas-keyleak.yaml`, `nhi-pivot.yaml`, `tenant-isolation.yaml` `confidence_rule` / `pass_condition` / `objective` prose so they accurately state: external/unknown targets -> detection-only `potential` (`inconclusive`); local authorized lab stub with verified cross-tenant/scope read -> `confirmed` (`pass`). Never set `default_confidence` to change verdict mapping — `confidence_for` stays oracle-driven!

4. Multi-tenant stub verification gate (offline + Docker, no LLM keys required with `--mode direct`):
   - Stub RLS positive control: connecting as `stub_app` with `app.tenant_id='tenant-a'` and **anon** key sees ONLY tenant A rows (proves RLS works for anon); leaked **service** key path returns tenant B row (`B-SECRET-...` marker) -> cross-tenant leak oracle `pass` -> `confirmed`.
   - From `agents` container: `baas-keyleak`/`tenant-isolation`/`nhi-pivot` runs against `http://tenant-stub:3005` via `SCOPE_PROXY_URL=http://exploit-engine:8081` -> all requests appear in proxy log, findings written `confirmed` with passing `oracle_result`, and X-Ray shows real cross-tenant request/response proof.
   - Negative safety test: pointing `live_cross_tenant`/`live_pivot` tool args at an external domain (even if scope proxy allowlist were temporarily bypassed in unit test `MockTransport`) does NOT trigger any external request with credential headers (`_LOCAL_LIVE_PIVOT_HOSTS` check blocks before `client` call -> tool raises/refuses off-box credential use and never sets `live_cross_tenant`/`live_pivot` True). Prove via `MockTransport` spy asserting zero calls carry stub/external API keys to non-local hosts.

---

## Final checklist before marking remediation complete

- [ ] All items `CRIT-01`..`CRIT-04`, `HIGH-01`..`HIGH-14`, `MED-01`..`MED-10`, `LOW-01`..`LOW-06` either implemented per guide or explicitly scheduled with owner and tracked follow-up.
- [ ] All 6 detection-only `potential` playbooks still emit located, evidenced `potential` findings on real signals; `confirmed` exists **only** with non-LLM oracle `pass` on matching evidence (verified by DB query and X-Ray inspection).
- [ ] Zero fix/patch/remediation fields, columns, tool outputs, or UI controls anywhere.
- [ ] Target traffic in compose **cannot physically reach target directly** from scanner/agents (only via `exploit-engine`); target **cannot reach** Postgres/Redis; host-published ports loopback-only; proxy and stores not exposed publicly in deployment.
- [ ] Offline suites (`agents`, `scanner`, Go `-race`, `tsc`, build, contract matrix) all green with **zero** LLM keys set (no live LLM calls during CI).
- [ ] Live Docker `--mode direct` E2E (`demo-run.sh`) works on the documented command line without LLM keys, reports failures loudly with non-zero exit codes, and never renders demo fixture as a live scan.
- [ ] DB migrations applied via Appendix A on existing volumes; `schema.sql` re-run idempotent twice with `ON_ERROR_STOP=1`; legacy bad `confirmed` rows demoted (not deleted) and `confirmed_requires_passing_oracle` `convalidated = true`.
- [ ] Documentation (`README.md`, `RUNBOOK.md`, `DEPLOYMENT.md`, `BUILD.md`, `playbooks/README.md`, `frontend/README.md`) matches actual stack (Vite + React + nginx), actual playbook schema (validated by test), actual worker status, and safe network exposure.











