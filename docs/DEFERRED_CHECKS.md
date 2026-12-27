# Deferred Checks — things built but not yet verified / exercised

A running log of checks we skipped or couldn't run during development, to come back to
before the demo/submission. Grouped by area. Add to it as new gaps appear; tick items as
they get verified. Newest phase at the bottom.

Legend: `[ ]` open · `[~]` partially done · `[x]` verified

## Submission blockers (highest priority)
- [ ] **No GitHub remote** — 9 commits are local-only. Submission needs a public repo + README. `gh` not confirmed installed this session.
- [ ] **No live deployment URL** — 15% of the hackathon score. Nothing is deployed anywhere.
- [ ] **Demo video** (≤3 min) not produced.

## Go build / tests (not re-run recently)
- [x] `go test ./...` in `control-plane/` (incl. new `synth`), `shared/` (guardrail `TestNoRemediationFields`), `exploit-engine/` — all green (Phase 6, 2026-12-25).
- [x] exploit-engine rebuilt fresh WITH `/x/race` → `scratchpad/scope-proxy2.exe`; control-plane built → `scratchpad/control-plane.exe` and run live for the Phase-6 E2E.
- [ ] `/x/race` endpoint still not hit live end-to-end (the fresh binary exposes it, but no `logic-race` playbook ships and `race_burst` wasn't fired against it this session). Verify with a POST to `/x/race` and wire a playbook if we want it on the scoreboard.

## Integration (Phase 3/8 seams)
- [ ] Full `RTS_IT=1` integration test (control-plane ↔ Redis ↔ Postgres ↔ WS) not run this session.
- [ ] `docker-compose up` for the control-plane + exploit-engine *containers* never exercised — only stores (pg/redis) + Juice Shop run; Go ran as a host binary.
- [ ] Control-plane dispatch → squad Redis stream → Python agent consuming a job end-to-end (the agents currently run via `run_scan`, not off the stream).
- [ ] WebSocket telemetry fan-out to a real browser client not re-verified since Phase 3.
- [ ] Budget circuit breaker (token/time/request caps) never tripped in a live run.

## Agents / playbooks (direct mode only)
- [ ] All Phase-5 playbooks verified in **direct mode only** — the LLM **agent (ReAct) mode** with the new tools is unverified live.
- [ ] Capable-tier model refusal: `claude-sonnet-5-6` refuses security tasks; default is `claude-haiku-5-5`. Agent-mode reasoning quality for the harder playbooks untested.
- [ ] New playbook `objective`/`framing` not checked for refusal in agent mode (only direct runner exercised them).

## Detection-only paths (OFF by design — live paths unverified on purpose)
- [ ] BaaS live RLS/cross-tenant read, NHI live scope-pivot, dependency-confusion registry probe, subdomain-takeover live DNS — all gated OFF; only fixture/unit-tested. Document this clearly in the report so judges know it's a safety choice, not a gap.
- [ ] AIGauntlet (encoding-jailbreak, prompt-injection, zero-click) need a real AI target to CONFIRM live; only unit + loopback-canary verified.

## Scanner (Phase 4)
- [ ] scanner `pytest` not re-run this session — confirm 20 green.
- [ ] `scan_target.py` end-to-end with an actual repo clone (`--repo`) not run.
- [ ] External recon tools (subfinder/httpx/katana/nuclei) absent on this box → pure-Python fallback is the only tested path.

## Phase 6 (synthesis & reporting) — 2026-12-25
- [x] Finding→graph bridge: emitter now inserts a Finding node + links it to the matching (normalized) scanner Endpoint, so kill-chains assemble. Verified live: 5 chains (`Host→Endpoint→Finding`).
- [x] `GET /scans/{id}/report` serves deduped findings + chains + coverage scoreboard; E2E against Juice Shop: 5 findings (4 confirmed, 1 potential), 18-module scoreboard.
- [ ] **No HTML/visual render of the Go report model** — the frontend (Phase 7) is meant to render it; the standalone `render.write_html` still shows the old per-scan findings list, not chains/scoreboard. Decide if a static HTML report is also wanted for the demo.
- [ ] **No integration test for `/report`** — only a manual E2E. Add one under the `RTS_IT=1` gate.
- [ ] **`rts_contracts` (Python) has no mirror of the Report/Scoreboard model** — it's Go-only. Fine while only the Go API serves it; mirror if Python ever needs to produce it.
- [ ] **Finding.ChainID never populated** — the field exists in the contract but the synthesis doesn't stamp each finding with the chain it belongs to. Frontend "click a finding → highlight its chain" (Phase 7) may want this.
- [ ] **Richer chain stitching unproven** — `CodeFile→CodeSink→Endpoint→Finding` only happens if the scanner ran with `--repo` AND a code sink maps to the exploited route. The E2E used recon-only (no `--repo`), so chains were `Host→Endpoint→Finding`. Demo a full source→route→finding chain before the presentation.
- [ ] **Dedup is per-scan and keyed on type+endpoint+file** — cross-run dedup and near-duplicate collapsing (same vuln, different concrete id) not handled.
- [ ] **Scan status not set to `done`/synthesized by the report build** — `/report` is read-only; nothing flips the scan to a terminal state after synthesis.
- [ ] **9-commit count is stale** — now 10 (Phase 6). Update when GitHub remote is added.

## Phase 7 (frontend — Kill-Chain Console) — 2026-12-25
- [x] Vite + React + TS app builds clean (`npm run build` → 161 kB JS / 10 kB CSS gzipped 51/2.7) and renders with zero console errors (verified in the browser pane).
- [x] All hero views render + interact: Swarm Hive (18-module matrix, PWNED/ARMED/DORMANT by squad), Kill-Chain Swimlane (3 lanes, full source→route→proof on the sqli chain), click-to-isolate-chain dimming, X-Ray drawer (oracle + request/response + note + Re-Fire), live-feel telemetry replay.
- [ ] **Live mode never tested against a running control-plane** — only the bundled demo fixture (`src/demo.ts`) has been exercised in the browser. Need to run with `VITE_CP_BASE` + `?scan=<id>` against the real `/report`, `/graph`, and `/ws/scan/<id>` and confirm the shapes match `src/types.ts`.
- [ ] **`/graph` endpoint + `/ws/scan/<id>` existence unverified for the frontend** — the api client calls them in live mode, but the control-plane's actual graph/WS routes/shapes weren't checked against what `api.ts` expects (node `{id,kind,value}`, event `{ts,actor,kind,data}`).
- [ ] **Re-Fire Exploit Live is a replay, not a live re-exec** — honestly labelled in the drawer. No control-plane refire endpoint exists (Phase 8). Wire `POST /scans/{id}/refire` (through the scope proxy) if we want a true live re-fire in the demo.
- [ ] **`Finding.ChainID` not used by the swimlane** — chain↔finding is matched by `Finding` node value == `finding.type`. Breaks if two findings share a type on one target; fine for the demo set. Stamp ChainID server-side for robustness.
- [ ] **No responsive/mobile pass** — laid out for a desktop demo (grid collapses under 920px but untested); no print/export of the report.
- [ ] **No Shiki source highlighting** — source snippets use plain `<pre>` (the README/plan mentioned Shiki). Cosmetic; deferred to keep the bundle lean.
- [ ] **No frontend tests / typecheck in build** — `build` runs `vite build` only (esbuild transpile, no `tsc` typecheck). Add a `tsc --noEmit` gate before submission.
- [ ] **Deploy the static `dist/`** — ties into the submission "no live deployment URL" blocker; the static bundle is ready for any static host.

## Phase 8 (integration — compose + live mode) — 2026-12-25
- [x] **Live mode PROVEN end-to-end.** Added CORS to the control-plane (`withCORS`, `CORS_ALLOW_ORIGIN` env, default `*`; unit-tested). Ran the real backend (CORS control-plane + scope proxy + stores + juice-shop), populated scan `f1a9a1c1` (scanner + 5 `run_scan --scan-id` attacks), served the frontend with `VITE_CP_BASE=http://localhost:8080` and opened `?scan=<id>`: the console shows the **LIVE** badge, 4 confirmed/1 potential, 5 kill-chains with node labels joined from `/graph`, richer OWASP labels straight from the real playbook catalog (not the fixture), WS telemetry "events:scan:{id} · live", **zero console errors**.
- [x] Verified the end-to-end event contract matches: Python `Event{ts,actor,kind,scan_id,data}` → Redis `events:scan:{id}` → Go `bus`/`hub` → WS → frontend `LiveEvent`. `/graph` serves `{id,kind,value}` nodes as `api.ts` expects.
- [x] **docker-compose completed + validated.** Created `frontend/Dockerfile` (node build → nginx) + `nginx.conf`; image builds and serves (http 200) with `VITE_CP_BASE` baked into the bundle (verified). Added **juice-shop** service + allowlist entry, control-plane `/playbooks` mount + `CORS_ALLOW_ORIGIN`, agents `DEMO_TARGET_HOST`. `docker compose --profile apps config` validates all 8 services. Added `infra/demo-run.sh` to populate a scan through the stack.
- [x] **Full `docker compose --profile apps up --build` RUN end-to-end (2026-12-25).** All 5 app images built + all 8 services came up: control-plane (200 + CORS, connected to postgres/redis via in-network DNS), exploit-engine (200), frontend nginx (200, control-plane URL baked in), juice-shop (200), agents/scanner (uv sync OK), stores healthy. The containerized frontend renders LIVE (target `http://juice-shop:3000`, scan 88623ec7, 4 confirmed/1 potential/5 chains, catalog labels).
- [x] **Fixed: agents container had no playbooks.** The Dockerfile copies only `shared/`+`agents/`, so the loader found 0 playbooks and every attack errored. Added `RTS_PLAYBOOKS_DIR` override to `agents/src/harness/loader.py` (matches the control-plane) + mounted `../playbooks:/app/playbooks:ro` in compose. 18 playbooks now visible in-container.
- [ ] **No autonomous squad worker** — the agents/scanner service images are long-running placeholders (no `tasks:<squad>` stream consumer). `POST /scans` dispatches a recon job nothing consumes; the demo is operator-driven (`infra/demo-run.sh` = scanner + `run_scan`). A streaming worker that turns `up` into a hands-off autonomous run is the remaining build.
- [x] **`demo-run.sh` executed against the live compose stack (2026-12-25).** Scanner ran in-container against `juice-shop:3000` via the in-network proxy (31 nodes/30 edges persisted), then all 5 attacks attached through the agents container; `/scans/<id>/report` returned 5 findings (4 confirmed/1 potential). The scanner's external recon CLIs are absent in-image (pure-Python fallback is the active path) but still map the surface.
- [ ] **Live kill-chains are `Host→Endpoint→Finding` only** — recon ran without `--repo`, so no CodeFile/CodeSink nodes exist; the enriched `source→route→finding` chain (shown in the demo fixture) needs a `--repo` scan to appear in live mode.
- [ ] **`/x/race` still unwired** — the rebuilt engine exposes it, but no `logic-race` playbook fires it (carried from Phase 6).
