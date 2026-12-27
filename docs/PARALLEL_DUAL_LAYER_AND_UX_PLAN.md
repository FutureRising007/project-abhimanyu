# Parallel Dual-Layer Execution + Console UX — Implementation Plan

**Objective:** run the **traditional (deterministic "breadth") layer** and the **agentic (LLM
"depth") layer** *in parallel* so the swarm explores the maximum range of vulnerabilities in the
shortest time, and make the console honestly show both layers working concurrently.

**Status of the code today (verified 2026-12-27, branch `fix/proof-integrity-and-hardening`):**
- Execution is **single-threaded**: `run_scan.py:1` ("single-threaded orchestrator"); the sweep ran
  playbooks one-by-one.
- Two modes exist but run one-at-a-time: `--mode direct` (deterministic `direct_sequence`,
  `core.py:_run_direct`) and `--mode agent` (LLM ReAct loop, `core.py:_run_agent`). Selected at
  `run_scan.py:204-206`.
- The parallel *swarm* is designed but **not wired**: Go dispatch fans jobs to per-squad Redis streams
  (`bus.go` XAdd, `matcher.go` DefaultRules) but **nothing consumes them** (`server.go:161` — "nothing
  in the repo consumes tasks:* yet"); the agent/scanner containers are `sleep` placeholders.
- **Enablers already in place:** `GenericHarness.run()` builds a *fresh* `ToolContext` + `_RunBudget`
  per call (`core.py:184,194`) → one harness instance is safe to call concurrently. `RedisEventSink`
  wraps `redis.asyncio` (`events.py:40`) → concurrency-safe. The harness emits `probe`/`status`/
  `thought`/`finding` events; the console already pulses a thread on a `probe` event
  (`web/engine.ts:145`).
- **Enablers missing:** DB uses a single `asyncpg.Connection` (`db.py:27`), **no pool anywhere**.
  `ScopedClient` has **no 429 back-off** (`httpc.py`) — needed once many requests cross the proxy.
  The scope proxy already enforces per-host throttle and **returns 429 past 20 concurrent / 25 rps**
  (`ratelimit.go:11`, `infra/scope/rate-limits.yaml`), and holds the scan budget (1800 s / 2 M tokens
  / 50 k reqs).

The invariants below are **non-negotiable** and unchanged by any step here: discovery & proof only;
`confirmed` ⇔ a passing non-LLM oracle; all target traffic via the scope proxy; tests never call a
live LLM.

---

# PART 1 — Parallel dual-layer execution

## 1.0 Two tiers (ship Tier 1 first; Tier 2 is the distributed swarm)

- **Tier 1 — in-process async campaign (ship first).** A new orchestrator runs the breadth and depth
  lanes concurrently with `asyncio.gather` + bounded semaphores, reusing the existing harness. Gives
  real parallelism **today**, no new infrastructure. This is the core of the objective.
- **Tier 2 — the distributed swarm.** A long-running Redis consumer-group worker (gap A2), run as N
  container replicas, consumes the per-squad streams Go already produces. Each worker *internally*
  uses the Tier-1 engine. This is horizontal scale; it reuses every piece from Tier 1.

Both tiers call the **same per-playbook coroutine**, so there is one code path to test.

## 1.1 Foundational refactors (shared by both tiers)

### R-1. Extract a reusable per-playbook coroutine
Today the per-playbook body (start run → `harness.run` → emit findings → finish run) is inlined in
`run_scan.run()` (`run_scan.py:196-431`), tangled with scan-lifecycle ownership. Extract it:

- New module `agents/src/engine/runner.py`:
  ```
  async def run_one(pool, scan_id, pb, *, mode, target, budget, harness, sink,
                    llm_client, client_factory) -> PlaybookOutcome:
      async with pool.acquire() as conn:
          run_id = await db.start_playbook_run(conn, scan_id, pb.id, pb.squad, mode)
          client = client_factory()                 # own ScopedClient per job
          try:
              result = await harness.run(pb, client, mode=mode, scan_id=scan_id,
                                         sink=sink, role=role_for(pb), llm_client=llm_client,
                                         budget=budget)
              emitted = await emit_findings(conn, scan_id, pb, result, outcomes, sink)
              await db.finish_playbook_run(conn, run_id, status_from(result), detail=...)
              return PlaybookOutcome(pb.id, mode, status_from(result), emitted)
          finally:
              await client.aclose()
  ```
- `run_one` **must not** own `scans.status` (MED-05) — the campaign calls `finalize_scan` once at the
  end (reuse `run_scan.finalize_scan`, `run_scan.py:495`).
- Re-point `run_scan.run()` at `run_one` so the single-playbook CLI and the campaign share one body
  (zero behaviour change for the CLI; characterization test first).

### R-2. Add an asyncpg pool
- In `agents/src/db.py` (next to `connect`, `db.py:27`) add:
  ```
  async def connect_pool(postgres_url, *, min_size=2, max_size=12, command_timeout=30.0):
      return await asyncpg.create_pool(_dsn(postgres_url), min_size=min_size,
                                       max_size=max_size, command_timeout=command_timeout)
  ```
- Every `db.*` function already takes a `conn` (`create_scan`/`emit_finding`/`start_playbook_run`/
  `finish_playbook_run`/`set_scan_status`/`fetch_findings`/`load_surfaces`) — so they work unchanged
  with `async with pool.acquire() as conn`. Size `max_size ≥ breadth_conc + depth_conc + 2`.

### R-3. 429 back-off in the attack client
- `ScopedClient` (`agents/src/httpc.py`) has no retry. Add bounded exponential back-off **only on HTTP
  429** (the proxy's over-concurrency / over-rate signal, `ratelimit.go:11`), with jitter and a small
  cap (e.g. 3 tries). This lets the breadth lane degrade gracefully instead of failing a probe when
  the proxy throttles. Charge retries to the request budget as normal. (LLM 429s are already retried
  in `llm.py:145`.)

## 1.2 The lane model (which playbook runs in which layer)

- Add an optional `lane` field to the playbook YAML schema: `lane: breadth | depth | both`.
  - **breadth** — deterministic commodity checks (host-level exposure/misconfig: `exposed-vcs`,
    `exposed-dotenv`, `sensitive-config`, `open-cors`, `insecure-cookies`, `directory-listing`,
    `missing-security-headers`, `known-cve-js`, `exposed-secrets`). Run `--mode direct`. Zero-LLM, fast.
  - **depth** — attacks that benefit from reasoning (injection, auth, logic, open-ended). Run
    `--mode agent`. `exploit-open`/`ai-commander` are depth-only (no `direct_sequence`).
  - **both** — has a `direct_sequence` *and* benefits from an agent (e.g. `sqli-*`, `path-traversal`):
    run the direct probe in the breadth lane for a fast floor, and the agent in the depth lane for
    reach; dedup at emit time (see 1.5).
- Provide a **default resolver** in `agents/src/engine/lanes.py` so unlabeled playbooks still sort:
  `open_ended → depth`; `squad==Exposure and has direct_sequence → breadth`; `has direct_sequence →
  both`; else `depth`. Explicit YAML `lane` always wins.

## 1.3 The campaign orchestrator — Tier 1 (`agents/src/campaign.py`)

```
async def run_campaign(scan_id, target, *, surface, lanes=("breadth","depth"),
                       breadth_conc=12, depth_conc=4, scan_budget=ScanBudget()):
    harness = build_default_harness()               # reused across all jobs (stateless per run)
    pool    = await db.connect_pool(cfg.postgres_url, max_size=breadth_conc+depth_conc+2)
    sink    = RedisEventSink(cfg.redis_url)          # one shared, concurrency-safe
    llm     = make_llm_client(cfg)                   # shared; providers retry internally
    budget  = _CampaignBudget(scan_budget)           # shared deadline + token/req counters

    jobs = plan_jobs(scan_id, surface, lanes)        # [(pb, mode, lane), ...] via lane resolver
    sem  = {"breadth": asyncio.Semaphore(breadth_conc),
            "depth":   asyncio.Semaphore(depth_conc)}

    await sink.publish(make_event("campaign_started", f"scan:{scan_id}",
                       {"breadth": n_breadth, "depth": n_depth}, scan_id))

    async def guarded(job):
        async with sem[job.lane]:
            if budget.exhausted(): return Skipped(job)       # stop launching when the scan ceiling hits
            return await run_one(pool, scan_id, job.pb, mode=job.mode, target=target,
                                 budget=budget.per_job(job), harness=harness, sink=sink,
                                 llm_client=llm, client_factory=lambda: ScopedClient(cfg))

    results = await asyncio.gather(*(guarded(j) for j in jobs), return_exceptions=True)
    await run_scan.finalize_scan(scan_id)            # one terminal status, at the end (MED-05)
    await sink.aclose(); await pool.close()
    return summarize(results)
```

**Key properties**
- **Breadth and depth run concurrently.** Breadth jobs (cheap, no-LLM) finish in seconds and stream
  early confirmations while depth jobs (LLM) keep running — this *is* "direct breadth first, agent
  depth in parallel", achieved by launching both lanes into `gather` at once with separate caps.
- **Separate concurrency caps per lane.** `breadth_conc` high but **≤ proxy `max_concurrent` (20)** so
  it rarely trips 429 (combined with R-3 back-off). `depth_conc` low (3–4) — bounded by LLM provider
  rate limits and the 2 M-token scan ceiling.
- **Shared, central budget.** `_CampaignBudget` holds the scan deadline (1800 s) + token/request
  counters (mirrors `rate-limits.yaml` scan_budget and the Go circuit-breaker in `budget.go`); jobs
  check it before launching and the per-job `agent_budget` (60 k/120 s/400) still applies inside each
  `harness.run`. Counter updates must be atomic (single event loop → plain ints are safe; if you move
  to threads, add a lock).
- **Resource reuse (safe):** one `GenericHarness` (fresh ctx/budget per run, `core.py:184,194`), one
  pool, one sink, one LLM client; **one `ScopedClient` per job** (don't share — isolates per-run
  budget charging in `core.py:_charge_http`).

## 1.4 Entry point / CLI
- New `agents/src/run_campaign.py`:
  `python -m src.run_campaign --scan-id <id> --target <url> [--lanes breadth,depth]
   [--breadth-conc 12] [--depth-conc 4]`.
- It loads the scan's surface via `db.load_surfaces` (recon must have run — attach to the
  frontend scan id exactly as the sweep did), builds jobs, calls `run_campaign`.
- `demo-run.sh` / `sweep.sh` collapse to **one** `run_campaign` call.

## 1.5 De-duplication (for `both`-lane playbooks)
- A playbook that runs in both lanes can emit the same issue twice. Add an **emit-time idempotency
  key** in `emit_finding`/`emit_findings` (`agents/src/harness/emitter.py`) on
  `(scan_id, type, location, oracle)`: first writer wins, and a `confirmed` always supersedes a
  `potential` for the same key (never discard distinct proof — mirrors the Go dedup contract at
  `matcher.go:212-241` and the dedup test in `synth_test.go`). This keeps the scoreboard stable
  regardless of which lane finishes first.

## 1.6 Tier 2 — the distributed swarm (gap A2, builds on Tier 1)
- New `agents/src/worker.py`: `XGROUP CREATE` / `XREADGROUP` / `XACK` on `shared.JobStreams[squad]`
  (and `tasks:recon`); decode the `shared.Job` the Go side already writes (`bus.go:111-124`); call
  `run_one` for it; ack. Add the **lane/mode** into the Job (or have the worker run both lanes for a
  `both` playbook). A worker can itself use `run_campaign`'s semaphores so each replica is internally
  parallel too.
- Run **N replicas** (compose `scale`/`deploy.replicas`) → cross-squad parallelism at the process
  level, on top of Tier-1 intra-process parallelism.
- Replace the `sleep` CMD in `agents/Dockerfile` + `scanner/Dockerfile` with the worker; flip
  `SetWorkersEnabled(true)` (`server.go:161`) so `POST /scans` enqueues; gate on `RTS_WORKERS_ENABLED`.
- **At-least-once delivery** → the 1.5 emit-time idempotency key makes re-delivery safe;
  consumer-group pending-claim gives retry-on-crash.

## 1.7 Invariants & safety under concurrency (must hold)
- **Target safety is the proxy's job, and it already holds at any concurrency** — per-host 25 rps /
  20 concurrent, 429 past that (`ratelimit.go:11`). The orchestrator caps only avoid wasting cycles on
  429s. Bounded bursts (`/x/race`, `/x/fuzz`) stay bounded (`engine.go:33`).
- **Proof-integrity untouched** — `run_one` uses the same harness + the same non-LLM oracles;
  `confirmed` still requires an oracle `pass`. Parallelism never touches the verdict path.
- **No cross-run state** — isolated `ToolContext`/`_RunBudget` per run (`core.py:184,194`); per-job
  `ScopedClient`; pooled DB conns. Results are order-independent.
- **Budget circuit-breaker** — central `_CampaignBudget` + per-job `agent_budget`; stop launching on
  scan-ceiling trip.

## 1.8 Tests (TDD, keys blanked, fake LLM + fake redis)
- `run_one` isolation: two concurrent fake runs don't share ctx/budget; pool acquire/release.
- Lane resolver: explicit `lane` wins; defaults sort as specified.
- Campaign: breadth+depth jobs run concurrently (assert overlap via timestamps on a fake clock);
  both findings land under one scan; `finalize_scan` called once; budget stop halts new launches.
- Dedup idempotency: a `both` playbook emits once; `confirmed` supersedes `potential`.
- 429 back-off in `ScopedClient` (feed a 429-then-200 transport).
- Tier 2: a job on the stream drives exactly one `run_one` + ack (fake redis).

## 1.9 Effort & order
1. R-1 extract `run_one` + R-2 pool — **M** (unblocks everything).
2. `campaign.py` Tier-1 parallel (breadth+depth) + `run_campaign` CLI — **M** ← core objective.
3. lane field + resolver + R-3 429 back-off + 1.5 dedup — **S–M**.
4. Tier-2 worker (A2) + N replicas — **M**.

---

# PART 2 — Console UX (honest labels + parallel visibility)

## 2.1 "Not run" → "No surface found" (honesty fix)
- `frontend/src/web/model.ts:59` — `STATUS_LABELS.not_fired: "Not run"` → **`"No surface"`** (tooltip:
  "No matching attack surface was discovered — nothing to attack here").
- `frontend/src/App.tsx:203` — the idle status line `${counts.not_fired} not run` → `… no surface`.
- Visually separate the three outcomes so a miss never reads as a skip (`web/draw.ts` thread colour +
  `model.ts`): **Held** (`ran_failed` = attacked, resisted) = solid muted; **No surface**
  (`not_fired`) = dimmed/outline; **Run error** (`run_error`) = warning amber.
- **Do not** relabel `not_fired` as "attempted" — that would claim an attack we never sent and break
  the proof-honesty rule. Once Part 1 + authenticated recon (gap A1) land, these surfaces appear and
  the rows move `No surface → Held/Confirmed` naturally.

## 2.2 Parallel-progress animation (show the swarm working)
- **Backend:** emit a per-playbook **`running`** event at the top of `run_one`
  (`make_event("running", f"playbook:{pb.id}", {"squad": pb.squad, "lane": lane}, scan_id)`) and a
  terminal event at the end. The control-plane hub already relays every scan event to the WS
  (`hub.go`), so no control-plane change is needed.
- **Frontend:** `running` is already a known status (`model.ts:54`). In the live handler
  (`App.tsx:139` / `web/engine.ts`), set a thread's status to `running` on its `running` event and
  clear it on the finding/held refresh. `web/sim.ts` already flashes a thread on a `probe` event
  (`engine.ts:145`) and cracks it on a break (`sim.ts:243`) — add a **sustained pulse** for
  `running` threads. When Tier-1 runs many jobs at once, **multiple threads pulse simultaneously** →
  the parallel swarm is visible.
- Add an **"N attacks in flight"** counter to `ConsoleHeader` from the count of `running` threads.

## 2.3 Dual-pass (lane) visibility
- Carry the **lane** through to the UI: add `lane` to the scoreboard row in
  `control-plane/internal/synth/synth.go` (the `add(...)` cell), to the `Report`/`Thread` types
  (`frontend/src/api.ts`, `frontend/src/web/model.ts`), from the playbook YAML `lane` field.
- Group/colour the spokes by lane and show a legend: **Breadth (deterministic)** vs
  **Depth (AI agent)** — so the user literally sees both layers running in parallel.
- `ConsoleHeader`: "Breadth X/Y done · Depth A/B running".

## 2.4 Tests (`node --test`, `frontend/src/*.test.ts`)
- `model.ts`: `not_fired` renders "No surface".
- A `running` event sets the thread to `running` and a later `finding` clears it.
- Lane tagging maps a row to the right lane/colour.

## 2.5 Effort
- 2.1 relabel — **S**. 2.2 running-event + pulse — **M**. 2.3 lane visibility — **M** (needs the
  `lane` field from Part 1).

---

# Combined sequencing

| # | Item | Part | Priority | Effort |
|---|------|------|----------|--------|
| 1 | Extract `run_one` + asyncpg pool | 1 (R-1,R-2) | **P0** | M |
| 2 | `campaign.py` Tier-1 parallel breadth+depth + CLI | 1 | **P0** | M |
| 3 | "Not run" → "No surface" relabel + 3-state colours | 2.1 | **P1** | S |
| 4 | lane field + resolver + 429 back-off + emit dedup | 1 | **P1** | S–M |
| 5 | `running` event + parallel-progress animation | 2.2 | **P1** | M |
| 6 | lane visibility in console | 2.3 | **P1** | M |
| 7 | Tier-2 worker (A2) + replicas | 1.6 | **P2** | M |

**Do 1→2 first** (they deliver parallel breadth+depth today), **3** alongside (tiny, high-visibility),
then **4–6** (make it correct and legible), then **7** (distributed scale). Every item preserves the
four invariants; items 2, 4, 7 ship with the tests in 1.8, items 3, 5, 6 with the tests in 2.4.

## Risks
- **LLM provider concurrency/rate limits** → keep `depth_conc` low; `llm.py` already retries (:145).
- **Proxy 429 under breadth load** → cap `breadth_conc ≤ 20` and add R-3 back-off.
- **DB pool sizing** → `max_size ≥ breadth_conc + depth_conc + 2`.
- **WS event flood** → the console already debounces refresh (`App.tsx:126 scheduleRefresh`); the new
  `running` events are low-volume (one per playbook start).
- **Budget races** → single event loop keeps counters safe; add a lock only if workers go threaded.

*This document also records the two console UX gaps requested: the "No surface found" relabel (2.1)
and the parallel-progress animation (2.2), plus dual-pass lane visibility (2.3). Part 3 below is the
visual-design spec for those three changes.*

---

# PART 3 — UI/UX design spec (visual detail for Part 2)

This section pins down the look-and-feel the Part 2 items only sketched: exact colours (from the
existing `frontend/src/theme.css` palette — no new design language), the pulse motion, and
header/legend/list mockups. **Where each change lives:** the web view is a WebGL/canvas scene drawn
each frame by `web/sim.ts` + `web/draw.ts` (threads, nodes, breaks) — so thread **state, colour and
motion are canvas render code, not CSS**. The header counter, the lane legend, and the list view are
**DOM/CSS** in `App.tsx`/`ConsoleHeader` + `theme.css`.

## 3.0 Existing palette (from `theme.css:3-12`) — reuse, don't invent

| Token | Hex | Current meaning | Reused here for |
|-------|-----|-----------------|-----------------|
| `--hot` | `#ff6b45` | confirmed finding (orange) | confirmed — unchanged |
| `--pot` | `#f2c14e` | potential finding (yellow) | potential — unchanged |
| `--bone` | `#fff4ea` | primary text (warm white) | **running** glow (neutral = activity) |
| `--dim` | `#cbbccb` | muted text | Held threads + breadth legend |
| `--mauve` | `#6b5562` | secondary/edge | Held/Run-error base |
| `--plum` | `#49304a` | panels, borders | No-surface ghost threads |
| `--ink` | `#21131f` | background | — |

**Design logic:** warm hues (`--hot`, `--pot`) stay reserved for **outcomes** (findings). Neutral
tones (`--bone`, `--dim`, `--mauve`, `--plum`) carry **process/non-finding** states. This keeps the
single strongest visual signal — a warm thread — meaning "we proved something," exactly as the
proof-integrity rule intends.

## 3.1 Status visual language (colour **and** form — never colour alone)

The three non-finding states differ by **form** first (accessible without colour), so a miss can
never be mistaken for a skip or an engine crash. Applied in `web/draw.ts` per-thread render and
mirrored by labels in the list view.

| Status (label) | Thread form | Node | Colour | Motion |
|----------------|-------------|------|--------|--------|
| **running** | intact, taut | brightened | `--bone` glow | sustained pulse (3.2) |
| **Confirmed** (`confirmed`) | torn / snapped | spark | `--hot` | one break flash (existing `tear`) |
| **Potential** (`potential`) | kinked, intact | swollen | `--pot` | gentle kick (existing) |
| **Held** (`ran_failed`) | intact, slack | normal | `--mauve` solid | static (settled) |
| **No surface** (`not_fired`) | ghost: ~30% alpha, thin, **no node** | — | `--plum` @ 0.3 | static |
| **Run error** (`run_error`) | **dashed / severed mid-thread** + `⚠` marker | normal | `--mauve` + `--pot` ⚠ dot | static |

- **Held vs No-surface** is the honesty fix made visible: Held = a real, intact thread we attacked
  and the control held; No-surface = a faint ghost, because nothing was there to attack.
- **Run error** is the one "our side failed" state — a severed thread reads as "we reached for it and
  our tool broke," distinct from both a miss and a held control.

## 3.2 The "running" pulse (canvas, `web/sim.ts` + `web/draw.ts`)

Add a per-thread active flag and a frame-driven glow. The sim already runs a `tick` loop and tracks
`heat[i]` for the fuse burn; add a parallel `active: Float32Array` (0 = idle, >0 = running since that
tick). Set it on a `running` event, clear it on the thread's terminal event.

- **Glow alpha** (on the `--bone` stroke, over the thread's base colour):
  `a = 0.35 + 0.35 * (0.5 + 0.5 * Math.sin(ω * tick + i * 0.4))` → oscillates **0.35 → 0.70**.
- **Node breathing scale:** `1.0 + 0.18 * (same sin)` — subtle, ~18%.
- **Period ≈ 900 ms.** At the scene's ~60 fps that is 54 ticks, so `ω = 2π / 54 ≈ 0.116 rad/tick`.
- **Per-thread phase offset `i * 0.4 rad`** so concurrent runners shimmer out of sync — the eye reads
  a *swarm* working, not a row of blinkers flashing in unison. This is the core "parallel is visible"
  cue; when Tier-1 runs 12 breadth + 4 depth jobs, ~16 threads pulse at staggered phase at once.
- **Reduced motion:** `sim.calm` already exists (`sim.ts` constructor). When `calm`, skip the
  oscillation — render a steady `--bone` glow at alpha 0.5 and a static enlarged node instead.
- **Transition out:** on the terminal event, ease `active[i]` to 0 over ~300 ms (ease-out) before the
  existing `tear`/kick/settle plays, so a thread doesn't snap from pulsing to broken.

Reuse, don't duplicate: the existing `probe(i)` shiver (one request landing, `engine.ts:145`) still
fires *on top of* the sustained pulse — brief kick over steady glow reads as "a live agent just
poked this surface."

## 3.3 "N attacks in flight" counter (DOM, `ConsoleHeader`)

Placed in the header strip beside the brand/`.mode` pill (`theme.css:35,39`). Shown only while
`n > 0`; `n` = count of threads with `active > 0`.

```
┌ RedTeam Swarm ──────────────────────────────┐
│  RedTeam Swarm        [● LIVE]   ● 16 in flight   │   ← "● 16 in flight" new
└──────────────────────────────────────────────┘
```

- Text `--dim`, number `--bone` bold; a small `--bone` dot that reuses the 3.2 pulse (CSS
  `@keyframes` for this DOM dot, 900 ms, `prefers-reduced-motion` → static).
- CSS: add `.inflight { color: var(--dim); font-size: 15px; }` and `.inflight b { color: var(--bone); }`.

## 3.4 Dual-pass lane legend + grouping (canvas + DOM)

Carry `lane` (breadth | depth) from the scoreboard row through to the `Thread` model (Part 1 §2.3),
then:

- **Grouping (canvas):** the scene already arcs threads by squad (`sim.ts` `squadAngles`). Add a thin
  lane divider and keep breadth spokes visually *cooler/thinner* (1 px, `--dim` base) and depth spokes
  *slightly heavier* (1.5 px, `--bone` base) so the two layers are separable at a glance even before a
  finding lands.
- **Legend (DOM, bottom-left near `.actions`, `theme.css:53`):** two chips —
  ```
  ── ● Breadth · deterministic      ═ ● Depth · AI agent
  ```
  breadth chip dot `--dim` + thin rule; depth chip dot `--bone` + heavy rule. Mirrors the thread
  weights so the legend teaches the scene.
- **Header counts:** `Breadth 9/9 · Depth 2/6` in `--dim`, next to the in-flight counter — the user
  sees the fast deterministic layer finish while the agent layer keeps running.

## 3.5 List view parity (DOM, `theme.css` + `model.ts`)

The list already colours confirmed/potential rows (`theme.css:89-90`). Extend the same pattern:

- `li.held > .module span { color: var(--mauve); }` — label "Held".
- `li.no_surface > .module span { color: var(--mauve); opacity: .6; }` — label "No surface".
- `li.run_error > .module span { color: var(--mauve); }` with a leading `⚠` glyph — label "Run error".
- Labels come straight from `STATUS_LABELS` (`model.ts:51-60`) after the 2.1 rename — no divergence
  between list and web view.

## 3.6 Accessibility & motion

- **Never colour-only:** every state above carries a distinct *form* (torn/kinked/intact/ghost/
  dashed) and a *text label* in the list view; colour is reinforcement.
- **Contrast:** `--bone`/`--dim` on the `--ink` radial background already pass; the No-surface ghost
  keeps its list-view text label at full opacity so a 30% canvas thread is never the only signal.
- **`prefers-reduced-motion`:** honoured by `sim.calm` (canvas) and a media query on the DOM dot — no
  pulsing for users who opt out; state is shown by colour + form + label instead.
- **Focus:** unchanged — existing `--bone` focus ring (`theme.css:22`).

## 3.7 New tokens / CSS to add (the complete delta)

- **No new colour tokens required** — everything maps to existing `theme.css` vars. (Optional only if
  design later wants a dedicated Run-error amber: `--warn: #d98324`; the spec above avoids it by using
  form + the existing `--pot` ⚠ dot.)
- **New CSS classes:** `.inflight` (+ `.inflight b`), `.lane-legend` + `.lane-chip`, and the list
  modifiers `li.held`, `li.no_surface`, `li.run_error` (3.5), plus one `@keyframes inflight-pulse`.
- **New canvas state:** `active: Float32Array` in `WebSim`, its set/clear on `running`/terminal
  events, and the 3.2 glow/scale in the `draw.ts` thread pass.

## 3.8 Design-work effort (refines Part 2 estimates)
- 3.1 + 3.5 status colours/forms + list parity — **S** (mostly `draw.ts` branch + CSS).
- 3.2 running pulse — **M** (new `active` buffer + render pass + reduced-motion branch).
- 3.3 in-flight counter — **S**.
- 3.4 lane grouping + legend — **M** (needs the `lane` field from Part 1 §2.3).
