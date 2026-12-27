# System Architecture & Build Plan — Abhimanyu

*2026-12-24 · Kaif Ahmed*

The build-ready architecture for the platform: a swarm of Python AI sub-agents, orchestrated by a Go concurrency backbone, that autonomously **discovers and proves** vulnerabilities across a target's live web/API/cloud surface (and optionally its source code), then reports them. Module picks come from the two benchmark docs (`Final Platform Integration Picks — Traditional/Modern Attack Benchmark`); this doc is how they fit together and in what order to build them.

> **Sync note (2026-12-24):** this doc originally used `CONFIRMED_POC` / `THEORETICAL` terminology and an earlier build-order sketch in §9. Both are superseded — the live spec uses `CONFIRMED` / `POTENTIAL` (see `EXECUTION_PLAN.md`'s Ground Rules) and the Phase 0–8 sequence in `EXECUTION_PLAN.md`. This file is corrected below to match. Keep this file as the canonical reference for *topology, language split, data flow, scope guard, data stores and frontend scope* — defer to `EXECUTION_PLAN.md` for the actual build sequence.

## 1. Design principles + the one decision to lock first

Three principles carried straight from the research:

- **Discovery & proof only.** Every surface either reports a finding or proves it by re-exploitation. Nothing in the product fixes, patches, or recommends fixes.
  *(Locked, restated directly by Kaif: "No fixing, we are building this product to only break things with the power of traditional & AI agentic attacks." This constraint drifted back into the plan three separate times — a "CypherFix" auto-patch feature, a Gemini-pasted arch doc, and a UI doc's "Auto-Patch" column — all three were caught and cut. Treat any future "fix/patch/remediate" feature request as scope creep to flag, not implement.)*
- **Proof over speculation.** A finding is `CONFIRMED` only if an independent, non-LLM oracle verified it (the Pentest-AI pattern). Everything else is `POTENTIAL` — **not a lesser label**: it is still reported in full with exact location and evidence, never discarded or downranked. The confidence split is the credibility engine that lets the platform safely go wide on attack count without one false positive discrediting everything.
- **Deterministic work costs zero tokens.** Recon, scanning, fuzzing, and the high-speed network attacks are mechanical (Go/CLI). LLM reasoning is spent only on judgment — which surface, which playbook, how findings chain.

**The decision locked before writing any code — how much of RedAmon to actually run:**

- *Path A — run RedAmon whole as Layer 1.* Free recon pipeline, Neo4j graph, MCP interface; Go bridge polls Neo4j over Bolt and triggers its MCP. Saves build time, but inherits Neo4j + LangGraph + Next.js whether wanted or not, debugging an unfamiliar large codebase under a 30-hour clock, and carries "you just wrapped RedAmon" originality risk in judging.
- *Path B — vendor RedAmon's modules only.* Lift the specific, MIT-licensed modules the benchmarks picked (secret scanner, `local_strategies.py`, the recon-pipeline shape, OSV+SBOM), build a lean, original Layer 1 and a tiny in-house graph. More original, far lighter stack, no Neo4j, no foreign scaffolding — costs a few hours rebuilding recon orchestration (wrapping the same CLI tools everyone wraps anyway).

**Decision: Path B.** Everything below assumes Path B. (On Path A, the only deltas would be: keep Neo4j, swap §2's "Layer 1 Scanner" for "RedAmon container + MCP/Bolt bridge," and §7 becomes moot — not taken.)

## 2. System topology

```
+-----------------------------------------------------------+
|  FRONTEND  -  Vite + React (nginx) dashboard (light)      |
|  3D kill-chain web | recorded proof panel | list view     |
+---------------------------^-------------------------------+
                            |  WebSocket (live telemetry)
+---------------------------+-------------------------------+
|  GO CONTROL PLANE  (orchestration + event hub)             |
|  scheduler | worker pools | in-memory kill-chain graph     |
|  token/time budgets | circuit breakers | WS fan-out        |
+---+-----------------------^------------------------+-------+
    |  jobs -> Redis Streams | events <- Redis Stream | trigger
    v                       |                         v
+----------------------+    |      +-------------------------+
| PYTHON AGENT POOL    |    |      | LAYER 1 SCANNER         |
| LangGraph ReAct      |    |------| recon: subfinder/httpx/ |
| playbooks + RAG      |    |      | nuclei ; white-box:     |
| structured PoC       |    |      | tree-sitter/semgrep     |
+---------+------------+           +------------+------------+
          |  scoped / high-speed HTTP          |  writes surface
          v                                    v
+------------------------------+     +-------------------------+
| GO SCOPE PROXY + EXPLOIT ENG |     | STORES                  |
| allowlist | rate limit |     |---->| Postgres: nodes/edges,  |
| HTTP/2 race | BOLA replay |  | tgt | findings, scans         |
| full req/resp logging        |     | Redis: streams + cache  |
+------------------------------+     +-------------------------+
```

| Service | Lang | Owns |
|---|---|---|
| Control Plane | Go | Job scheduling, worker-pool state, per-host rate limits, token/time budgets & circuit breakers, in-memory kill-chain graph, WebSocket fan-out to the UI |
| Scope Proxy + Exploit Engine | Go | Mandatory outbound proxy for ALL agent traffic (allowlist + logging), plus the timing-sensitive attacks: HTTP/2 single-packet race, BOLA differential replay, fast fuzz bursts |
| Agent Pool | Python | The specialist squads — LangGraph/PydanticAI ReAct loops, playbook + RAG loading, LLM calls, structured PoC extraction |
| Layer 1 Scanner | Python | Deterministic recon (subfinder/httpx/nuclei/katana…) + white-box code analysis (tree-sitter AST, Semgrep, Gitleaks) + Playwright browser checks; writes the attack surface into the graph |
| Stores | — | Postgres (nodes/edges, findings, scans) + Redis (streams + cache) |

## 3. Language split — the precise boundary

One correction to "Go should run the agents": Go must **not** run agent reasoning. An agent's wall-clock time is ~95% spent waiting on LLM API responses — that's network I/O, which Python `asyncio` with a semaphore (15–20 concurrent calls per worker) handles cleanly, and every serious agent framework, MCP SDK, and structured-output library is Python-first. Writing ReAct loops in Go would cost 3× the dev time for zero latency benefit.

Go's real, non-substitutable wins are three:

1. **Concurrency backbone** — goroutines/channels tracking hundreds of agent states, timeouts, and budgets with tiny memory and no GIL.
2. **The single scope-enforcement chokepoint** (see §6).
3. **Microsecond-timing attacks** — HTTP/2 single-packet race conditions that Python `asyncio` can't do cleanly.

So: **Python runs the swarm's brains; Go runs the swarm's nervous system and its fists.**

## 4. End-to-end data flow

1. Target submitted → Go Control Plane opens a scan, registers scope (allowed hosts) in the proxy.
2. Layer 1 Scanner runs deterministically (zero LLM): recon populates live assets; white-box (if source provided) adds code sinks/routes/auth middleware. All of it writes nodes + edges into the graph.
3. Go watches the graph; as new surfaces appear it dispatches typed jobs into Redis Streams (`tasks:identity`, `tasks:saas_logic`, `tasks:ai_redteam`, …).
4. Python agent workers consume their stream, run ReAct loops, load the matching playbook/RAG, and whenever they need a scoped or high-speed HTTP action they call the Go Exploit Engine rather than firing directly.
5. Every agent thought, HTTP probe, and breach event is published to `events:scan:{id}`.
6. Go fans `events:scan:{id}` out over WebSocket to the UI — and that same stream is the data source for any replay/timeline view, for free.
7. The synthesizer (Squad F) marks each finding `CONFIRMED` vs `POTENTIAL`, assembles kill-chains from the graph, and the report renders.

## 5. The glue — Redis Streams

Redis Streams over gRPC/Kafka is the right call — writing `.proto` schemas and dual-language stubs, or standing up Kafka, burns hours not available. Keep it simple:

- **Job streams** (Go → Python): `tasks:<squad>`, payload = typed JSON `{scan_id, node_id, surface, playbook_hint, budget}`.
- **Event stream** (everyone → Go → UI): `events:scan:{id}`, payload = `{ts, actor, kind: thought|probe|finding, data}`. One stream, consumed by Go for WS fan-out and by the synthesizer for findings.
- Python concurrency: `asyncio` + semaphore, one worker container powering dozens of sub-agents.

## 6. Scope guard & safety — the single most important service

Route **all** outgoing attack traffic through the Go proxy. It's not just plumbing — it's where every safety constraint from the benchmarks gets enforced in one place:

- **Allowlist** — an LLM hallucinating an out-of-scope domain simply can't reach it; the proxy drops it.
- **Rate limits & budgets** — per-host throttling, token/time circuit breakers, so a runaway agent can't hammer the target or burn the budget.
- **Destructive-action blocks** — no real DoS floods, no dependency-confusion registry pushes (detection-only), no live C2 establishment, no MFA-phishing execution. The proxy refuses them centrally instead of trusting every agent to behave.
- **Full request/response logging** — automatically feeds the X-Ray drawer and any replay view, no extra code.

One chokepoint = one place to get scope and safety right, which matters a lot when the attackers are non-deterministic LLMs.

## 7. Data stores — drop Neo4j (on Path B)

For a single target scan the graph is tiny (dozens to low-hundreds of nodes) and the kill-chains are short paths. That doesn't need Neo4j + Cypher + a Bolt driver — it needs an adjacency structure and a BFS.

- **Build the graph in-memory in the Go Control Plane** (it already holds live scan state), run kill-chain path-finding there, serialize nodes+edges JSON to React Flow over WebSocket.
- **Persist to Postgres** as `nodes`/`edges`/`findings` tables so a scan can reload; recursive CTEs cover any path query needed server-side.
- **Redis** for streams + cache only.

Neo4j only earns its keep on Path A, where RedAmon ships it anyway. Standing it up fresh for Path B is infrastructure and a Cypher learning curve not needed here.

## 8. Frontend — the light cut, and the scope fixes

Per "keep it light, focus on the use case": build the hero path end-to-end, defer the rest.

**Build (hero path):**

> The shipped console merges the three views below into one 3D web. See `frontend/README.md`.

- **Kill-Chain Swimlane** — React Flow, three columns (live surface → matched source → active agents), click a finding to dim everything but its crimson kill-chain. The one signature view.
- **Swarm Hive matrix** — the 10×10 cell grid, cells `DORMANT → ARMED → ATTACKING → PWNED`. Cheap to build, high wow, makes "100+ playbooks" tangible.
- **Split-Brain X-Ray drawer** — raw request/response proof + source line (Shiki/Monaco) + the **Re-Fire Exploit Live** button (proof/re-exploitation — fully on-scope and the best live-demo moment).

**Defer (stretch):** Time-Travel scrubber, dual-persona Operator/CISO toggle.

**Scope fixes — the pasted UI plan reintroduced fixing in three places; cut or reframed:**

- *X-Ray Column 3 "Auto-Patch & Verify" + the "remediation agent"* → **cut**. Replaced with **"Blast Radius & Chain Impact"** — what this finding unlocks downstream. Discovery value, not remediation.
- *"What-If Fix Simulator"* → kept the graph-severing animation, **reframed as "Chokepoint Analysis"**: which single entry point collapses the most attack paths. Same wow, and it's discovery output (tells a defender where the leverage is) without the product doing the fixing.
- *Emerald "Patched & Verified Blocked" color* → repurposed to **"Tested, not exploitable"** (a probe the target withstood — a real negative finding).
- **Kept:** the crimson/amber/cyan semantic discipline and the tactical mission-control aesthetic.

## 9. Build order & deployment

> **Superseded by `EXECUTION_PLAN.md`'s Phase 0–8 sequence.** Kept here for the underlying rationale only.

Build the vertical slice in Python first — before any Go. Target → one recon tool → one agent (JWT or BOLA) → one finding → Postgres → a bare HTML list. Prove the full loop works end-to-end, *then* wrap Go around it. Rationale: the Go+Redis glue is the highest-overhead part of the system; don't let it block a working demo, and if time runs out a Python-only single-threaded version still demos a real finding.

**Deployment:** one `docker-compose` (`infra/docker-compose.yml`) — Go control-plane + exploit-engine scope proxy, Python agents/scanner services, Redis, Postgres, Vite/React frontend on nginx. Local for dev and demo; nothing cloud-hosted needed for the pitch. **GitHub:** push in parts with a real PR per component (scope-proxy, control-plane, agent-runtime, scanner, frontend). If PR activity counts toward judging, this also makes the commit history narrate the build.

## 10. Verdict on the attached UI/backend plan

**Keep as-is (it's good):** the Python+Go split with the exact boundary drawn; Redis Streams over gRPC/Kafka; `asyncio`+semaphore for LLM concurrency; **Go as the mandatory outbound proxy** (the single best idea in the original plan — it's the scope guard and the logging layer in one); the mission-control aesthetic; the React Flow 3-column kill-chain.

**Changed before building:** Path A vs B decided (B, §1); dropped the "Go runs the agents" framing for the precise split (§3); dropped Neo4j on Path B (§7); cut/reframed the auto-patch, remediation-agent, and fix-simulator elements (§8); pared the five views to the hero set (§8).
