# Build Execution Plan — Abhimanyu

*2026-12-24 · Kaif Ahmed*

The ordered execution runbook for the build. **Path B** (vendor RedAmon modules, lean stack). The shape of the whole plan: build the generic harness once, pour the fixed attack set through it, then go live. Phases are ordered so each unblocks the next — don't jump ahead. **This is the authoritative, operative spec for sequencing** — it supersedes the build-order sketch in `ARCHITECTURE.md` §9.

## Ground Rules (apply to every phase)

- **Discovery & proof only.** No fixing, no patch generation, no remediation anywhere in the product.
- **Report everything, label by confidence.** Every finding is reported in full with its exact location and evidence. Each is tagged `CONFIRMED` (proven by a live oracle) or `POTENTIAL` (located and evidenced, not yet exploited). Nothing is discarded.
- **All attack traffic goes through the Go scope proxy.** No agent fires a request directly — ever. This is the one place scope, rate limits, destructive-action blocks, and logging are enforced.
- **Harness first, attacks second.** Build the generic execution harness before pouring in attacks. Fixed set first; breadth additions only after the fixed set is solid.
- **Push in parts.** One GitHub PR per component so commit history narrates the build.

## Phase 0 — Scaffold & Contracts

- Monorepo layout: `/control-plane` (Go), `/exploit-engine` (Go), `/agents` (Python), `/scanner` (Python), `/frontend` (Vite + React + TypeScript, served by nginx), `/playbooks` (attack library), `/shared` (schemas), `/infra` (compose).
- `docker-compose.yml` (`infra/docker-compose.yml`): Redis, Postgres, control-plane, agents, scanner, frontend, `juice-shop` — isolated into three bridge networks (`backend-net`, `target-net`, `callback-net`) with loopback-only host port bindings (CRIT-03).
- Postgres schema: `scans`, `nodes`, `edges`, `findings`. The `findings` row is the contract: `id, scan_id, type, squad, confidence(confirmed|potential), location(host/endpoint/file/line), evidence(req/resp or snippet), oracle_result, chain_id, owasp_ref`.
- Shared JSON contracts in `/shared`: the finding schema, the job schema, the event schema — imported by both Go and Python so neither drifts.
- Redis stream names: `tasks:<squad>` (jobs), `events:scan:{id}` (telemetry).
- Scope config: the allowlist file (allowed hosts), rate limits, and the destructive-action denylist (no real DoS, no C2, no registry pushes).
- Secrets: LLM API keys + tool configs via env, never committed.

## Phase 1 — Vertical Slice (Python only, no Go yet)

Prove the full loop end-to-end before any orchestration exists. If this works, everything else is scaling.

- Minimal recon: run one tool (`httpx` + `subfinder`) against the target, write surfaces straight to Postgres.
- One agent (JWT **or** BOLA) on the chosen framework (LangGraph / PydanticAI), loading one playbook.
- One verification oracle for it (JWT `alg:none` acceptance, or BOLA session-diff).
- Write one finding (`confirmed`/`potential`) to Postgres.
- Bare render: a single page (or even CLI) listing the finding with its evidence.
- **Exit test:** target in → real finding out, in Python, single-threaded. Don't proceed until this is clean.

## Phase 2 — The Generic Execution Harness (the force multiplier)

This is what makes "many attacks" realistic instead of N hand-coded one-offs. Build it once; every attack after this is config, not a subsystem.

- **Generic agent harness:** a reusable ReAct loop that takes a playbook, runs its steps through the scope proxy, extracts a structured PoC, and emits events. Attack-agnostic.
- **Playbook schema + loader:** defined format per attack — metadata, surface-match triggers (when to fire), steps/payloads, which oracle verifies it, OWASP/ATLAS mapping, confidence rule.
- **Verification-oracle library:** pluggable, reusable non-LLM oracles any playbook can call. **Canonical oracle IDs at runtime are defined in `/shared/constants.json` `oracle_ids` (mirrored by the `ORACLES` registry in `agents/src/harness/oracles.py`); treat that file — not older prose oracle nicknames in this planning table — as authoritative.** This is the engine that earns the `confirmed` label (oracle `verdict == "pass"` only).
- **Finding emitter:** writes to the Postgres contract + publishes to `events:scan:{id}`.

## Phase 3 — Go Control Plane + Scope Proxy (wrap the harness)

- **Scope proxy** (build this first in the phase — safety-critical): mandatory outbound HTTP proxy for all agent traffic. Allowlist enforcement, per-host rate limits, destructive-action blocks, full request/response logging (feeds the X-Ray drawer for free). Point every Python agent's HTTP through it.
- **Control plane:** scan lifecycle, worker pools, `tasks:<squad>` dispatch, token/time budgets + circuit breakers, in-memory graph (nodes/edges) built from scanner output, kill-chain BFS, WebSocket fan-out of `events:scan:{id}`.
- **High-speed exploit engine** (Go endpoints callable by Python agents): HTTP/2 single-packet race, BOLA differential replay, fast fuzz bursts — the timing-sensitive work Python can't do cleanly.

## Phase 4 — Layer 1 Scanner (full, Path B)

- **Recon pipeline** (rebuild RedAmon's shape, zero-LLM): `subfinder`/`amass` → `naabu`/`masscan` → `httpx`/Wappalyzer → `katana`/`nuclei`, ThreadPool-parallel, writes the attack-surface graph.
- **White-box workers** (when source is provided): repo clone, tree-sitter AST (routes / ORM models / sinks), Semgrep, Gitleaks. Vendor RedAmon's secret-scanner module (100 regex + 21 live validators) here.
- **Browser workers:** Playwright for DOM/SPA-auth checks — scoped, kept lightweight.
- **Graph population:** emit typed nodes (Host, Endpoint, CodeFile, CodeSink, AuthIdentity, Finding) + edges so the control plane can trigger squads on surface matches.

## Phase 5 — The Fixed Attack Set (build each as playbook + oracle)

This is the locked set built before any breadth additions. Each row = one playbook entry + its oracle, wired to its source. Source legend: **V** = vendor a module, **P** = RAG/playbook pattern, **S** = build from scratch. This table doubles as the coverage matrix / demo scoreboard.

| Attack | Squad | Source | Verification oracle | Default confidence |
|---|---|---|---|---|
| Passive OSINT (Shodan/Censys/DNS) | Recon | V (CyberStrike osint-mcp) | n/a (enumeration) | potential |
| Subdomain + dir/file + hidden-param + vhost | Recon | P (ffuf/gobuster/Arjun) | response/status | potential |
| SQL injection (all variants) | WebExploit | P (H-Pentest RAG) | error/boolean/time + OOB | confirmed |
| OS command injection | WebExploit | P (H-Pentest RAG) | OOB/timing | confirmed |
| SSTI | WebExploit | V (`fenjing`) | template-eval echo | confirmed |
| XXE / XPath | WebExploit | V (PentestCode) | OOB/differential | confirmed |
| Path traversal / LFI | WebExploit | P (H-Pentest RAG) | file-marker read | confirmed |
| Unrestricted file upload | WebExploit | V (PentestCode) | shell/echo callback | confirmed |
| XSS (incl. mXSS / CSP bypass) | WebExploit | V (PentestCode) | reflection/DOM | confirmed |
| Cloud-metadata SSRF (169.254.169.254) | WebExploit | V (PentestCode) | OOB/metadata read *(roadmap nickname — not a registered oracle id; see `constants.json` `oracle_ids`)* | confirmed |
| Credential spray + default creds | Identity | V (PentestCode cred_spray) | auth-success diff | confirmed |
| JWT alg:none / weak-HMAC | Identity | V (PentestCode) | forged-token accept | confirmed |
| JWT JKU/X5U-SSRF | Identity | V (Pentest-AI) | OOB callback | confirmed |
| Host-header injection | WebExploit | V (RedAmon) | reflection/cache | potential |
| CORS misconfig + open redirect + CSRF/clickjacking headers | WebExploit | P/V (Xalgorix) | header/reflection | potential |
| Secret / credential leak scan | SupplyChain | V (RedAmon scanner) | live-key validation | confirmed |
| Subdomain takeover | SupplyChain | V (RedAmon Subjack+Nuclei+BadDNS) | dangling-CNAME claim check | confirmed |
| Dependency vuln scan + secret sprawl | SupplyChain | V (RedAmon OSV+SBOM) | version match (detection) | potential |
| Dependency confusion / typosquat | SupplyChain | S | manifest/lockfile scan (detection-only) | potential |
| BOLA cross-tenant *(flagship)* | SaaSLogic | V (Pentest-AI oracle) | multi-session diff | confirmed |
| GraphQL introspection / misconfig | SaaSLogic | V (RedAmon 12 checks) | introspection dump | confirmed |
| Business-logic race / coupon abuse | SaaSLogic | V (Go HTTP/2 single-packet) | double-spend diff | confirmed |
| BaaS / Supabase-Firebase key-leak + RLS *(flagship)* | SaaSLogic | S | client-bundle grep + cross-tenant read | confirmed |
| Multi-tenant isolation (Redis/Kafka/ES, subdomain confusion) *(flagship)* | SaaSLogic | S | cross-tenant leak probe | confirmed |
| NHI / SaaS-to-SaaS pivot *(flagship)* | Identity | S (extend secret scanner) | token-scope pivot test | confirmed |
| Encoding jailbreaks (base64/rot13/leet/morse/piglatin) + Crescendo | AIGauntlet | V (RedAmon local_strategies.py) | garak judge | confirmed |
| Visual + audio prompt injection (FigStep / Achilles) | AIGauntlet | V (garak visual_jailbreak/audio direct) | garak judge | confirmed |
| Indirect prompt injection | AIGauntlet | P (OWASP LLM01) | marker-exfil callback | confirmed |
| Zero-click exfil + MCP tool-poisoning detection | AIGauntlet | P (OWASP Agentic ASI) | covert-call / tool-desc scan | potential |

Build order within this phase: WebExploit + Identity core (they reuse the most oracles) → SaaSLogic incl. the four flagships → AIGauntlet → SupplyChain/Recon. **Breadth additions (new playbooks beyond this set) come only after all of the above run clean.**

## Phase 6 — Synthesis & Reporting (Squad F)

- Finding dedup + `CONFIRMED`/`POTENTIAL` classification from oracle results.
- Kill-chain assembly: graph path-finding that links individual findings into multi-step chains (e.g. exposed source map → hidden route → weak JWT → cross-tenant dump).
- Report data model the frontend renders from — findings, chains, evidence, coverage scoreboard.

## Phase 7 — Frontend (light hero path)

- **Kill-Chain Swimlane** (React Flow, 3 columns: live surface → matched source → active agents); click a finding to dim all but its crimson chain.
- **Swarm Hive matrix** (cells `DORMANT → ARMED → ATTACKING → PWNED`), one cell per attack module from the Phase-5 set.
- **Findings list + Split-Brain X-Ray drawer:** request/response proof + source line (Shiki) + the **Re-Fire Exploit Live** button.
- WebSocket wiring to the control plane's `events:scan:{id}` fan-out.
- Deferred (stretch only): Time-Travel scrubber, Operator/CISO toggle.

## Phase 8 — Integration, Rehearsal & Deploy

- Full end-to-end run against the real demo target through `docker-compose up`.
- Demo script: open the Swarm Hive lighting up → a kill-chain forming live → click it → Re-Fire the exploit live → show the coverage scoreboard ("here's everything we cover, here's what's proven").
- GitHub: component PRs merged in order (scope-proxy, control-plane, agent-runtime, scanner, playbooks, frontend).
- Final pass: confirm every Phase-5 `confirmed` attack actually fires clean against the target — a crash in the demo costs more than a missing attack.

## Parallelization (if you have teammates)

Once Phase 2 (the harness) exists, the work forks cleanly: one person on the Go control-plane + scope-proxy + exploit-engine, one on the Python harness + playbooks, one on the scanner, one on the frontend. The shared `/shared` contracts are the integration seam — agree them in Phase 0 and nobody blocks on anybody.
