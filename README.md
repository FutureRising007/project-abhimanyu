# Abhimanyu — An Autonomous red-team swarm

> A swarm of AI sub-agents that **discovers and proves** security vulnerabilities —
> traditional *and* modern AI-agentic — against a target website / SaaS platform and its
> GitHub repo, then renders a detailed, interactive, replayable report.

Built for **AI Agent Hackathon 2026** (Cosmicraft Labs · Unstop). 30-hour build, Dec 26–27 2026.

---

## The overlooked problem

Security tooling either runs dumb deterministic scanners (high noise, no reasoning) or
ships a chatbot that *talks* about vulnerabilities without proving them. Neither tests the
**new** attack surface that AI-era SaaS has opened: leaked BaaS keys, broken multi-tenant
isolation, non-human-identity credential pivots, and prompt-injection / jailbreak holes in
the app's own LLM features.

This platform is an autonomous red team: Python reasoning agents plan and chain attacks,
a Go backbone runs the concurrency and the microsecond-timing exploits, and **every claim
is confirmed by an independent, non-LLM oracle** before it's labelled proven.

## What makes it agentic (not a chatbot)

- **Context-aware decisions** — surface matching (`dispatch` / recon triggers) selects
  candidate playbooks per attack-surface node, and in agent mode the LLM chooses probes
  and tool steps from live target responses within its playbook's tool allowlist.
- **Multi-step autonomous execution** — ReAct loops plan → probe → verify → chain, and
  assemble multi-step kill-chains across findings.
- **Real external tool/API interaction** — recon CLIs, a headless browser, Postgres/Redis,
  and a mandatory scope proxy that gates all outbound traffic.

## Non-negotiable principles

1. **Discovery & proof only — never fix/patch/remediate.** Anywhere, ever.
2. **Report everything; label by confidence.** `confirmed` (a non-LLM oracle verified it
   live) or `potential` (located + evidenced, not yet exploited). `potential` is a complete
   finding, never a discarded tier.
3. **All attack traffic routes through the Go scope proxy** — the single enforcement point
   for allowlist, rate limits, destructive-action blocks, and full req/resp logging.

## Architecture

```
Frontend (Vite + React, served by nginx) ──HTTP/WS── Go Control Plane ──Redis Streams── Python Agents
                                   │  in-mem graph                     │ ReAct + playbooks
                                   │  budgets/breakers                 ▼
                                   └── Go Scope Proxy + Exploit Engine ── TARGET
                                            (allowlist · rate-limit ·
                                             HTTP/2 race · BOLA replay)
      Layer-1 Scanner (Python, zero-LLM) ── writes attack-surface graph ── Postgres + Redis
```

**Python** runs the brains (agent reasoning, recon, white-box analysis, browser checks).
**Go** runs the nervous system (orchestration, budgets, WS fan-out) and the fists (the
scope proxy and timing-sensitive exploits). See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

> Execution note: scans can be driven today via the operator CLIs (`scan_target` and
> `run_scan`, see [`docs/RUNBOOK.md`](docs/RUNBOOK.md)). The HTTP `/dispatch` endpoints push
> jobs to Redis `tasks:*` streams for squad workers; enable queue-based execution once
> worker consumers are running (`docs/RUNBOOK.md`).

## Monorepo layout

| Path | Lang | Role |
|---|---|---|
| [`control-plane/`](control-plane) | Go | Scheduler, budgets, in-memory kill-chain graph, WS fan-out |
| [`exploit-engine/`](exploit-engine) | Go | Mandatory scope proxy + high-speed timing attacks |
| [`agents/`](agents) | Python | Generic ReAct harness + per-squad agent logic |
| [`scanner/`](scanner) | Python | Layer-1 recon + white-box + browser workers (zero-LLM) |
| [`playbooks/`](playbooks) | YAML | Attack library — one entry per Phase-5 attack |
| [`shared/`](shared) | JSON + Go + Py | The contracts (finding/job/event) — the integration seam |
| [`infra/`](infra) | — | docker-compose + Postgres schema + scope config |
| [`frontend/`](frontend) | Vite + React + TS | Kill-Chain Console (built to static assets, served by nginx) |

## Running (dev)

```bash
cp .env.example .env            # fill in LLM keys locally if you want agentic mode (direct mode needs none)

# Core stores
docker compose -f infra/docker-compose.yml up -d redis postgres

# Go services — run EACH in its OWN separate terminal (each `go run` blocks in foreground)
# Terminal 1: ( cd exploit-engine && go test ./... && EXPLOIT_ENGINE_ADDR=127.0.0.1:8081 go run ./cmd/exploit-engine )
# Terminal 2: ( cd control-plane  && go test ./... && CONTROL_PLANE_ADDR=127.0.0.1:8080 go run ./cmd/control-plane )

# Python tests (uv, pinned to Python 3.12)
( cd agents  && uv sync && uv run pytest )
( cd scanner && uv sync && uv run pytest )

# Whole stack via Docker Compose ( Juice Shop target is under the 'apps' profile )
docker compose -f infra/docker-compose.yml --profile apps up -d --build
```

For exact step-by-step local and compose commands on Windows/macOS/Linux, use
[`docs/RUNBOOK.md`](docs/RUNBOOK.md) (authoritative runbook).

Demo target: **OWASP Juice Shop** on `localhost:3000`, plus a tiny multi-tenant stub
(Phase 4/5) for the three flagship attacks.

## Build status

Phase 0 (scaffold & contracts) ✅ · Phases 1–8 per
[`docs/EXECUTION_PLAN.md`](docs/EXECUTION_PLAN.md). Start here: [`CONTEXT.md`](CONTEXT.md),
then [`BUILD.md`](BUILD.md).

## Safety & ethics

Only test systems you are authorized to test. Starting a scan from the console requires you to
confirm you own or are authorized to test the target; that consent is recorded and is what
authorizes the target host into the scope proxy for the run (see
[`docs/SCAN_FLOW.md`](docs/SCAN_FLOW.md)). The scope proxy then enforces the allowlist — with a
`never_allow_hosts` hard deny that an approved scan can never override — and blocks destructive
actions (no real DoS, no live C2, no registry publishes, no live MFA-phishing). This is a
discovery-and-proof tool, not an attack platform.
