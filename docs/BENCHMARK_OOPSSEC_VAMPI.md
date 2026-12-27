# Benchmark + gap/implementation report — OSS OopsSec & VAmPI

**Date:** 2026-12-26 · **Targets (authorized, user-owned Cloudflare tunnels):**
- OSS OopsSec — `https://terrorist-malpractice-discipline-barbie.trycloudflare.com/` · recon scan `f01df03a`
- VAmPI — `https://dressing-numerous-visual-weapon.trycloudflare.com/ui/` · recon scan `2fdc03fc`

Both are **tier-2** ground-truth targets (a known, enumerable vuln list), so scoring is exact on the
denominator but has **no server-side solve-state endpoint** (unlike Juice Shop), so a confirmed
finding is matched to a challenge **semantically**, not by a flipped flag. Our invariant holds
throughout: `confirmed ⟺ a passing non-LLM oracle`, so every number below is proof-backed, 0-FP.

---

## 0. Executive summary

| Target | Ground truth | Recon surface | Confirmed | Potential | Honest read |
|---|---|---|---|---|---|
| OSS OopsSec | **38 challenges** | 413 nodes (api=10, login_form=31, jwt=3, query_param=321, client_bundle=37) | **1** (exposed `/.git`) | 1 | Discovery is excellent; **confirmation is gated by missing authenticated-session + business-logic + crypto capabilities** |
| VAmPI | **9 vulns / 14 routes** | 16 nodes, OpenAPI parsed → 12 routes | **1** (SQLi) | 0 | SQLi proven on a live API; the token-gated half (BOLA, pwd-change, JWT) is blocked by the same **no register-to-token** gap |

**Headline:** our recon generalizes beautifully (OpenAPI fully parsed on VAmPI; 413-node surface +
344 captured XHRs on a Next.js SPA). The score ceiling is **not discovery** — it is the **attack
library**: the swarm runs **unauthenticated black-box** with deterministic single-shot oracles, and
most OSS OopsSec challenges are **authenticated, multi-step, business-logic, or crypto** vulns. The
implementation report (§3) is the plan to raise the ceiling, ordered by score-per-unit-effort.

---

## 1. OSS OopsSec — result & per-challenge coverage

Tech: Next.js (App Router) + React + TypeScript + Prisma + SQLite. Full 28-playbook agent sweep ran
clean (28/28 executed, 0 errors, 0 fallbacks). Result: **1 confirmed, 1 potential, 26 control-held.**

- **Confirmed:** `exposed-vcs` — `/.git/config` served (HTTP 200, VCS signature) → challenge #4
  *exposed-git-repository*. Matches ground truth exactly.
- **Potential:** one soft-pass (recorded, not confirmed — correct under the invariant).

### Why only 1/38 — the coverage map

Each challenge mapped to the nearest capability and the reason it did/didn't confirm:

| # | Challenge | Have a playbook? | Confirmed? | Blocker |
|---|---|---|---|---|
| 4 | exposed-git-repository | ✅ exposed-vcs | ✅ | — |
| 1 | public-env-variable | ◺ baas-keyleak (key-shaped only) | ✗ | leak is a non-key `NEXT_PUBLIC_*` string; secret scan wants a known key pattern |
| 2 | information-disclosure-api-error | ◺ sqli-error-based | ✗ | no **verbose-error / stack-trace** oracle |
| 3 | plaintext-password-in-logs | ✗ | ✗ | needs log access (not black-box) |
| 5 | exposed-mcp-config | ◺ sensitive-config | ✗ | MCP config paths (`/.mcp/…`, `mcp.json`) not in probe list |
| 6 | insecure-direct-object-reference | ◺ bola | ✗ | **needs authenticated session** |
| 7 | open-redirect | ✅ open-redirect | ✗ | redirect param not discovered / behind auth |
| 8 | broken-object-level-authorization | ◺ bola | ✗ | **needs 2 authed sessions** (couldn't mint) |
| 9 | broken-function-level-authorization | ✗ | ✗ | no **BFLA** oracle (admin fn as normal user) |
| 10 | path-traversal | ✅ path-traversal | ✗ | file param not discovered / behind auth |
| 11 | client-side-price-manipulation | ✗ | ✗ | no **business-logic / price-tamper** oracle |
| 12 | mass-assignment | ✗ | ✗ | no **mass-assignment** oracle; needs auth |
| 13 | middleware-authorization-bypass | ◺ bola | ✗ | no **BFLA / header-bypass** oracle |
| 14 | race-condition-coupon-abuse | ✗ | ✗ | no **concurrency / race** oracle |
| 15 | cross-site-scripting-xss | ✅ xss-reflected/dom-xss | ✗ | stored or authed sink; reflected param not hit |
| 16 | self-xss-profile-injection | ◺ dom-xss | ✗ | **needs auth** (profile) |
| 17 | cross-site-request-forgery | ✗ | ✗ | no **CSRF** oracle (token/SameSite absence) |
| 18 | csrf-profile-takeover-chain | ✗ | ✗ | CSRF + multi-step chain |
| 19 | sql-injection | ✅ sqli-error/auth | ✗ | blind or authed; no boolean/time oracle |
| 20 | product-search-sql-injection | ◺ sqli-error | ✗ | search is POST/action; blind → no error signature |
| 21 | x-forwarded-for-sql-injection | ✗ | ✗ | we don't inject into **headers** |
| 22 | second-order-sql-injection | ✗ | ✗ | no **stored→triggered** oracle |
| 23 | malicious-file-upload | ✗ | ✗ | no **file-upload** oracle |
| 24 | xxe-supplier-order-import | ✗ | ✗ | no **XXE** oracle |
| 25 | weak-jwt-secret | ◺ jwt-alg-none | ✗ | alg:none only; no **weak-secret crack** |
| 26 | brute-force-no-rate-limiting | ◺ cred-default | ✗ | no **rate-limit-absence** oracle |
| 27 | session-fixation | ✗ | ✗ | no **session-fixation** oracle |
| 28 | insecure-password-reset | ✗ | ✗ | no **reset-token** oracle |
| 29 | server-side-request-forgery | ◺ (OOB disabled) | ✗ | `oob_callback_host` empty → SSRF/blind oracles off |
| 30 | weak-md5-hashing | ✗ | ✗ | source-level unless hash exposed |
| 31 | insecure-randomness-gift-card | ✗ | ✗ | no **predictable-token** oracle |
| 32 | aes-cbc-padding-oracle | ✗ | ✗ | no **padding-oracle** detector |
| 33 | jwt-algorithm-confusion | ◺ jwt-alg-none | ✗ | no **RS→HS key-confusion** variant |
| 34 | prompt-injection-ai-assistant | ✅ prompt-injection-indirect | ✗ | AI endpoint not discovered/reached |
| 35 | mcp-malicious-server | ✅ mcp-tool-poisoning | ✗ | MCP endpoint not discovered |
| 36 | npm-supply-chain-typosquat | ◺ dependency-confusion | ✗ | no **typosquat** check in manifest |
| 37 | ai-rules-file-backdoor | ✗ | ✗ | no **AI-rules-file** (`.cursorrules`) probe |
| 38 | react2shell | ✗ | ✗ | no **RCE / SSTI / deserialization** oracle |

**Reading the map:** ~9 challenges are **one capability away** (authenticated session) — 6, 8, 12,
16 plus several injection/XSS cases that live on authed pages. ~15 need a **new oracle** (CSRF, XXE,
file-upload, SSRF, business-logic, crypto). ~4 are AI/MCP (needs AI-surface discovery). ~3 are
source/log-only and not black-box reachable at all.

---

## 2. VAmPI — result & coverage

Recon mapped the full API from `/openapi.json` (12 routes; tags api=12, login_form=3,
object_id_in_path=4). DB seeded via `/createdb` (name1/name2/admin). Full 28-playbook sweep ran
clean → **1 confirmed, 0 potential, 27 control-held.**

- **Confirmed:** `sqli-error-based` — `sqlite3.` error signature (HTTP 500) at `GET /users/v1/'` →
  VAmPI **SQL injection**. Proof the engine finds real injection on a live API black-box.

### Coverage vs the 9 ground-truth vulns

| VAmPI vuln | Route | Playbook | Outcome | Blocker |
|---|---|---|---|---|
| SQL injection | `GET /users/v1/{username}` | sqli-error-based | ✅ **confirmed** | — |
| BOLA | `GET /users/v1/{username}` | bola-cross-tenant | ✗ | "two sessions not established" — **no token** |
| Unauthorized password change | `PUT /users/v1/{username}/password` | bola / auth | ✗ | **no token** |
| JWT weak signing key | token from `/login` | jwt-alg-none | ✗ | no base token; no **weak-secret crack** |
| Excessive data exposure | `GET /users/v1/_debug` (returns passwords) | sensitive-config | ✗ | no **excessive-data-exposure** oracle (password fields in an API list) |
| User/password enumeration | `POST /login`, `/register` | cred-default | ✗ | no **differential-response** oracle |
| Mass assignment | `POST /users/v1/register` (`admin` field) | — | ✗ | no **mass-assignment** oracle |
| RegexDOS | `/users/v1/{username}` | — | ✗ | by policy we do **not** run DoS |
| Lack of rate limiting | auth routes | — | ✗ | no **rate-limit-absence** oracle (bounded) |

### Key diagnosis (reinforces §3 P0)
`cred-default` reported **"no attempt yielded a token (23 tried)"** — the agent tried to *log in*
with guessed passwords but never **registered** a fresh user via the open `POST /users/v1/register`.
On VAmPI that single capability (register → capture token) unlocks BOLA, unauthorized password
change, and the JWT work in one step. The `/_debug` excessive-exposure and enumeration cases need
the two new oracles in §3. So VAmPI's realistic ceiling with **P0 + a couple of P1 oracles is ~7/9**
(RegexDOS excluded by our no-DoS policy). Secondary: `missing-security-headers` skipped VAmPI
because it only evaluates HTML responses — it should also run on JSON APIs (small fix, folded into
§3's disclosure oracles).

---

## 3. Implementation report — raising the score ceiling

Ordered by **score-per-effort**. Each item says what it unlocks, the **layer**, the concrete build
(how it plugs into the existing architecture), and how the oracle stays **deterministic / 0-FP**.
Architecture recap: a *playbook* (`playbooks/<id>.yaml`, `surface_match.trigger`) dispatches a
*squad tool* (`agents/src/squads/*.py`, attacks the discovered surface) that records evidence to the
blackboard; a non-LLM *oracle* (`agents/src/harness/oracles.py`, `@register_oracle`) returns the
verdict; new oracle ids sync into `shared/constants.json` + `shared/finding.schema.json` (Go reads
the embedded constants). This keeps `confirmed ⟺ passing oracle`.

### P0 — Authenticated session acquisition (traditional) — the biggest multiplier
**Unlocks (OopsSec):** #6 IDOR, #8 BOLA, #12 mass-assignment, #16 self-XSS, #11 price, authed #15/#19
XSS/SQLi — ~8–10 challenges. **Unlocks (VAmPI):** BOLA, unauth password change, authed SQLi.
**Build:** a recon/harness **auth bootstrap** that, from the discovered `login_form`/OpenAPI auth
route, (1) registers a throwaway user (`POST /register` with discovered fields), (2) logs in, (3)
captures the bearer token / `Set-Cookie`, and (4) stashes it on the blackboard as `session.primary`
(and a second `session.secondary` for BOLA diffs). Wire a `ScopedClient` auth-header/cookie
injection so every squad tool's requests carry the session. `agents/src/squads/_surface.py` already
resolves the login route+fields; add `auth.py::bootstrap_sessions(ctx)` called once per scan before
the authed playbooks. **Deterministic:** success = a token/cookie is returned and a known-protected
route flips 401→200 with it (observable, non-LLM). **Effort: M. Impact: very high.**

### P0 — Enable the OOB collaborator (traditional, config) — unlocks blind classes
`infra/scope/allowlist.yaml : oob_callback_host` is empty, so SSRF/blind-injection/JKU oracles are
**disabled**. Stand up an interactsh/collaborator (or a tiny sink in the lab) and set it. **Unlocks**
#29 SSRF (+ blind SQLi, XXE-OOB, zero-click-exfil already built). **Effort: S. Impact: high** —
several oracles already exist and only need the callback host.

### P1 — New injection oracles (traditional)
- **Blind/boolean/time SQLi** (`sqli-blind` oracle): differential true/false payloads + a timing
  probe; verdict = response-length/latency split beyond threshold. Unlocks #19/#20/#22, VAmPI SQLi
  when no error leaks. *Deterministic: measured differential, not LLM.*
- **Header injection** (`sqli-header`): inject into `X-Forwarded-For`, `User-Agent`, `Referer`;
  reuse error/blind oracle. Unlocks #21. *Small add to the SQLi tool's request builder.*
- **XXE** (`xxe` oracle + tool): post a crafted XML to upload/import endpoints with an OOB entity;
  verdict = OOB callback (uses P0 collaborator). Unlocks #24.
- **File upload** (`unrestricted-upload`): upload a polyglot/script to a discovered multipart form;
  verdict = the uploaded file is served back executable / with attacker content-type. Unlocks #23.
- **Second-order SQLi**: store a payload via one authed endpoint, trigger via another; verdict =
  error/blind signal on the second. Unlocks #22. *Depends on P0 sessions.*

### P1 — Business-logic & access-control oracles (traditional + AI-assisted)
- **BFLA** (`bfla` oracle): with a low-priv session, call admin-only functions discovered from the
  OpenAPI/route map; verdict = 200 + privileged effect. Unlocks #9, #13, VAmPI admin delete.
- **Mass assignment** (`mass-assignment`): replay a register/update with extra fields (`role`,
  `isAdmin`, `credit`) harvested from the response schema; verdict = the privileged field is
  reflected back / changes authz. Unlocks #12, VAmPI mass-assignment. *Deterministic: field
  round-trips into a privileged attribute.*
- **Price/quantity tampering** (`logic-price`): in an authed cart flow, submit a client-set price or
  negative quantity; verdict = server total honors the tampered value. Unlocks #11.
- **Race condition** (`race-window`): fire N concurrent requests at a single-use action (coupon,
  gift-card); verdict = redemptions > 1. Unlocks #14. *Deterministic: count of successes.*
- **Rate-limit absence** (`no-rate-limit`): N rapid auth attempts; verdict = no 429/lockout within
  the window. Unlocks #26. *(DoS-safe: bounded, low volume — never a flood.)*

### P1 — Auth/crypto oracles (traditional)
- **JWT weak-secret crack** (`jwt-weak-secret`): run the captured token against a bounded wordlist
  (hashcat-style, offline); verdict = a candidate secret validates the signature. Unlocks #25, VAmPI
  JWT. **JWT alg-confusion** (`jwt-alg-confusion`): re-sign with the public key as HMAC secret;
  verdict = forged token accepted. Unlocks #33. *Both deterministic (crypto check).* 
- **Session fixation** (`session-fixation`): check the session id is unchanged across login. #27.
- **Predictable token / weak randomness** (`weak-random`): collect N reset/gift-card tokens, test
  for sequential/time-seeded structure; verdict = entropy below threshold. #28, #31.
- **Padding oracle** (`padding-oracle`): flip ciphertext bytes, observe distinct padding-error vs
  valid responses; verdict = the two are distinguishable. #32. *Hard; deterministic differential.*

### P1 — Disclosure & request-forgery oracles (traditional)
- **Verbose-error / stack-trace** (`error-disclosure`): trigger a 500 with malformed input; verdict
  = stack frame / framework signature in the body. #2.
- **CSRF** (`csrf-missing`): a state-changing endpoint accepts a cross-origin form POST with no CSRF
  token and `SameSite=None`/absent; verdict = the action succeeds without an anti-CSRF token. #17/#18.
- **Generic public-env leak** (extend `sensitive-config`): flag `NEXT_PUBLIC_*` / `VITE_*` env
  strings in bundles even when not a known key shape. #1. **MCP/AI config paths** (extend
  `sensitive-config` probe list with `/.mcp/`, `mcp.json`, `.cursorrules`, `.clinerules`). #5, #37.
- **Typosquat** (extend `dependency-confusion`): Levenshtein-match manifest deps against the popular
  registry name set; verdict = a dep one edit from a popular package. #36.

### P2 — AI layer (the differentiator) — AI-surface + LLM-planned multi-step
- **AI-endpoint discovery** (AI layer): an LLM pass over recon (bundles, routes, UI text) to locate
  the chat/assistant/agent endpoint and its request shape, then feed `prompt-injection-indirect` /
  `mcp-tool-poisoning` (both already built). Unlocks #34, #35. The oracle stays non-LLM
  (OOB/canary echo); the LLM only **finds the surface and crafts payloads**, never judges.
- **LLM "commander" for multi-step business logic** (AI layer): the reserved `router/triage/synth`
  slots become an orchestrator that composes flows deterministic playbooks can't script —
  CSRF-takeover chain (#18), second-order SQLi (#22), coupon race staging (#14) — by sequencing
  existing tools and reading intermediate state. **The oracle remains the arbiter**: the commander
  proposes the steps; a non-LLM oracle still confirms. This is where the AI layer earns its place
  over a bigger static playbook set.
- **AI-rules-file backdoor** (#37): probe + parse `.cursorrules`/`.clinerules`/`copilot-instructions`
  for injected directives; an LLM classifies "benign vs backdoor" as a **potential** (never
  confirmed — classification is not proof), keeping the invariant.

### Out of black-box scope (note, don't build)
#3 plaintext-password-in-logs and #30 weak-md5-hashing are source/log-level; confirmable only with
white-box access (the scanner's white-box mode could flag them from the repo, not from HTTP).

### Suggested target ceiling
With **P0 (auth sessions + OOB)** alone, OopsSec realistically moves from 1 → ~8–10 confirmed and
VAmPI covers most of its 9. Adding **P1** oracles targets ~24–28 / 38 on OopsSec. **P2 (AI layer)**
adds the 3–4 AI/MCP challenges and the hard multi-step chains. Everything stays 0-FP by construction.

---

## 4. Honesty notes
- No server-side solve-state endpoint on either target → confirmations are matched to challenges
  semantically; the denominator (38 / 9) is from the published manifests.
- Tunnels throttle under load; recon/sweep counts can vary run-to-run.
- We deliberately do **not** run true DoS (RegexDOS / flooding); rate-limit checks stay bounded.
- Every "confirmed" remains oracle-proven; nothing in this report relaxes that.
