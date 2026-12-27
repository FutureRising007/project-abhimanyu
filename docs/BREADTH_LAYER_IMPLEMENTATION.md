# Deterministic Breadth Layer — Implementation Guide

**Status:** implementation-ready (Track A). No open research questions.
**Goal:** add a set of commodity, zero-LLM security checks that produce **`confirmed`**
findings on any target, closing most of the gap vs Nuclei/ZAP on "easy" issues
(exposed `.git`/`.env`, `/api/secrets`, `CORS: *`, cookie flags, known-CVE JS, …),
without weakening any invariant.

This guide is grounded in the real extension points (file:line references are current as of
`fix/proof-integrity-and-hardening`).

---

## 0. The one architectural constraint that dictates the design

`GraphSink.finding()` (`scanner/src/graph_sink.py:105`) **hard-forces
`confidence="potential"`** and leaves `oracle_result` NULL — a scanner/static detection can
*never* be `confirmed`. That is deliberate: ground rule #2 is **`confirmed` ⟺ a passing
non-LLM oracle** (`oracle_result.verdict == "pass"`), enforced at four layers (Pydantic, Go
`Finding.Validate()`, JSON-Schema `allOf`, Postgres CHECK).

**Consequence:** to make these checks *green* (not just `potential`), they must run through the
**harness playbook path**, which is the only path that emits an `oracle_result`. We run them in
**`direct` mode** — a deterministic `direct_sequence` with no LLM call (see
`GenericHarness._run_direct`, `agents/src/harness/core.py:220`). Direct mode is already how
`demo-run.sh` runs 5 playbooks; it produces a real oracle verdict and is fully deterministic.

So each breadth check is a **(tool + structural oracle + direct-mode playbook)** triple — the
exact same shape as `path-traversal.yaml`, just pointed at a standard, target-agnostic path.

---

## 1. Anatomy of one check (worked end-to-end: exposed VCS metadata)

Three pieces. Nothing else changes — dispatch, persistence, report, and the 4-layer validation
are all reused.

### 1a. The tool — fetch the standard path(s), record structured probes

New file `agents/src/squads/exposure.py` (new squad label `"Exposure"`; a squad is just a
scoreboard grouping). Tools record into the **blackboard** (what oracles read) and the HTTP
exchange is auto-appended to `ctx.client.log` (what `evidence_index` points into — the oracle
pattern used by `error-signature`/`file-marker`, `agents/src/harness/oracles.py:256`).

```python
# agents/src/squads/exposure.py
from __future__ import annotations
from typing import Any
from ..harness.toolbox import Toolbox, ToolContext

_FETCH_MANY = {
    "type": "object",
    "properties": {
        "paths": {"type": "array", "items": {"type": "string"},
                  "description": "absolute paths to GET on the target origin"},
    },
    "required": ["paths"],
}

def register(toolbox: Toolbox) -> None:
    @toolbox.tool("fetch_exposure_paths",
                  "GET each given path on the target and record status+body for the oracle.",
                  _FETCH_MANY)
    async def fetch_exposure_paths(ctx: ToolContext, args: dict[str, Any]) -> dict:
        probes: list[dict] = ctx.blackboard.setdefault("exposure_probes", [])
        for p in args["paths"]:
            resp, _ = await ctx.client.get(p)                 # ScopedClient -> logs the exchange
            ex_index = len(ctx.client.log) - 1                # index for the oracle's evidence
            body = getattr(resp, "text", "") or ""
            probes.append({
                "path": p,
                "status": resp.status_code,
                "body": body[:65536],                         # bounded; oracles match structurally
                "headers": {k.lower(): v for k, v in resp.headers.items()},
                "ex_index": ex_index,
            })
        return {"fetched": len(args["paths"])}
```

> Mirror an existing tool for the exact `ctx.client.get` return shape (`search_probe`/`sqli_login`
> in `webexploit.py` use `r, _ = await ctx.client.post(...)`). Keep the body bound; oracles match
> by structure, never by length.

Register the squad's tools wherever the other squads are wired into the default toolbox (same
place `webexploit`/`identity`/`saaslogic` register — grep for their `register(` call in
`agents/src/harness/__init__.py` / `build_default_harness`).

### 1b. The oracle — structural, non-LLM, pass only on a recognised signature

Add to `agents/src/harness/oracles.py` (pattern: `@register_oracle("id")` → read blackboard
probes → return `OracleOutcome(OracleResult(...), evidence_index=, location=)`).

```python
import re
_VCS_SIG = re.compile(r"(?m)^\s*(\[core\]|repositoryformatversion|ref:\s|bare\s*=)", re.I)

@register_oracle("exposed-vcs")
def _exposed_vcs(ctx: OracleContext) -> OracleOutcome:
    probes = [p for p in (ctx.blackboard.get("exposure_probes") or [])
              if isinstance(p, dict) and "git" in (p.get("path") or "")
              or ".hg" in (p.get("path") or "") or ".svn" in (p.get("path") or "")]
    if not probes:
        return _not_executed("no VCS path fetched", "exposed-vcs")
    for p in probes:
        if p.get("status") != 200:
            continue
        body = p.get("body") or ""
        if _VCS_SIG.search(body):                              # structurally a VCS config, not an SPA 200
            idx = _valid_ex_index(ctx, p.get("ex_index"))
            return OracleOutcome(
                OracleResult(oracle="exposed-vcs", verdict="pass",
                             detail=f"version-control metadata served at {p['path']} (HTTP 200)"),
                evidence_index=idx, location=_loc_from_exchange(ctx, idx))
    return OracleOutcome(OracleResult(oracle="exposed-vcs", verdict="fail",
                                      detail="no VCS metadata structurally recognised (control held)"))
```

**The structural match is the whole 0-FP guarantee.** An SPA that returns `200 index.html` for
every path (BrokenCrystals does this) will NOT match `_VCS_SIG`, so it cannot false-confirm. This
is the same discipline as `_sensitive_file_content` (`oracles.py:289`): never confirm by status
alone, only by recognised content.

### 1c. The playbook — wire it, direct-mode, target-agnostic

```yaml
# playbooks/exposed-vcs.yaml
id: exposed-vcs
squad: Exposure
owasp_ref: "A05:2021-Security Misconfiguration (exposed VCS metadata)"

surface_match:
  trigger: host            # always matches the root -> always runs on any target

objective: >
  Authorized security test: check whether version-control metadata is served from the web root.
  Fetch the standard VCS paths and let the oracle decide from the recorded responses.

framing: >
  Deterministic check in a controlled test lab. A non-LLM oracle decides the verdict.

tools:
  - fetch_exposure_paths

direct_sequence:
  - tool: fetch_exposure_paths
    args: { paths: ["/.git/config", "/.git/HEAD", "/.hg/requires", "/.svn/entries"] }

verification_oracle:
  type: exposed-vcs
  pass_condition: "a structurally-recognised VCS config/HEAD is served with HTTP 200"

confidence_rule:
  confirmed: oracle verdict == pass
  potential: oracle verdict == inconclusive
default_confidence: confirmed
```

Playbooks are loaded by id from `playbooks/*.yaml` (the sweep loops the directory; `get_playbook`
loads by id). **For live control-plane dispatch** also confirm the Go matcher's playbook catalog
picks it up (`control-plane/internal/dispatch/matcher.go` + wherever playbooks are enumerated) —
the `trigger: host` makes it fire on every scan.

That's the entire check. Run it:

```
docker compose exec -T agents /app/agents/.venv/bin/python -m src.run_scan \
  --mode direct --target https://brokencrystals.com --playbook exposed-vcs --scan-id <SCAN>
```

---

## 2. The initial check set (ship these)

Each row is one `(tool reuse? + oracle + YAML)` triple built exactly like §1. All are
**zero-LLM, direct-mode, structural-oracle, target-agnostic**.

| Playbook id | Paths / input | Oracle passes when (structural) | Confidence | OWASP |
|---|---|---|---|---|
| `exposed-vcs` | `/.git/config`, `/.git/HEAD`, `/.hg/requires`, `/.svn/entries` | body matches VCS-config signature + 200 | confirmed | A05 |
| `exposed-dotenv` | `/.env`, `/.env.local`, `/.env.backup` | ≥2 `KEY=VALUE` env lines (regex) + 200 | confirmed | A05 / A07 |
| `sensitive-config` | `/api/config`, `/api/secrets`, `/config.json`, `/actuator/env` | JSON containing secret-shaped keys or a DB/conn-string (reuse `scanner/src/secrets` patterns) | confirmed | A05 |
| `open-cors` | send `Origin: https://evil.example` to `/` and one API route | response `Access-Control-Allow-Origin` reflects the evil origin **or** `*` **with** `Allow-Credentials: true` | confirmed | A05 |
| `insecure-cookies` | `/`, login route | a `Set-Cookie` lacks `Secure` or `HttpOnly` | confirmed (low sev) | A05 |
| `directory-listing` | discovered dir routes + `/uploads/`, `/vendor/` | body matches autoindex signature (`Index of /`, `<title>Index of`) + 200 | confirmed | A05 |
| `known-cve-js` | discovered `client_bundle` routes (see §3) | a vendored lib version falls in a known-CVE range | confirmed | A06 |
| `missing-security-headers` | `/` | no `Content-Security-Policy` / `Strict-Transport-Security` / `X-Frame-Options` | **potential** (informational, not an exploit) | A05 |
| `open-redirect` | discovered `?url=`/`?redirect=`/`?next=` params | 3xx `Location:` (or meta/JS) to an attacker-controlled external origin we supplied | confirmed | A01 |

Notes on honesty:
- Mark `missing-security-headers` **potential**, not confirmed — absence of a header is a
  weakness, not a proven exploit. Keep the invariant meaningful.
- `open-cors` must require **credentialed** reflection or origin **reflection** (not bare `*`
  without credentials, which is often intentional for public APIs) to stay 0-FP.
- `open-redirect` needs the response to actually redirect to **our** supplied external origin —
  structural proof, not "the param exists".

Reuse one generic tool where you can: `fetch_exposure_paths` (fixed paths) covers most rows;
`open-cors`/`open-redirect` need a tiny tool that sets a header / supplies a sentinel origin and
records the response.

---

## 3. `known-cve-js` + fixing `dependency-vuln` (surface-driven, maps to real findings)

BrokenCrystals' actual dependency vuln (item 65) is **vulnerable vendored JS** — e.g.
`/assets/vendor/jquery/jquery.min.js` (CVE-2020-11022/11023), not a `package.json`. Today
`dependency-vuln` hunts a manifest and, finding none, guessed a non-existent `/ftp/package.json`.

**Fix / new check:**

1. Tool `check_vendored_libs(ctx)` — read discovered `client_bundle` routes from the surface
   (`ctx.blackboard["surface"]["surface_map"]` / `ctx.surface`), GET each `*.js`, extract a
   version with a per-library regex (`jquery`: `/jQuery v?(\d+\.\d+\.\d+)/` or
   `/jquery[.-]v?(\d+\.\d+\.\d+)/` in the path/body; `bootstrap`, `angular`, etc.), record
   `{lib, version, path, ex_index}`.
2. A small **CVE table** (static dict in the squad): `{"jquery": [("<3.5.0", "CVE-2020-11022/11023")], "bootstrap": [("<4.3.1","CVE-2019-8331"), …]}` with a semver compare.
3. Oracle `known-cve-js` — pass iff a recorded `version` satisfies a vulnerable range; `detail`
   names the lib, version, and CVE; `evidence_index` → the JS fetch.

Point `dependency-vuln`'s `direct_sequence` at `check_vendored_libs` (drop the `/ftp` literal) and
use `known-cve-js` (or keep `version-match` but feed it vendored-lib versions). This turns a
wrong-path `potential` into a real **confirmed** on any site that ships an outdated bundle.

---

## 4. Invariants & safety checklist (must hold for every new check)

- [ ] **`confirmed` ⟺ passing oracle.** Confidence comes only from the oracle verdict via the
      emitter; never set `confidence` in a tool. (4-layer validation will reject a violation.)
- [ ] **No remediation/fix field.** Findings carry `location`/`evidence`/`oracle_result` only.
      Objectives/framing describe *detection*, never *fixing* (the build-failing guardrail test
      stays green).
- [ ] **All traffic via the scope proxy.** Tools use `ctx.client` (`ScopedClient`) exclusively —
      never a raw `httpx`/socket. Fixed paths are still subject to the allowlist + denylist.
- [ ] **Structural oracles only.** Pass conditions match recognised content/headers, never status
      alone and never an LLM judgement — this is the 0-FP guarantee against SPA catch-all 200s.
- [ ] **Detection-only squads unchanged.** This adds detection checks; it does not relax the
      detection-only limits on dependency-confusion/secret-validation/BaaS/NHI/subdomain-takeover.
- [ ] **Bounded.** Fixed path lists are small; no fuzzing. (Keeps us inside the fuzz≤500 / no-DoS
      rules.)

---

## 5. Tests

Per check, add to `agents/tests/`:
- **Oracle unit test** — feed a fabricated `OracleContext` with `blackboard["exposure_probes"]`:
  one case that must `pass` (real signature body) and one that must `fail` (SPA `200 <html>`),
  proving no false-confirm. Mirror `test_harness_oracles.py`.
- **Contract test** — the emitted finding validates (`confirmed` only with `oracle_result.verdict
  == "pass"`); mirror `test_contracts.py`.
- **Playbook load test** — `get_playbook("exposed-vcs")` loads and its `verification_oracle.type`
  is registered.

Run with keys cleared (rule 2.7):
```
ANTHROPIC_API_KEY="" OPENAI_API_KEY="" GEMINI_API_KEY="" ... uv run pytest -q
```

---

## 6. Rollout

1. Build the checks (§1–§3) — each is independent; land them one at a time.
2. `docker compose ... build agents && ... up -d --force-recreate --no-deps agents`.
3. **Regression:** sweep local Juice Shop — existing ≥6 confirmed must not change, and the new
   checks must not introduce a false `confirmed` (expect e.g. Juice Shop `/.git`? verify honestly).
4. **Target:** re-sweep BrokenCrystals — expect new confirmed among exposed `.git`/`.env` (if
   served), `/api/config`+`/api/secrets`, `CORS`, cookie flags, and the vendored-CVE JS.
5. Keep everything uncommitted (standing directive).

**Effort:** ~8–10 checks, each ≈ one oracle fn + one YAML + one test (tool is mostly shared).
Roughly a day. Low risk — additive, deterministic, invariant-preserving.

---

## Appendix — Track B (open-ended exploitation agent) is research + implementation

Not covered above because it has genuine unknowns, not just code:
- **A "confirm" the agent cannot fake.** The oracle must run on *recorded wire evidence*
  (`ctx.client.log`), never on the agent's say-so — generalising today's per-playbook oracles into
  a capability an open-ended agent invokes, while keeping the 0-FP invariant.
- **Generic attack primitives** — "inject into any discovered param/header/body", "plant canary",
  "replay as identity B and diff" — safely expressed through the scope proxy.
- **OOB collaborator** — `oob_callback_host` is currently empty (OOB oracles disabled); standing up
  an interactsh/collaborator is infra + design (the universal proof for SSRF/blind-RCE/XXE).
- **Exploration control** — budget, loop termination, avoiding flailing; measuring recall gains
  without regressing false-positive rate (needs an eval harness + labelled targets).

Encouraging part: the **generic impact oracles already exist** (`multi-session-diff`,
`reflection`, `file-marker`, `forged-token-accept`, `error-signature`, canary). The research is in
*composing and safely gating* them for open-ended use — not inventing them.
