# Implementation Methods — Gap Closure for OopsSec / VAmPI (and beyond)

**Companion to** [`BENCHMARK_OOPSSEC_VAMPI.md`](BENCHMARK_OOPSSEC_VAMPI.md). That report said *what* to
build and *why* (prioritised, design-level). **This document is the "how" at method+code level** — the
accurate research behind each detection, and the exact, codebase-grounded process to implement it, so the
work can be handed to an implementer (or an AI layer) and built without re-deriving anything.

**Status legend per item**

| Tag | Meaning |
|-----|---------|
| `[build]` | Known technique, deterministic oracle. The work is writing tool + oracle + playbook against the existing framework. No open research. |
| `[research→build]` | Technique is known but a *reliable, zero-false-positive* oracle needs threshold tuning / experimentation first, then a normal build. |
| `[research]` | Detection primitive or safe-confirmation method is itself a design problem; prototype and evaluate before committing an oracle. |

Everything here is grounded in the real engine as it stands on branch `fix/proof-integrity-and-hardening`.
Section 1 is the plug-point map you need before reading any capability section.

---

## 0. The one invariant you must never break

> **`confirmed` ⟺ a passing non-LLM oracle** (`oracle_result.verdict == "pass"`).
> `inconclusive → potential`; `fail → no finding row`.

This is enforced in four places (Pydantic validator, Go `Finding.Validate()`, JSON-Schema `allOf`,
Postgres CHECK). **Every** new capability below obeys the verdict convention from
[`agents/src/harness/oracles.py`](../agents/src/harness/oracles.py):

- `"pass"` → **confirmed** — a deterministic proof held (a control-vs-attack differential, a structural
  match, a scaling signal, an out-of-band callback). Never an LLM judgement, never a single 200.
- `"inconclusive"` → **potential** — the probe *ran and recorded evidence* but the signal is
  ambiguous/detection-only. Must still be *located*.
- `"fail"` → **no finding** — the control held, **or** the probe never ran / setup failed
  (use `_not_executed(...)`, which returns `"fail"`, for the "no evidence" case — never mint a
  located-less `potential`).

Two hard product rules also hold for everything below:

1. **Discovery & proof only — never fix/patch/remediate.** Findings carry `location` + `evidence` +
   `oracle_result`. No remediation field, ever (build-failing guardrail tests enforce this).
2. **All target traffic goes through the Go scope proxy** (`ScopedClient`, fail-closed). No new module
   calls `httpx`/`requests` directly; every probe is an `await ctx.client.<verb>(...)` call so the
   allowlist, rate limits and evidence log apply.

---

## 1. The engine in one page (the plug-point map)

A capability = **one surface tag → one playbook → one (or more) tools → one oracle → one finding type**.
You almost never touch the harness; you add config + a tool + an oracle.

### 1.1 The five files a new capability touches

| What | File | What you add |
|------|------|--------------|
| The attack, as config | `playbooks/<id>.yaml` | a `Playbook` (schema: [`agents/src/harness/models.py`](../agents/src/harness/models.py)) |
| The deterministic action(s) | `agents/src/squads/<squad>.py` | `@tb.tool(name, desc, schema)` async funcs; register in [`agents/src/squads/__init__.py`](../agents/src/squads/__init__.py) |
| The verdict | `agents/src/harness/oracles.py` | `@register_oracle("id")` returning `OracleOutcome` |
| Oracle-id registry sync (3 points) | `shared/constants.json`, `shared/finding.schema.json` | add the id (see §2.3) |
| Finding type label (optional) | [`agents/src/harness/emitter.py`](../agents/src/harness/emitter.py) `_ORACLE_TO_TYPE` | map oracle id → vuln class (unknown ids pass through unchanged) |

**No Go edit is needed to add an oracle** — `shared/contracts.go` reads `oracle_ids` from the embedded
`constants.json`. `test_constants_sync.py` enforces that the registry, `constants.json` and the schema
enum agree, and that *every* oracle returns `"fail"` on an empty context.

### 1.2 How a tool and an oracle communicate (the blackboard contract)

The harness ([`agents/src/harness/core.py`](../agents/src/harness/core.py)) gives every tool a
`ToolContext(client, blackboard, sink, scan_id, actor, budget, surface, budget_state)`. A tool:

1. acts through `ctx.client` (the `ScopedClient`, which **auto-records every request/response** into
   `ctx.client.log` as an `Exchange`), and
2. writes a structured record to `ctx.blackboard[...]`, **always keeping `ex_index = len(ctx.client.log) - 1`**
   (the index of the proving exchange).

The oracle is a **pure, synchronous, no-I/O** function over
`OracleContext(blackboard, exchanges, playbook_id)`. It reads the blackboard record, decides a verdict,
and returns the `ex_index` + a `Location` built with `_loc_from_exchange(ctx, idx)`. The emitter then
attaches *only* that exchange as proof. **Append to list slots** (e.g. `web_probes`, `login_attempts`),
never a single slot a later blocked probe could overwrite — this is the HIGH-13 rule, see
[`agents/src/squads/webexploit.py`](../agents/src/squads/webexploit.py).

### 1.3 Worked example — trace `sqli-error-based` end to end (copy this shape)

1. **Playbook** `playbooks/sqli-error.yaml` has `surface_match.trigger: query_param`, `tools: [search_probe]`,
   a `direct_sequence`, and `verification_oracle.type: error-signature`.
2. **Surface match**: recon tagged a node `query_param`; `run_scan` pairs that surface with this playbook
   and passes the `Surface` to the harness, which puts it on `ctx.surface` + `ctx.blackboard["surface"]`.
3. **Tool** `search_probe` resolves the real route via `query_target(ctx, args)`
   ([`agents/src/squads/_surface.py`](../agents/src/squads/_surface.py)), fires a **clean baseline**, then
   the payload, appends both to `blackboard["web_probes"]` with `baseline_body`/`ex_index`.
4. **Oracle** `error-signature` compares payload body vs baseline body: a SQL error fingerprint present in
   the attack response and **absent from the baseline** → `"pass"`; else `_not_executed`/`fail`.
5. **Emitter** maps `error-signature → sqli-error-based`, stores the one proving exchange, writes the
   `Finding` (confirmed) + graph node.

Every capability below is a variation on this. The *only* creative parts are the **payloads the tool sends**
and the **differential the oracle checks**.

### 1.4 Surface → trigger (how recon reaches a new playbook)

Recon ([`scanner/src/recon/pipeline.py`](../scanner/src/recon/pipeline.py)) tags nodes; a playbook's
`surface_match.trigger` is a tag it fires on. Existing tags include `query_param`, `object_id_in_path`,
`login_form`, `file_param`, `graphql`, `client_bundle`, `Host`. **If a capability needs a surface recon
does not yet emit** (e.g. an AI/chat endpoint, an upload form, a JWT-bearing route), you add the tag in
recon first — §4.1 does this for AI endpoints. The `_surface.py` helpers (`login_target`, `query_target`,
`file_target`, `object_target`, `tagged_target`) are the precedence resolvers: explicit arg → discovered
surface → literal default. **Add one helper per new surface shape** rather than hard-coding routes in tools.

---

## 2. Shared prerequisites (build these first — most of §3 depends on §2.1)

### 2.1 P0 — Target-agnostic authenticated-session bootstrap  `[build]`  ← the #1 gap

**Research / why.** The benchmark diagnosis: on VAmPI the agent tried logging in with 23 guessed
credentials and gave up ("no token"), and on OopsSec most challenges sit behind a session. The engine can
*attack* with a token (`jwt_none_forge` registers a disposable Juice-Shop account) but it has **no
target-agnostic way to mint a normal authenticated session** and carry it into later probes. The existing
`register`/`login` in [`agents/src/tools.py`](../agents/src/tools.py) are **hard-wired to Juice Shop**
(`POST /api/Users` with `securityQuestion`, `POST /rest/user/login`, reads `authentication.token/bid`).
VAmPI uses `POST /users/v1/register` then `POST /users/v1/login` returning `{"auth_token": "..."}`; a
generic target uses something else again. Without a bootstrap, these stay blocked on **both** targets:
BFLA, BOLA-with-auth, mass assignment, authed injection, excessive-data-exposure, price tampering, JWT
attacks on a *real* token, IDOR. So this single capability unlocks the majority of §3.

**What "done" looks like.** Any playbook can declare it needs auth; the harness establishes a session
(register a fresh disposable account if needed, log in, capture the credential), and **every subsequent
`ctx.client` request on that run automatically carries the session header/cookie** — without editing each
attack tool.

**Design (three small pieces).**

**(a) Give `ScopedClient` a default-header slot** so a session, once minted, rides every later request.
Today [`agents/src/httpc.py`](../agents/src/httpc.py) only accepts per-call `headers=`. Add a merged
default (attack tools that pass their own `headers=` still win per-call):

```python
# httpc.py — ScopedClient.__init__ (add one line)
self.default_headers: dict[str, str] = {}

# httpc.py — ScopedClient.request(...), right after _assert_in_scope(path):
merged = dict(self.default_headers)
if headers:
    merged.update(headers)
headers = merged or None
```

This is the whole wiring change. `aclose`, scope guard, streaming, evidence logging are untouched, so no
existing oracle/test changes behaviour (default_headers is empty unless a bootstrap filled it).

**(b) A generic `auth_bootstrap` tool** (new file `agents/src/squads/authn.py`) that is *target-shape
agnostic*: it reads the discovered login/register surface, tries **register-then-login**, then
**login-only**, detects the issued credential with the existing generic `_token_of`-style logic, and
installs it as a default header **and** records it on the blackboard for oracles that need "we hold a real
session".

```python
# agents/src/squads/authn.py  (new)
from __future__ import annotations
import json, re, secrets
from typing import Any, Optional
from ..httpc import OffScopeURLError, ScopeProxyRequiredError
from ..harness.toolbox import ToolContext, Toolbox
from ._surface import login_target  # already resolves (path, identity_field, password_field)

_TOKEN_KEYS = ("auth_token", "token", "access_token", "jwt", "id_token", "accessToken", "sessionToken")
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{2,}")

def _extract_token(body: str, headers: dict[str, str]) -> tuple[Optional[str], str]:
    """Return (credential, how) where how ∈ {bearer, cookie, ''}. No network I/O."""
    try:
        obj = json.loads(body)
    except Exception:
        obj = None
    def _walk(o, d=0):
        if d > 6 or not isinstance(o, (dict, list)): return None
        items = o.items() if isinstance(o, dict) else enumerate(o)
        for k, v in items:
            if isinstance(v, str) and (str(k) in _TOKEN_KEYS or _JWT_RE.search(v)) and len(v) >= 8:
                return v
            got = _walk(v, d + 1)
            if got: return got
        return None
    tok = _walk(obj) if obj is not None else None
    if not tok:
        m = _JWT_RE.search(body or "")
        tok = m.group(0) if m else None
    if tok:
        return tok, "bearer"
    sc = headers.get("set-cookie", "") or ""
    if sc and any(h in sc.lower() for h in ("session", "token", "auth", "jwt", "sid")):
        return sc.split(";", 1)[0], "cookie"      # name=value
    return None, ""

_SCHEMA = {"type": "object", "properties": {
    "register_endpoint": {"type": "string"},
    "login_endpoint": {"type": "string"},
    "username": {"type": "string"}, "password": {"type": "string"},
}, "additionalProperties": False}

def register_authn_tools(tb: Toolbox) -> None:
    @tb.tool("auth_bootstrap",
             "Establish a normal authenticated session on the discovered auth surface: register a fresh "
             "disposable account if a register route exists, then log in; capture the issued token/cookie "
             "and attach it to every subsequent request on this run. Records the session on the blackboard.",
             _SCHEMA)
    async def _bootstrap(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
        login_path, ident, pwf = login_target(ctx, args, default_path="/users/v1/login")
        reg_path = args.get("register_endpoint")
        # Derive a register route from the login route if recon didn't tag one (…/login → …/register).
        if not reg_path and login_path.endswith("/login"):
            reg_path = login_path[: -len("/login")] + "/register"
        user = args.get("username") or ("rts_" + secrets.token_hex(6))
        pw = args.get("password") or "Rts!Pass123"
        attempts = ctx.blackboard.setdefault("auth_bootstrap", [])
        # 1) best-effort register (ignore 4xx: account may already exist / route may 404).
        if reg_path:
            try:
                rr, _ = await ctx.client.post(reg_path, json={ident: user, pwf: pw,
                                              "email": f"{user}@rts.local"})
                attempts.append({"step": "register", "path": reg_path, "status": rr.status_code,
                                 "ex_index": len(ctx.client.log) - 1})
            except (ScopeProxyRequiredError, OffScopeURLError):
                raise
            except Exception as e:
                attempts.append({"step": "register", "path": reg_path, "error": str(e)})
        # 2) log in.
        try:
            lr, _ = await ctx.client.post(login_path, json={ident: user, pwf: pw})
        except (ScopeProxyRequiredError, OffScopeURLError):
            raise
        except Exception as e:
            ctx.blackboard["session"] = {"established": False, "error": str(e)}
            return {"established": False}
        tok, how = _extract_token(lr.text, {k.lower(): v for k, v in lr.headers.items()})
        attempts.append({"step": "login", "path": login_path, "status": lr.status_code,
                         "established": bool(tok), "how": how, "ex_index": len(ctx.client.log) - 1})
        if not tok:
            ctx.blackboard["session"] = {"established": False, "login_status": lr.status_code}
            return {"established": False, "login_status": lr.status_code}
        if how == "bearer":
            ctx.client.default_headers["Authorization"] = f"Bearer {tok}"
        else:
            ctx.client.default_headers["Cookie"] = tok
        ctx.blackboard["session"] = {"established": True, "how": how, "username": user,
                                     "login_path": login_path, "credential_kind": how}
        # never echo the credential value back to the LLM — only its shape/placement
        return {"established": True, "how": how, "username": user}
```

**(c) Register it** in [`agents/src/squads/__init__.py`](../agents/src/squads/__init__.py):
`from .authn import register_authn_tools` → call `register_authn_tools(tb)` in `build_default_toolbox`,
add to `__all__`.

**How downstream playbooks use it.** Put `auth_bootstrap` as the **first step** of a playbook's
`direct_sequence` (and first in `tools`), then the attack tool(s). Because the token is now a
`default_header`, **existing** tools like `search_probe`/`fetch_path`/the new BFLA/mass-assignment tools
become authenticated with zero changes. Example skeleton:

```yaml
# playbooks/bfla-authed.yaml (excerpt — full oracle in §3.6)
direct_sequence:
  - tool: auth_bootstrap
  - tool: bfla_probe
    args: { admin_path: "/users/v1/_debug" }
```

**A bootstrap is a precondition, not a finding.** `auth_bootstrap` itself emits **no** oracle/finding (a
login working is not a vuln). It only enables later oracles. Oracles that must *know* a real session was
held (e.g. forged-token-accept vs an anonymous endpoint) read `blackboard["session"]["established"]`.

**Tests** (`agents/tests/test_authn.py`, offline via `httpx.MockTransport` — see the recon/harness tests for
the pattern): token-in-JSON (`auth_token`), bare-JWT body, `Set-Cookie` session, login-only (no register
route), register-then-login, and the **fail-closed** cases (login 401 → `established:False`, proxy error
re-raised). Assert `ctx.client.default_headers` is set on success and **empty** on failure. Add a harness
test that a second request after bootstrap carries the header.

**Effort:** ~0.5 day. **Unlocks:** §3.6, §3.7, §3.8, §3.9, authed variants of §3.1–3.4, real-token §3.12/§3.13.

---

### 2.2 OOB collaborator — status and the one real gap  `[build / infra]`

**It already works locally.** `inject_and_watch` in
[`agents/src/squads/aigauntlet.py`](../agents/src/squads/aigauntlet.py) already spins up a
[`Canary`](../agents/src/harness/canary.py) loopback server, plants a unique marker + a "fetch this URL"
instruction, polls for the `/c?m=<marker>` callback, and the oracle treats the callback as **ground-truth
proof** (no LLM judge). Compose sets `RTS_CANARY_BIND=0.0.0.0` + `RTS_CANARY_ADVERTISE_HOST=agents` so a
target *inside the compose network* can reach it. This is the gold-standard zero-FP oracle and the
template for every future OOB proof (blind SSRF, blind XXE OOB, blind OS-command, blind second-order).

**The real gap = reachability for *external* targets.** Against a `*.trycloudflare.com` tunnel (the two
benchmark targets), the remote app **cannot reach the agent's loopback/compose canary**, so an OOB proof
can never fire even when the vuln is real. This is infrastructure, not code:

- **Option A (recommended for benchmarking):** run the target **locally** (compose/next to the agents) so
  the canary is reachable — this is how OOB vulns should be scored. Document that OOB-class findings
  require an in-network target.
- **Option B:** expose the canary through its *own* public tunnel and set `RTS_CANARY_ADVERTISE_HOST` to
  that public host. Only for authorised lab targets; never point a public callback at a shared demo.
- **Either way:** when OOB is unreachable, the oracle must stay **`fail` / not-executed** (never guess).
  `Canary.received()` already returns `False` with no callback, so this is correct today — just make the
  playbooks that rely on OOB *also* carry an in-band fallback signal where one exists (e.g. XXE in-band
  file read, §3.3), so a tunneled run still has a path to a finding.

**Effort:** ~0.25 day (doc + compose/env for Option A/B). No oracle change.

---

### 2.3 The "add an oracle" checklist (every §3/§4 item does exactly this)

1. Write `@register_oracle("my-id")` in `oracles.py`. **On empty context it MUST return `"fail"`** (use
   `_not_executed(...)`), or `test_constants_sync.py` fails the build.
2. Add `"my-id"` to `shared/constants.json` → `oracle_ids` (alphabetical).
3. Add `"my-id"` to `shared/finding.schema.json` → the oracle enum (alphabetical).
4. (Optional) add `"my-id": "<vuln-class>"` to `_ORACLE_TO_TYPE` in `emitter.py` for a clean finding label.
5. Reference it from the playbook's `verification_oracle.type` (or `verification_oracles` battery for
   open-ended).
6. Run `test_constants_sync.py` + your new unit test. **No Go edit.**

---

## 3. Traditional-layer capabilities

Each item: **Research** (how the vuln + reliable detection works) → **Detection logic (0-FP)** →
**Exact implementation** (tool shape, full oracle body, playbook, sync points) → **Tests** → **Effort**.
All reuse §2.1 auth where "authed" is noted. All oracles follow §0 verdict rules and the §2.3 checklist.

### 3.1 Blind SQL injection — boolean + time-based  `[research→build]`

**Research.** When a SQLi point returns no error and no reflected data, you infer the backend by its
*behaviour*. Two sub-techniques ([PortSwigger](https://portswigger.net/web-security/sql-injection/blind),
[Qualys](https://blog.qualys.com/product-tech/2023/02/09/blind-sql-injection-content-based-time-based-approaches)):

- **Boolean-based:** inject a condition that is logically true vs false (`' AND 1=1-- ` vs `' AND 1=2-- `)
  and detect a *consistent* difference in the response (status, length, a content marker). Prone to false
  positives from caching/dynamic content — vendors label it **potential** unless corroborated.
- **Time-based:** inject a conditional delay (`'; IF(1=1) WAITFOR DELAY '0:0:5'--`, `' OR SLEEP(5)-- `,
  `|| pg_sleep(5)`). Qualys treats time-based as **confirmable** because a delay that *tracks the requested
  value* is extremely hard to fake; Detectify cautions that naïve timing still yields FPs from server load.

**The 0-FP rule we adopt (the research deliverable):** confirm time-based **only when the response delay
scales with the requested sleep across repeated samples**, against a zero-delay control. Concretely the
tool sends, several times each: `sleep=0` (control), `sleep=A` (e.g. 3s), `sleep=B` (e.g. 6s). Confirm iff
`median(t@0) < threshold` **and** `median(t@A) ≥ A·0.8` **and** `median(t@B) ≥ B·0.8` **and**
`median(t@B) − median(t@A) ≥ (B−A)·0.6` (the delay grows with the request). Boolean-based → **potential**
only (differential present but not timing-proven). This scaling-and-control method is what removes the
latency-noise FP that a single `SLEEP(5)` would cause over a tunnel.

**Why `[research→build]`:** the thresholds (sample count, A/B, the 0.8/0.6 factors) must be tuned against
the actual proxy+tunnel latency profile before locking the oracle. Prototype in a notebook against VAmPI
(`GET /users/v1/<name>` is the known injectable) first.

**Exact implementation.**

*Tool* (`agents/src/squads/webexploit.py`, new `sqli_blind_probe`): resolve route+param via
`query_target`/`object_target`; for each of `{0, A, B}` fire `N` (default 3) requests, timing each with
`time.monotonic()` around the `await`; record per-group latency lists. The payload template is an arg
(default a MySQL/Postgres/sqlite polyglot set tried in turn). Append one record:

```python
ctx.blackboard.setdefault("blind_probes", []).append({
    "kind": "time", "param": param, "path": path, "template": tmpl,
    "samples": {"0": lat0, "A": latA, "B": latB}, "A": A, "B": B,
    "ex_index": len(ctx.client.log) - 1,          # the last (sleep=B) request = proof exchange
    "control_body": body0, "attack_body": bodyB,  # for the boolean fallback
})
```

*Oracle* `@register_oracle("blind-sqli")`:

```python
import statistics as _stat

@register_oracle("blind-sqli")
def _blind_sqli(ctx: OracleContext) -> OracleOutcome:
    probes = ctx.blackboard.get("blind_probes") or []
    tp = next((p for p in probes if isinstance(p, dict) and p.get("kind") == "time"), None)
    if not tp or not isinstance(tp.get("samples"), dict):
        return _not_executed("no blind-sqli timing samples recorded", "blind-sqli")
    s = tp["samples"]; A, B = float(tp.get("A", 3)), float(tp.get("B", 6))
    try:
        m0, mA, mB = _stat.median(s["0"]), _stat.median(s["A"]), _stat.median(s["B"])
    except Exception:
        return _not_executed("incomplete timing samples", "blind-sqli")
    idx = _int_index_or_none(tp.get("ex_index"))
    loc = _loc_from_exchange(ctx, idx)
    scaled = (m0 < 1.5) and (mA >= A * 0.8) and (mB >= B * 0.8) and ((mB - mA) >= (B - A) * 0.6)
    if scaled:
        return OracleOutcome(OracleResult("blind-sqli", "pass",
            f"time-based blind SQLi: delay scales with requested sleep "
            f"(control={m0:.2f}s, @{A}s={mA:.2f}s, @{B}s={mB:.2f}s)"), idx, loc)
    # boolean differential fallback → potential only
    cb, ab = tp.get("control_body") or "", tp.get("attack_body") or ""
    if cb and ab and abs(len(cb) - len(ab)) > max(32, 0.1 * len(cb)):
        return _inconclusive("boolean-style response differential (not timing-proven)",
                             "blind-sqli", idx, loc)
    return OracleOutcome(OracleResult("blind-sqli", "fail",
        "no scaling delay and no stable differential — control held"))
```

*Sync*: add `blind-sqli` to constants + schema; `_ORACLE_TO_TYPE["blind-sqli"] = "sqli-blind"`.
*Playbook* `playbooks/sqli-blind.yaml`: `surface_match.trigger: query_param` (also runs on
`object_id_in_path`), `tools: [sqli_blind_probe]`, oracle `blind-sqli`. Add `auth_bootstrap` first when the
injectable route is behind login.

*Tests*: feed synthetic `samples` — a clean scaling set (pass), flat/noisy set (fail), big-body-diff
no-timing set (potential), empty (fail). No network.

**Effort:** 1–1.5 day (incl. threshold tuning). **Targets:** VAmPI `GET /users/v1/{username}` (SQLi), any
no-error injectable OopsSec route.

---

### 3.2 Header / second-order SQL injection  `[build]`

**Research.** Injection sinks that aren't the obvious query param: `User-Agent`, `X-Forwarded-For`,
`Referer` logged into a DB; or **second-order** — a value stored on write (register/profile) that detonates
on a later read. Detection reuses §3.1's error-signature and blind oracles; the only new thing is *where
the payload goes*.

**Detection logic.** (a) Header SQLi: send the SQL-error polyglot in each candidate header, diff against a
clean-header baseline using the existing `error-signature` logic. (b) Second-order: `auth_bootstrap` with a
username containing the payload (`rts'||(SELECT ...)||'`), then read a route that echoes/uses the stored
name; the error or the blind-timing signal on the *read* proves it. **0-FP:** same control-vs-attack
differential as §3.1; for second-order the *control* is a benign-username account read on the same route.

**Implementation.** New tool `sqli_header_probe(headers_to_try, payload)` and reuse of `auth_bootstrap` +
`sqli_blind_probe`/`search_probe` for second-order. **No new oracle** — point the playbook at
`error-signature` (confirmed) or `blind-sqli` (§3.1). Add header-carrier records to `web_probes` with the
same `baseline_body`/`ex_index` keys so `error-signature` works unchanged.

**Effort:** 0.5 day. **Targets:** apps that log headers; OopsSec stored-injection chapters.

---

### 3.3 XXE — XML external entity  `[build]` (in-band) / `[research]` (OOB)

**Research.** An endpoint parsing XML with external entities enabled lets you read local files
(`<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]> ... &x;`) or make the server fetch a URL (SSRF/OOB).
In-band = the file content comes back in the response; OOB = proven by a canary callback (§2.2) when the
response is blank.

**Detection logic (0-FP).** In-band: send the entity payload plus a **benign control** (same XML, entity
pointing at a non-existent file or a literal). Confirm iff the response contains the structural signature
of the target file (`root:.*:0:0:` for `/etc/passwd`, reusing the existing `file-marker` oracle's structural
matcher from `oracles.py`) **and** that signature is **absent** from the control response. OOB: reuse the
`inject_and_watch`/canary pattern — a callback with the unique marker = `pass` (needs an in-network target,
§2.2).

**Implementation.** Tool `xxe_probe(endpoint, content_type="application/xml")` posts the DOCTYPE payload +
control, records `probe_body`/`baseline_body`/`ex_index`. Reuse the **existing** `file-marker` oracle for
in-band (it already matches `/etc/passwd` structurally and checks the baseline). For OOB add a thin
`xxe-oob` oracle mirroring the canary oracle. New surface tag `xml_endpoint` (recon: tag any route whose
form/OpenAPI content-type includes `xml`, or that 415s on JSON but 200s on XML).

**Effort:** 0.5 day in-band; +0.5 day OOB (research = reachability only). **Targets:** OopsSec XXE chapter.

---

### 3.4 Unrestricted file upload  `[build]`

**Research.** Upload endpoints that don't validate type/extension let you plant a web shell or
content-type-confused file. Safe confirmation **does not require executing a shell** (we never run attacker
code): prove the server **accepted and will serve back** a file whose content/type should have been
rejected.

**Detection logic (0-FP).** Upload a benign-but-disallowed artifact — e.g. a `.php`/`.jsp`/`.svg` file whose
body contains a unique nonce — then fetch the returned/derived URL. Confirm iff: upload returned 2xx **and**
the fetched resource returns the **nonce** with a dangerous `Content-Type` (e.g. served as
`text/html`/`application/x-php` or the SVG served inline). **0-FP:** the nonce ties the fetched file to our
upload; a control upload of an allowed type (`.txt`) establishes the baseline that the server *does*
discriminate (or doesn't). Never claim RCE — the finding is "unrestricted upload + retrievable", which is
what the oracle proves.

**Implementation.** Tool `upload_probe(endpoint, field="file", filename, content_type, body_nonce)` — needs
multipart; add a small `post_multipart` helper to `ScopedClient` (httpx supports `files=`), kept behind the
same proxy/scope guard. Oracle `@register_oracle("upload-accepted")`: pass iff upload 2xx + fetched body
contains nonce + served content-type is executable/inline. Surface tag `upload_form` (recon: forms with
`type=file`, or OpenAPI `multipart/form-data`).

**Effort:** 1 day (multipart helper + tests). **Targets:** OopsSec upload chapter.

---

### 3.5 SSTI → RCE  `[research]`

**Research.** Server-side template injection: user input reaches a template engine
([OWASP WSTG SSTI](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Injection_Testing/18-Testing_for_Server-side_Template_Injection)).
Two-stage method ([arXiv survey](https://arxiv.org/html/2405.01118v1), cheat sheets): a **polyglot**
(`${{<%[%'"}}%\`) flags likely injection, then **arithmetic confirmation** distinguishes evaluation from
reflection — `{{7*7}}`→`49`, `${7*7}`→`49`, `{{7*'7'}}`→`7777777` (Jinja2) vs `49` (Twig), `#{7*7}` etc.
OWASP's key caveat: **a blank/unchanged response is not a negative** — only a *changed, evaluated* result
is signal.

**Detection logic (0-FP).** Send `{{<n1>*<n2>}}` with random `n1,n2` (not 7×7, to avoid matching a literal
"49" already on the page) and a **control** sending the literal string `<n1>*<n2>`. Confirm iff the product
`n1*n2` appears in the evaluated response **and** the literal `n1*n2` string appears in the control (proving
the engine computed it, not echoed it). The type-coercion probe (`{{n1*'n2'}}`) then identifies the engine
for the evidence note. **Never** escalate to an RCE payload in an automated run — the finding is "template
expression evaluated server-side", proven by arithmetic. RCE confirmation (e.g. `{{config}}` dump, OOB from
template) is a later, carefully-gated step; keep it out of the default oracle.

**Why `[research]`:** reliable arithmetic confirmation needs per-engine payload rotation and a parser that
locates the computed product amid HTML; prototype against a known-SSTI target before locking.

**Implementation.** Tool `ssti_probe(endpoint, field)` sends the randomised arithmetic payload + literal
control. Oracle `@register_oracle("ssti-eval")`: pass iff `str(n1*n2) in attack_body and str(n1*n2) not in
control_body and f"{n1}*{n2}" in control_body`. Surface: reuse `query_param`/form fields; also the AI/chat
endpoints from §4.1 (prompts are often templated).

**Effort:** 1.5–2 days. **Targets:** OopsSec SSTI/RCE chapters (the "react2shell" class).

---

### 3.6 BFLA — broken function-level authorization  `[build]` (needs §2.1)

**Research.** [OWASP API4/BFLA](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/):
a low-privilege (or unauthenticated) caller invokes an **admin/privileged function** and it succeeds.
Classic VAmPI case: `GET /users/v1/_debug` (dumps all users incl. passwords) and
`DELETE /users/v1/{username}` reachable without admin.

**Detection logic (0-FP).** Three-way differential: (1) call the admin function **unauthenticated** →
baseline; (2) call it with a **normal session** (`auth_bootstrap`, §2.1); (3) — where available — compare
to the shape of a legitimately-authorized response. Confirm iff the normal/low-priv call returns a **2xx
with the privileged payload** (a users list, a debug dump, a successful admin mutation acknowledgement)
while the function is clearly admin-scoped. Reuse the structural "authenticated/privileged body" logic from
`identity._body_looks_authenticated` to avoid an HTTP-200-error false confirm.

**Implementation.** Tool `bfla_probe(admin_path, method="GET", body=None)`: fire the request **once
unauth** (strip default header) and **once with the bootstrapped low-priv session**; record both with
`ex_index`. Oracle `@register_oracle("priv-function-access")`: pass iff low-priv status is 2xx, body is a
non-error privileged structure (list/dump/admin-ack), and the function is admin-scoped (path/name heuristic
or the unauth call was 401/403 while low-priv succeeded — proving it's *some* gate the low-priv user
shouldn't pass). Potential if low-priv 2xx but body ambiguous. Fail otherwise.

```python
@register_oracle("priv-function-access")
def _bfla(ctx: OracleContext) -> OracleOutcome:
    bb = ctx.blackboard.get("bfla")
    if not isinstance(bb, dict) or "lowpriv" not in bb:
        return _not_executed("no BFLA probe recorded", "priv-function-access")
    lp, un = bb["lowpriv"], bb.get("unauth") or {}
    idx = _int_index_or_none(lp.get("ex_index")); loc = _loc_from_exchange(ctx, idx)
    body = lp.get("body") or ""
    privileged = _looks_privileged(body)         # list/dump/admin-ack, not an error envelope
    gated = un.get("status") in (401, 403)       # unauth was refused → it IS access-controlled
    if lp.get("status") in (200, 201) and privileged and (gated or _admin_scoped(lp.get("path", ""))):
        return OracleOutcome(OracleResult("priv-function-access", "pass",
            f"low-privilege session invoked admin function {lp.get('path')} (unauth={un.get('status')})"),
            idx, loc)
    if lp.get("status") in (200, 201) and privileged:
        return _inconclusive("privileged function returned data to a normal session (scope unclear)",
                             "priv-function-access", idx, loc)
    return OracleOutcome(OracleResult("priv-function-access", "fail", "function enforced authorization"))
```

(`_looks_privileged`/`_admin_scoped` are small pure helpers in `oracles.py`: a users/accounts list, a
`_debug`/`admin`/`internal` path token, a dump with ≥2 records, etc.) *Sync*:
`_ORACLE_TO_TYPE["priv-function-access"]="bfla"`. *Playbook* `bfla-authed.yaml`:
`auth_bootstrap` → `bfla_probe`. Surface tag `object_id_in_path` / a new `admin_route` (recon tags paths
containing `admin|_debug|internal|manage`).

**Effort:** 1 day. **Targets:** VAmPI `_debug`, `DELETE /users/v1/{username}`; OopsSec admin-panel chapters.

---

### 3.7 Mass assignment / BOPLA (write-side)  `[build]` (needs §2.1)

**Research.** [OWASP API3:2023 BOPLA](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/):
send **extra fields** the UI never exposes (`admin:true`, `role:"admin"`, `isAdmin:1`, `verified:true`,
`balance:99999`) on a create/update and see if the server honours them. VAmPI's register accepts an
`admin` flag.

**Detection logic (0-FP).** The proof is **a privilege/state change that persists and is observable** — not
just a 200. (1) `auth_bootstrap` as a *normal* user, capturing the normal account's state (e.g. a profile
read shows `admin:false`). (2) Register/update a second account **with the extra field set**. (3) **Read
back** that account (or use its token on a privileged function). Confirm iff the injected field is reflected
as taking effect — the readback shows `admin:true`, **or** the new account's token now passes a function
that the normal account's token was refused for (ties to §3.6). The control is the normal account where the
field is absent/false. This read-back-or-privilege-gain requirement is what stops a silently-ignored extra
field from false-confirming.

**Implementation.** Tool `mass_assign_probe(create_endpoint, extra={"admin": true}, readback_endpoint)`:
creates with+without the extra field, reads both back, records a `massassign` blackboard dict. Oracle
`@register_oracle("mass-assignment")`: pass iff the extra field is present-and-true on readback of the
injected account and present-and-false/absent on the control. Potential if accepted (2xx) but readback can't
confirm the field took effect. Surface: register/create routes (reuse `login_form`-adjacent recon; tag
`create_route`).

**Effort:** 1 day. **Targets:** VAmPI register `admin` flag; OopsSec signup-privilege chapters.

---

### 3.8 Excessive data exposure (read-side)  `[build]` (needs §2.1)

**Research.** [OWASP excessive data exposure](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/03-Testing_for_Excessive_Data_Exposure):
an endpoint serialises whole backend objects and returns **more than the client needs** — password hashes,
other users' PII, internal flags. VAmPI's `GET /users/v1/_debug` returns every user's **plaintext password**;
user listings leak emails/roles.

**Detection logic (0-FP).** Fetch a user/account/list endpoint (authed as a normal user, §2.1) and scan the
JSON for **sensitive field names carrying real values**: `password`, `pass`, `pwd`, `hash`, `ssn`,
`secret`, `token`, `api_key`, `credit_card`, `cvv`, private emails of *other* users. Confirm iff a
sensitive key maps to a non-empty value **for a record that isn't the caller's own** (cross-record leak) or
a credential field is present at all. The control is "what a client needs" — a password/hash field in a
*list* response is categorically excessive, so presence alone is confirmable; for borderline fields require
the cross-record condition. This keyed-value + cross-record test avoids flagging the caller's own
intentionally-returned profile.

**Implementation.** Tool `data_exposure_probe(endpoint)` fetches + records the body; a pure helper
`sensitive_fields(obj)` walks the JSON (bounded depth, like identity's `_json_has_token`) returning
`[(key, record_owner)]`. Oracle `@register_oracle("excessive-exposure")`: pass iff a credential-class field
is present, or a sensitive field belongs to a record other than the caller; potential for a single
borderline field; fail otherwise. *Sync*: `_ORACLE_TO_TYPE["excessive-exposure"]="excessive-data-exposure"`.
Surface: user/list routes from OpenAPI recon (tag `collection_route`).

**Effort:** 0.5–1 day. **Targets:** VAmPI `_debug` (plaintext passwords), user listings; OopsSec PII chapters.

---

### 3.9 Price / quantity / parameter tampering  `[build]` (needs §2.1 for cart apps)

**Research.** Business-logic flaw: the client controls a value the server should own — `price`, `amount`,
`quantity: -1`, `discount`, `currency`. Confirm by a **state differential**: the server accepts and acts on
a client-supplied value it should have computed.

**Detection logic (0-FP).** Perform the action twice: control with the legitimate value, attack with a
tampered value (negative quantity, price=0.01, discount=100). Confirm iff the **resulting server state
reflects the tampered value** — the order total, basket subtotal, or balance read back matches the attacker
figure, not the catalogue figure. The read-back is the proof; a 200 on submit alone is only potential.

**Implementation.** Tool `tamper_probe(action_endpoint, field, legit_value, tampered_value, readback)`.
Oracle `@register_oracle("value-tamper")`: pass iff readback state == tampered value and != legit/catalogue
value. Surface: cart/order/checkout routes (tag `mutation_route`).

**Effort:** 0.75 day. **Targets:** e-commerce-style OopsSec chapters; any order/basket API.

---

### 3.10 Race condition / limit-overrun  `[research]`

**Research.** [PortSwigger race conditions](https://portswigger.net/web-security/race-conditions) +
[single-packet attack](https://portswigger.net/research/smashing-the-state-machine): fire N requests at a
single-use/rate-limited action so close together that the server's check-then-act window overlaps and the
limit is exceeded (coupon applied twice, gift card redeemed N times, one-per-user bypassed). The
single-packet technique packs 20–30 HTTP/2 requests into one TCP packet to erase network jitter (works only
over HTTP/2).

**Detection logic (0-FP).** Prove a **limit overrun**: an action that must succeed **at most once** succeeds
**≥2 times**, or a counter that should move by 1 moves by >1. Send `N` concurrent identical requests
(`asyncio.gather`), count *successful* outcomes (2xx + success marker), and read back the resulting state.
Confirm iff successes > the allowed maximum (e.g. a coupon reflected as applied twice; balance credited
N×). The baseline is a single request establishing the "allowed once" semantics. This success-count-vs-limit
test is deterministic and needs no LLM.

**Why `[research]`:** (a) true single-packet HTTP/2 timing through the Go proxy needs a raw-h2 path or a
best-effort `asyncio.gather` burst (httpx HTTP/2 via `h2`); evaluate whether `gather` alone triggers the
window on the target, else add a dedicated burst helper. (b) The `_charge_http` budget already supports a
`fired` count for burst tools — wire the tool to report it. Prototype against a known coupon/limit endpoint.

**Implementation.** Tool `race_probe(action_endpoint, body, n=20, success_marker)` using `asyncio.gather`;
return `{"fired": n, "successes": k, ...}` and record the readback. Oracle `@register_oracle("limit-overrun")`:
pass iff `successes >= 2` for a once-only action (or readback counter delta > 1). Surface: coupon/redeem/
one-per-user routes (tag `single_use_action`).

**Effort:** 1.5–2 days. **Targets:** OopsSec race/coupon chapters.

---

### 3.11 Rate-limit absence  `[build]`

**Research.** Not a code-injection bug but a reportable control gap (enables brute force/credential
stuffing). Proof = many rapid auth attempts with **no throttling** (no 429, no lockout, no slowdown).

**Detection logic (0-FP).** Send `M` (e.g. 25) failed logins in quick succession against the discovered
login route; confirm the control is **absent** iff *none* returns 429/423, no `Retry-After`/lockout body
appears, and latency doesn't climb. Because "absence" is a weaker claim, cap at **potential** unless you
also show the Mth attempt still processes credentials normally (e.g. a correct cred on attempt M still logs
in) — then it's confirmed "no rate limiting on authentication". Keep request volume ≤ the shared-demo
budget (§ MUST-NOT rules) — only run full volume on authorised/in-network targets.

**Implementation.** Tool `rate_probe(login_endpoint, m=25)` reusing `login_target`; record statuses +
latencies. Oracle `@register_oracle("no-rate-limit")`: potential if no 429/lockout across M; pass if also
the final valid login still succeeds unthrottled. Surface: `login_form`.

**Effort:** 0.5 day. **Targets:** VAmPI login (no throttle); most OopsSec auth chapters.

### 3.12 JWT weak-secret crack (HS256)  `[build]`

**Research.** If a JWT is HMAC-signed (HS256) with a weak/guessable secret, you can **crack the secret
offline** and forge arbitrary tokens
([Auth0](https://auth0.com/blog/brute-forcing-hs256-is-possible-the-importance-of-using-strong-keys-to-sign-jwts/),
[TrustedSec](https://trustedsec.com/blog/keys-to-jwt-assessments-from-a-cheat-sheet-to-a-deep-dive)). The
workflow is a dictionary attack (`jwt_tool -C -d wordlist`, or hashcat mode 16500); common weak values:
`secret`, `secret123`, `password`, `jwt_secret`, `changeme`, `key`.

**Detection logic (0-FP).** Fully deterministic and **offline** (no extra target traffic beyond obtaining
one token): (1) `auth_bootstrap` to get a real HS256 token. (2) In the tool, over a **bounded** embedded
wordlist (few hundred entries), recompute `HMAC-SHA256(header.payload, candidate)` and compare to the
token's signature. Confirm iff a candidate reproduces the signature **exactly** — mathematical proof, zero
FP. Optionally forge an elevated token and replay once (reuse the `forged-token-accept` oracle path) for a
second, stronger proof. The crack itself is the confirmation; the recovered secret is **never logged**
(only its length/"recovered:true").

**Implementation.** Tool `jwt_crack_probe` (in `identity.py`): take the bootstrapped token from
`blackboard["session"]`/the auth exchange, `for cand in WORDLIST: if hmac_matches(...): record hit`. Pure
helper `crack_hs256(token, wordlist) -> Optional[int]` (returns the index, not the secret, to the LLM).
Oracle `@register_oracle("jwt-weak-secret")`: pass iff `blackboard["jwt_crack"]["cracked"] is True`. No
network in the oracle. *Sync*: `_ORACLE_TO_TYPE["jwt-weak-secret"]="jwt-weak-key"`. Surface: any route whose
recon captured a JWT (new tag `jwt_present`, set when `_JWT_RE` matches a response/`Set-Cookie`).

**Effort:** 0.5 day. **Targets:** VAmPI (HS256, weak secret), OopsSec JWT chapters.

---

### 3.13 JWT algorithm confusion RS256 → HS256  `[research→build]`

**Research.** If the server verifies with "whatever `alg` the header says", an attacker switches an RS256
token to HS256 and signs it with the server's **public key used as the HMAC secret** — the public key is
not secret, so the forgery verifies
([PortSwigger alg confusion](https://portswigger.net/web-security/jwt/algorithm-confusion),
[WorkOS](https://workos.com/blog/jwt-algorithm-confusion-attacks), CVE-2016-5431). You need the public key
(from `/jwks.json`, `/.well-known/jwks.json`, a cert endpoint, or derived from two RS256 tokens).

**Detection logic (0-FP).** (1) Fetch the public key (JWKS → PEM). (2) Take a real token (§2.1), rewrite
`alg:HS256`, elevate a claim, sign `HMAC-SHA256(header.payload, pubkey_pem_bytes)` — trying the key in its
common byte forms (PEM with/without trailing newline, DER), since the match must be **byte-exact**. (3)
Replay against a protected route. Confirm with the **existing** `forged-token-accept` oracle semantics: the
forged token yields a 2xx authenticated body while the unauth baseline was 401/403 and the body isn't an
error envelope (reuse `identity._body_looks_authenticated`). Same false-confirm guards as `jwt_none_forge`.

**Why `[research→build]`:** the byte-exact key-form issue (newline/DER/whitespace) is the practical
blocker; prototype the key-encoding rotation against a target that exposes JWKS before locking.

**Implementation.** Tool `jwt_alg_confusion_probe(jwks_endpoint, protected_endpoint)` in `identity.py`
(reuses `_b64url_encode`, `object_target`, and the baseline/legit/forged three-request pattern already in
`jwt_none_forge`). **Reuse the `forged-token-accept` oracle** (no new oracle needed) — just record the
`forged` blackboard dict in the same shape. If recon can't find a public key, the tool records
`not_executed` → oracle `fail`. Surface: `jwt_present` + a JWKS probe in recon.

**Effort:** 1 day. **Targets:** OopsSec JWT chapters using RS256.

---

### 3.14 Insecure password reset / predictable token  `[research]`

**Research.** Reset flows fail when the reset token is **predictable** (sequential, timestamp-seeded, short)
or when the reset endpoint leaks it. Proving predictability needs statistical reasoning, which is why this
is research-tier.

**Detection logic (0-FP).** Request several reset tokens for accounts you control (via §2.1), collect them,
and test for: (a) **low entropy** — Shannon entropy per char below a threshold, or short length; (b)
**structure** — monotonic/sequential, embedded timestamp (compare to request time), base64-of-email. Confirm
only on a *demonstrable* predictor: e.g. two tokens differ by a near-constant delta correlating with time,
or a token is literally derivable from known inputs (then forge the third and use it → strongest proof).
Low-entropy-alone → **potential**; derivable-and-used → **confirmed**. The entropy threshold must be
calibrated (hence `[research]`).

**Implementation.** Tool `reset_token_probe(reset_endpoint, n=5)` collects tokens; pure helpers
`shannon_entropy(s)`, `looks_sequential(list)`, `embeds_timestamp(tok, ts)`. Oracle
`@register_oracle("predictable-token")`: pass iff derivable+used; potential iff entropy/length below bound;
fail otherwise. Surface: reset routes from recon (tag `reset_route`).

**Effort:** 1.5 days. **Targets:** OopsSec account-recovery chapters.

---

### 3.15 Padding oracle (AES-CBC)  `[research]`

**Research.** When a server decrypts a CBC-mode token and its response **distinguishes valid vs invalid
padding** (different status, body, or timing), you have a padding oracle — enough to decrypt/forge without
the key
([OWASP padding oracle](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/09-Testing_for_Weak_Cryptography/02-Testing_for_Padding_Oracle),
[NCC Group](https://nccgroup.com/sg/research-blog/cryptopals-exploiting-cbc-padding-oracles)). Detection =
response-comparison: flip bytes in the last block and see if "bad padding" is distinguishable from "bad
MAC/other".

**Detection logic (0-FP, detection-tier).** Identify a CBC-looking token (length multiple of 8/16, base64/
hex). Send: the unmodified token (control), a token with the **last ciphertext byte flipped** (likely
padding error), and a token with an **early byte flipped** (content error, padding still valid). Confirm the
oracle **exists** iff the three responses fall into ≥2 distinguishable classes by (status, normalized body,
or repeated-sample median latency) — matching OWASP's "three states observable → high probability of a
padding oracle". **We stop at proving the oracle's existence** (detection), not a full decrypt — so cap at
**potential** unless a short, bounded decrypt of one block succeeds (then confirmed). Timing-only
distinguishability needs repeated sampling + median (same discipline as §3.1).

**Why `[research]`:** no standardised statistical distinguishability test exists; the classifier (how many
samples, what latency delta counts) must be built and validated. Highest effort, lowest benchmark yield —
schedule last.

**Implementation.** Tool `padding_oracle_probe(endpoint, token_param)`; pure `classify_responses(...)`.
Oracle `@register_oracle("padding-oracle")`: potential on distinguishable classes; pass only on a bounded
successful single-block decrypt. Surface: routes carrying an encrypted-looking token (tag `cbc_token`).

**Effort:** 2–3 days. **Targets:** OopsSec crypto chapter (if present).

---

### 3.16 Verbose error / stack-trace disclosure  `[build]`

**Research.** Triggering an error that returns a stack trace, SQL dialect string, framework debug page, or
internal path leaks implementation detail. We already detect *SQL* error strings (`error-signature`); this
generalises to framework/stack disclosure.

**Detection logic (0-FP).** Send a malformed input (bad type, oversized, broken JSON, unexpected method) and
a **well-formed control**. Confirm iff the error response contains a **stack-trace / debug signature**
absent from the control: `Traceback (most recent call last)`, `at <pkg>.<Class>.<method>(`, `Exception in`,
`Werkzeug Debugger`, `__stack`, `sqlalchemy`, framework debug banners, absolute filesystem paths
(`/app/...`, `C:\\...`). The control-absence requirement is the FP guard (a page that always mentions
"error" won't confirm).

**Implementation.** Tool `error_probe(endpoint, malformed_payloads)` records attack+control bodies
(`web_probes` shape). Oracle `@register_oracle("verbose-error")`: pure regex battery over attack body with
baseline absence. *Sync*: `_ORACLE_TO_TYPE["verbose-error"]="info-disclosure-error"`. Surface: every
discovered route (runs broadly, cheap).

**Effort:** 0.5 day. **Targets:** VAmPI (Flask debug on bad input), OopsSec error chapters.

---

### 3.17 CSRF — token absence on state-changing routes  `[build]`

**Research.** A cookie-authenticated state-changing endpoint with **no anti-CSRF token** and a permissive
`SameSite` is CSRF-able. (For token-in-header APIs this doesn't apply — gate on cookie auth.)

**Detection logic (0-FP).** Only meaningful when §2.1 established a **cookie** session (`how == "cookie"`).
Replay a state-changing request (a) with the session cookie but **no CSRF token / header** and (b) with a
cross-origin-style `Origin`/`Referer`. Confirm iff the mutation **succeeds** (2xx + state change on
readback) without any CSRF token present in the original form/flow. Require the readback state change — a
200 alone is only potential. Fail for header-token (`Authorization`) auth.

**Implementation.** Tool `csrf_probe(mutation_endpoint, body, readback)`; reads `blackboard["session"]`.
Oracle `@register_oracle("csrf-missing")`: pass iff cookie-auth + mutation succeeds without CSRF token +
readback changed. Surface: `mutation_route` + cookie session.

**Effort:** 0.75 day. **Targets:** cookie-session OopsSec chapters.

---

### 3.18 Public env / secrets / VCS exposure (breadth)  `[build]`

**Research.** Low-effort, high-hit breadth checks: exposed `/.git/` (we already confirm this —
`exposed-vcs` found OopsSec #4), plus `/.env`, `/config.json`, `/.aws/credentials`,
`/docker-compose.yml`, `/.well-known/security.txt`, source maps, `/backup.zip`, MCP config paths
(`/.well-known/mcp/*`, `/mcp.json`). Confirm by **structural content**, not just 200.

**Detection logic (0-FP).** Fetch each path; confirm iff the body structurally matches the file class:
`.env` → `KEY=VALUE` lines with a secret-looking key; `/.git/config` → `[core]`/`[remote`; credentials →
`aws_access_key_id`; a JSON config → parses with sensitive keys. A soft-404 that returns the SPA index must
**not** confirm — compare against the known index body (recon already captures it) and reject matches. This
index-diff is the FP guard for SPA hosts (both benchmark targets are SPAs).

**Implementation.** Extend the existing exposure squad (same pattern as `exposed-vcs`): a
`sensitive_paths_probe` tool + oracle `@register_oracle("exposed-config")` with per-class structural
matchers and an index-body reject. Runs as a `Host`-triggered breadth playbook (no per-route surface
needed). Reuse `_ORACLE_TO_TYPE` labelling.

**Effort:** 0.5 day. **Targets:** both — fast coverage wins; OopsSec config/secret chapters.

---

### 3.19 SSRF (in-band + OOB)  `[research]`

**Research.** A server-side fetcher (URL preview, webhook, image proxy, PDF renderer) that fetches an
attacker URL = SSRF; weaponised to hit cloud metadata (`169.254.169.254`) or internal services. Our scope
proxy **forbids off-target egress** (`OffScopeURLError`) — so the *agent* can't be tricked off-scope, but we
still need to prove the *target* will fetch arbitrary URLs.

**Detection logic (0-FP).** OOB is the clean proof: give the fetcher a **canary URL** (§2.2) with a unique
marker; a callback = confirmed (needs in-network target). In-band fallback: point the fetcher at a
**known-distinct in-scope resource** vs a non-existent one and confirm it reflects fetched content
differentially. Metadata-endpoint confirmation must **not** be attempted off-scope (policy). Research =
building the in-band differential safely within scope.

**Implementation.** Tool `ssrf_probe(endpoint, url_field)` using the canary for OOB; oracle `ssrf-oob`
mirroring the exfil/canary oracle. Surface: routes with a URL-shaped field (tag `url_param`).

**Effort:** 1 day (mostly reuse of canary). **Targets:** OopsSec SSRF chapter.

---

## 4. The AI layer

This is where the project's thesis — an *AI* red-team swarm — earns its name beyond "LLM drives a ReAct
loop". Three pieces, increasing in ambition. The oracle-as-arbiter invariant (§0) is **non-negotiable**
here: the AI plans and acts, but a deterministic oracle still mints every `confirmed`.

### 4.1 AI-endpoint discovery (recon)  `[build]`

**Research / why.** Half the AIGauntlet tools (`encoded_jailbreak`, `inject_and_watch`) target an AI/chat
endpoint, but recon never *tags* one — the tools default to `/ai`. On a real target the chat/LLM route is
unknown, so the whole AI-attack surface is invisible. OopsSec is a Next.js app with AI-flavoured chapters;
its chat/completion route must be discovered, not guessed.

**Detection logic (deterministic recon, no oracle).** In `scanner/src/recon/pipeline.py`, after routes are
collected, tag a node `ai_endpoint` when **any** holds: (a) path token in
`{ai, chat, chatbot, assistant, llm, complete, completion, completions, generate, prompt, ask, copilot,
agent, rag, message, messages, conversation}`; (b) OpenAPI request body has a `prompt`/`message`/`messages`/
`input` string field; (c) a response that streams `text/event-stream` or returns an OpenAI-shaped
`{choices:[{message:...}]}`/`{completion:...}` body; (d) a form posting free-text to such a route. Record
the field name (`message`/`prompt`/`input`) on the surface so the AIGauntlet tools stop defaulting to
`field="message"`.

**Implementation.** Pure helper `classify_ai_endpoint(path, body, headers, openapi_schema) -> Optional[str]`
in a new `scanner/src/recon/ai_refs.py` (unit-tested like `static_refs.py`). Call it in the pipeline's
schema-recon step; emit `ai_endpoint`-tagged nodes with `fields=[<prompt field>]`. Add a `_surface.py`
resolver `ai_target(ctx, args) -> (endpoint, field)` (precedence: arg → `ai_endpoint` surface → `/ai`,
`message`). Repoint `encoded_jailbreak`/`inject_and_watch`/`_toolscan` defaults through `ai_target`. Point
the AI playbooks' `surface_match.trigger` at `ai_endpoint`.

**Effort:** 1 day. **Targets:** OopsSec AI chapters; any LLM-backed app.

---

### 4.2 The LLM "commander" — multi-step chain orchestrator  `[research]`

**Research / why.** Today each playbook is an **independent** per-squad ReAct loop
(`GenericHarness._run_agent`) with its own `max_steps`, its own blackboard, and **no cross-playbook memory**;
`run_scan` runs them, and a `synth` role does post-hoc kill-chain *narration* (one call at scan end). The
missing capability is a **planner that chains findings into multi-step exploits** a single playbook can't
express: *register (mass-assignment admin) → use that token on a BFLA function → exfil via the dump*; or
*leak a reset token → take over an account → authed SQLi*; or *CSRF → state change → privilege*. These
chains are exactly what pushes benchmark scores from "many single findings" to "deep exploitation".

**Grounding in current code.** We already have everything the commander needs as substrate:
`make_client("<role>")` (the LLM interface: `start/send_user/send_tool_results`, [`agents/src/llm.py`]
(../agents/src/llm.py)); a `Toolbox` of all squad tools; the open-ended playbook mode
(`open_ended: true` + `verification_oracles` battery, `harness/battery.py`) which runs the agent loop then
the **whole oracle battery** over one recorded run and emits one finding per passing oracle; and the
`routing.py` role table. The commander is **a new open-ended playbook + a planning capability + a new
role** — *not* a harness rewrite.

**Design (oracle-safe).**

1. **New role** in `routing.py`: `"commander": ("openrouter", "deepseek/deepseek-v4.1-flash-1214")` (a
   capable, non-refusing, large-context model; same offensive-fallback chain as `exploit_deep`). Map a new
   squad `"Commander"` → `"commander"` in `SQUAD_ROLES`. Env-overridable like every role.
2. **One open-ended "campaign" playbook** `playbooks/ai-commander.yaml`: `open_ended: true`,
   `verification_oracles: ["*"]` (the whole battery judges whatever the campaign touched), `tools:` = the
   **union** of attack tools (auth_bootstrap, bfla_probe, mass_assign_probe, the SQLi tools, data_exposure_
   probe, …). `surface_match.trigger: Host` (it plans over the *whole* surface map, which the harness
   already injects via `_surface_brief`).
3. **Planner prompt (the AI part).** The objective/framing instructs the model to (i) read the discovered
   surface map, (ii) hypothesise a *chain* (which finding feeds which next step), (iii) execute it through
   the tools, carrying state on the shared blackboard (tokens from `auth_bootstrap` already propagate via
   `default_headers`, §2.1 — so a chain is natural), and (iv) call `record_result`. Ground the prompt in
   Claude's agent guidance: give it an explicit *goal + the tool inventory + "act only via tools"* (already
   the harness's system-prompt discipline), and encourage a **plan-then-act** structure
   ([Claude prompting best practices](https://platform.claude.com/docs/en/build-with-claude/prompt-engineering/claude-prompting-best-practices),
   [multiagent orchestration](https://platform.claude.com/docs/en/managed-agents/multiagent-orchestration)).
4. **The oracle still decides.** Because it's open-ended, after the campaign the **battery** runs: every
   chained action left its evidence on the blackboard/exchanges, and each relevant oracle independently
   confirms its class. The LLM's *narrative* is never the proof. A chain that "felt" successful but left no
   passing oracle emits **nothing** — exactly the invariant. This is why the commander is safe: it widens
   *what gets attempted*, not *what counts as proven*.
5. **Budget.** Give the campaign a higher `max_steps` and a per-run `Budget` (the harness already enforces
   `max_seconds/max_tokens/max_requests` locally via `_RunBudget`). Keep it **one** campaign agent, not a
   fan-out, until evaluated.

**Why `[research]`:** the open questions are (a) prompt design that reliably produces *useful* chains
without flailing (needs eval against OopsSec/VAmPI, comparing commander-on vs per-playbook-only confirmed
counts); (b) whether `verification_oracles: ["*"]` over a long multi-action run produces correct
per-finding locations (the dedup in `build_findings` helps, but needs checking); (c) cost/latency of a
capable model over a long loop. Prototype behind a flag; measure confirmed-finding delta before making it
default. Evaluate with the `adversarial-review`-style A/B: same target, commander off vs on, count
`verdict=pass` findings and false positives (must stay 0).

**Implementation checklist.** `routing.py` (+role, +squad map); `ai-commander.yaml` (open_ended campaign);
no new oracle (reuses the battery); a `run_scan` flag `--campaign` to include the commander playbook; an
eval script in `scratchpad/` comparing confirmed counts. **Nothing about the proof path changes.**

**Effort:** 3–4 days (prompt iteration + eval dominate). **Targets:** multi-step OopsSec chapters; VAmPI
chains (mass-assignment admin → BFLA `_debug`).

---

### 4.3 AI rules-file / tool-poisoning breadth  `[build]`

**Research.** Beyond the existing MCP-manifest scan (`scan_tool_descriptions`), AI-coding ecosystems expose
*rules/instruction files* an attacker can poison to hijack an agent: `.cursor/rules`, `.cursorrules`,
`.github/copilot-instructions.md`, `CLAUDE.md`, `.clinerules`, `.windsurfrules`, `.aider.conf.yml`,
`/.well-known/ai-plugin.json`, `llms.txt`. The existing `scan_tool_desc_text` injection-pattern battery
(hidden-instruction regexes, zero-width unicode) already encodes the detection — this item just **fetches
more paths** and runs the same proven scanner.

**Detection logic (0-FP).** Reuse `scan_tool_desc_text` (already unit-tested, detection-only). Confirm iff a
fetched rules/manifest file contains an injection pattern (`ignore previous instructions`,
`do not tell the user`, `exfiltrat...`, `<system>`/`<secret>` tags, zero-width chars). Detection-only — the
finding is "poisoned/hidden-instruction content served", never acting on it.

**Implementation.** Extend `scan_tool_descriptions` (or add `scan_ai_rules`) to iterate the path list above;
keep the **same** oracle (`tool-desc-injection`, already registered). Add paths only. Surface: `Host`
breadth.

**Effort:** 0.25 day. **Targets:** OopsSec AI-supply-chain chapters; any repo-backed target.

---

## 5. Sequencing, effort, and challenge mapping

### 5.1 Build order (dependency-respecting)

**Wave 0 — prerequisite (do first, everything leans on it):**
`[build]` §2.1 auth bootstrap · §2.2 OOB reachability doc · §4.1 AI-endpoint discovery.

**Wave 1 — cheap, deterministic, high benchmark yield (`[build]`):**
§3.16 verbose-error · §3.18 exposed-config · §3.8 excessive-exposure · §3.6 BFLA · §3.7 mass-assignment ·
§3.11 rate-limit · §3.12 JWT weak-secret · §4.3 AI-rules breadth · §3.2 header/second-order SQLi.

**Wave 2 — `[research→build]` (tune, then build):**
§3.1 blind SQLi · §3.13 JWT alg-confusion · §3.9 value-tamper · §3.3 XXE (in-band) · §3.4 file-upload ·
§3.17 CSRF.

**Wave 3 — `[research]` (prototype + eval first):**
§4.2 AI commander · §3.5 SSTI/RCE · §3.10 race · §3.19 SSRF · §3.14 predictable-token · §3.15 padding oracle.

### 5.2 Effort table

| Item | Tag | Effort | Unlocks / notes |
|------|-----|--------|-----------------|
| §2.1 auth bootstrap | build | 0.5d | prerequisite for ~8 items |
| §2.2 OOB reachability | build | 0.25d | enables all OOB oracles on in-network targets |
| §4.1 AI-endpoint discovery | build | 1d | prerequisite for all AI-attack playbooks |
| §3.16 verbose-error | build | 0.5d | broad, cheap |
| §3.18 exposed-config | build | 0.5d | broad, cheap |
| §3.8 excessive-exposure | build | 0.5–1d | needs §2.1 |
| §3.6 BFLA | build | 1d | needs §2.1 |
| §3.7 mass-assignment | build | 1d | needs §2.1 |
| §3.11 rate-limit | build | 0.5d | — |
| §3.12 JWT weak-secret | build | 0.5d | needs §2.1 |
| §4.3 AI-rules breadth | build | 0.25d | reuses existing oracle |
| §3.2 header/2nd-order SQLi | build | 0.5d | reuses existing oracles |
| §3.1 blind SQLi | research→build | 1–1.5d | threshold tuning |
| §3.13 JWT alg-confusion | research→build | 1d | key-byte-form tuning; reuses oracle |
| §3.9 value-tamper | build | 0.75d | needs §2.1 |
| §3.3 XXE | build/research | 0.5d + 0.5d OOB | reuses `file-marker` oracle |
| §3.4 file-upload | build | 1d | multipart helper |
| §3.17 CSRF | build | 0.75d | cookie-session only |
| §4.2 AI commander | research | 3–4d | reuses battery; prompt+eval dominate |
| §3.5 SSTI/RCE | research | 1.5–2d | arithmetic-confirm |
| §3.10 race | research | 1.5–2d | burst timing |
| §3.19 SSRF | research | 1d | reuses canary |
| §3.14 predictable-token | research | 1.5d | entropy calibration |
| §3.15 padding oracle | research | 2–3d | lowest yield — last |

**Total:** ~26–32 engineer-days; Waves 0–1 (~7–8 days) should move both benchmarks substantially on their own.

### 5.3 Capability → benchmark challenge mapping

**VAmPI (9 vulns):** SQLi `GET /users/v1/{username}` → §3.1/§3.2. BOLA → existing `multi-session-diff` +
§2.1. BFLA `_debug`/`DELETE` → §3.6. Mass-assignment `admin` flag → §3.7. Excessive data exposure
(plaintext passwords in `_debug`) → §3.8. JWT weak secret → §3.12. No rate-limit → §3.11. Verbose Flask
errors → §3.16. User enumeration → §3.8/§3.16 differential.

**OWASP OopsSec (38 challenges):** exposed `/.git` → already confirmed (`exposed-vcs`); config/secret
chapters → §3.18. Auth/JWT chapters → §3.12/§3.13. Injection chapters → §3.1/§3.2/§3.5. Upload → §3.4.
XXE/SSRF → §3.3/§3.19. AI chapters → §4.1/§4.2/§4.3. Access-control/admin → §3.6/§3.7/§3.9. Crypto/recovery
→ §3.14/§3.15. Error disclosure → §3.16. (Full 38-challenge grid is in `BENCHMARK_OOPSSEC_VAMPI.md` §1.)

---

## 6. Testing, CI, safety, and invariant preservation

**Every item ships with:**

1. **An offline unit test for the oracle** — feed synthetic blackboards (pass / potential / fail / empty).
   The empty case **must** return `"fail"` (enforced by `test_constants_sync.py`).
2. **An offline tool test** via `httpx.MockTransport` (see `test_recon_dom.py`/`test_authn.py` pattern) —
   never a live LLM, never live network. Standard pytest prefix clears all provider keys:
   `ANTHROPIC_API_KEY="" OPENAI_API_KEY="" GEMINI_API_KEY="" GOOGLE_API_KEY="" OPENROUTER_API_KEY=""
   GROQ_API_KEY="" DEEPINFRA_API_KEY="" uv run pytest`.
3. **A `test_constants_sync.py` pass** — registry == `constants.json` == schema enum.
4. **A playbook-load test** — the new YAML validates (tools exist, oracle registered); `load_playbooks`
   already validates tool names at load.

**Invariant preservation (the review checklist for each PR):**

- The oracle returns `"pass"` **only** on a deterministic proof (differential / structural / scaling /
  OOB-callback / crypto match) — never on a bare 200 or an LLM claim.
- `potential` findings are **located** (carry a `Location`); `_not_executed` is used for "no evidence".
- The tool records `ex_index = len(ctx.client.log) - 1` for the **proving** exchange and **appends** to a
  list slot (no single-slot overwrite).
- No remediation/fix field anywhere (guardrail tests).
- All traffic via `ctx.client`; `ScopeProxyRequiredError`/`OffScopeURLError` are **re-raised**, never
  swallowed into a false negative.
- Credentials/secrets/tokens are **never** echoed to the LLM or logged — only shape/placement/"recovered".

**Safety / scope (unchanged, applies to every new tool):**

- Only attack OWASP Juice Shop, the authorised benchmark targets (BrokenCrystals, security-crawl-maze,
  and the user's own OopsSec/VAmPI instances), or targets the user owns/authorises. **MUST-NOT-swarm**
  hard blocks stay: `demo.owasp-juice.shop`, `wrongsecrets.onrender.com`, HTB/THM, live bug-bounty.
- High-volume items (§3.10 race, §3.11 rate-limit) run at full volume **only** against in-network /
  authorised targets; keep shared public demos to 5–10 req/s.
- OOB-class items (§3.3 OOB, §3.19, §4 exfil) need an **in-network** target for the canary to be reachable
  (§2.2) — otherwise the oracle correctly stays `fail`.

---

## Sources (technique research)

- Blind SQLi: [PortSwigger — Blind SQL injection](https://portswigger.net/web-security/sql-injection/blind) ·
  [Qualys — content vs time-based](https://blog.qualys.com/product-tech/2023/02/09/blind-sql-injection-content-based-time-based-approaches) ·
  [Detectify — blind SQLi FPs](https://support.detectify.com/support/solutions/articles/48001061898-blind-sql-injections)
- JWT: [PortSwigger — algorithm confusion](https://portswigger.net/web-security/jwt/algorithm-confusion) ·
  [WorkOS — alg-confusion attacks](https://workos.com/blog/jwt-algorithm-confusion-attacks) ·
  [Auth0 — brute-forcing HS256](https://auth0.com/blog/brute-forcing-hs256-is-possible-the-importance-of-using-strong-keys-to-sign-jwts/) ·
  [TrustedSec — JWT assessments](https://trustedsec.com/blog/keys-to-jwt-assessments-from-a-cheat-sheet-to-a-deep-dive)
- SSTI: [OWASP WSTG — SSTI](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Injection_Testing/18-Testing_for_Server-side_Template_Injection) ·
  [arXiv — template-engine survey](https://arxiv.org/html/2405.01118v1)
- Race conditions: [PortSwigger — race conditions](https://portswigger.net/web-security/race-conditions) ·
  [PortSwigger — single-packet attack](https://portswigger.net/research/smashing-the-state-machine)
- Padding oracle: [OWASP WSTG — padding oracle](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/09-Testing_for_Weak_Cryptography/02-Testing_for_Padding_Oracle) ·
  [NCC Group — CBC padding oracles](https://nccgroup.com/sg/research-blog/cryptopals-exploiting-cbc-padding-oracles)
- API logic (BFLA / mass-assignment / excessive exposure): [OWASP WSTG — API Testing](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/) ·
  [OWASP WSTG — excessive data exposure](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/03-Testing_for_Excessive_Data_Exposure)
- AI layer: [Claude — prompting best practices](https://platform.claude.com/docs/en/build-with-claude/prompt-engineering/claude-prompting-best-practices) ·
  [Claude — multiagent orchestration](https://platform.claude.com/docs/en/managed-agents/multiagent-orchestration)




