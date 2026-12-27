# Scan flow: provide a target, authorize, scan

This is how a scan now starts, and how a target is authorized into the scope proxy without
hand-editing `infra/scope/allowlist.yaml` for every run.

## The flow

1. **Console → Start a scan.** With a backend configured (`VITE_CP_BASE` set), the landing page
   and console show **Start a scan** (`/?start`). The operator enters a target URL and ticks
   **"I own this target or am authorized to security-test it."** The box is required; the
   button stays disabled until a target is entered and the box is ticked.
2. **`POST /scans`.** The console calls the control-plane with
   `{ "target": "...", "authorized": true, "attestation": "optional note" }`.
   - `authorized` must be `true` or the control-plane returns **403** (consent gate).
   - The target must be a valid http/https URL or the control-plane returns **400**.
3. **Runtime authorization.** Before creating the scan, the control-plane calls the scope
   proxy's **`POST /__scope/allow`** with the target host (and port, when non-standard),
   authenticated with `SCOPE_ADMIN_TOKEN`. The proxy adds the host to its live scope.
   - If the proxy refuses (never-allow host) or is unreachable, the control-plane returns
     **502** and **no scan is created** — fail closed.
4. **Scan created + consent recorded.** The control-plane creates the scan, records the
   operator's consent in `scans.meta.consent` (`{authorized, attestation, target, source_ip,
   ts}`), and returns `{ scan_id, status, ... }`.
5. **Console shows the live run.** The console navigates to `/?scan=<id>` and streams the live
   report + telemetry. The swarm (workers, or the `run_scan` CLI attaching with `--scan-id`)
   can now reach the target because it is in scope.

```
operator → console (/?start)
         → POST /scans {target, authorized:true}
         → control-plane: consent gate → POST /__scope/allow (Bearer SCOPE_ADMIN_TOKEN)
         → scope proxy: never-allow? → add host to live scope
         → control-plane: CreateScan + record consent → {scan_id}
         → console → /?scan=<id> (live)
```

## What replaced the old flow

- **No more pasting a scan id.** The old landing "Open your own scan / Scan ID" box is gone;
  you start a scan from its target instead. A `/?scan=<uuid>` deep link still opens an existing
  scan (used for sharing a finished run).
- **No more per-scan `allowlist.yaml` edits.** `allowed_hosts` now holds only the always-on
  dev/benchmark hosts. Operator-approved targets enter scope at scan time via the allow
  endpoint.

## Scope safety is unchanged in substance

The allow endpoint only **widens the host/port allowlist**. Every proxied request to the new
host still passes the full gate:

- **`never_allow_hosts`** (hard deny in `allowlist.yaml`) is checked before any allow decision,
  so an approved scan — or a hallucinated host — can never reach a MUST-NOT target (public
  shared demos, other people's bug-bounty hosts).
- The **destructive-action denylist**, **per-host rate limits + concurrency caps**, and
  **full request/response logging** all still apply. Each runtime scope change is itself logged
  in the proxy's exchange log (method `ALLOW`).

## Configuration

| Variable | Service(s) | Meaning |
|---|---|---|
| `SCOPE_ADMIN_TOKEN` | exploit-engine **and** control-plane | Shared secret for `POST /__scope/allow`. **Unset = endpoint disabled (fail closed).** Set the same value on both. Generate with `openssl rand -hex 32`. |
| `SCOPE_PROXY_URL` | control-plane, agents | Scope proxy base URL. Unset on the control-plane = dev mode: the consent gate still applies but no proxy call is made. |
| `VITE_CP_BASE` | frontend (build-time) | Control-plane base URL. Unset = demo mode (no Start flow). |

## `POST /__scope/allow` (scope proxy)

Request (requires `Authorization: Bearer <SCOPE_ADMIN_TOKEN>`):

```json
{ "host": "app.example.com", "port": 0 }
```

`port` is optional (`0`/omitted = host only; standard ports come from `allowed_ports`). Responses:

- `200 { "host", "port", "added", "allowed": true }` — host is now in scope.
- `401` — missing/invalid admin token.
- `403` — endpoint disabled (no `SCOPE_ADMIN_TOKEN`), or host is on `never_allow_hosts`.

## CLI note

The `run_scan` CLI still routes all traffic through the proxy. For a pure-CLI run against a
host that is not in `allowlist.yaml`, either start the scan from the console first (which
authorizes the host, then attach with `run_scan --scan-id <id>`), or add always-on hosts to
`allowed_hosts`. The CLI does not hold the admin token by default (least privilege).
