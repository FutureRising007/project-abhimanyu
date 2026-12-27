# DEPLOYMENT — a near-zero-cost strategy

How to put Abhimanyu on a public URL for the demo without spending real money.

---

## 1. What you're actually deploying

| Component | Type | Deploy shape |
|---|---|---|
| Frontend console | Vite build served by **nginx** (has built-in `/api/` reverse proxy + WS upgrade) | container (or static `dist/` only for Tier 0 demo mode) |
| Control-plane (:8080 in container) | Go API + WS service — **requires Postgres schema (`infra/postgres/schema.sql`) and `/playbooks`** | private container / internal port behind nginx (not exposed directly) |
| Exploit-engine (:8081) | Go **scope proxy + offensive engine** (`/x/race`, `/x/fuzz`, `/__scope/log`) — **unauthenticated by design, must stay private** | private container reachable ONLY by scanner/agents |
| Agents + Scanner | Python services — today scans are driven via operator CLIs (`scan_target` / `run_scan`), not long-running workers yet | run on demand (`docker compose exec`) on the same private network |
| Postgres | **stateful** | managed free tier or VM volume (must run `schema.sql`) |
| Redis | **stateful** (event/job streams) — set `--requirepass` outside dev | managed free tier or VM |
| Juice Shop | the demo target | **deploy your own**, never attack someone else's public instance |

### Non-negotiable security reality (read before exposing anything)

Control-plane and exploit-engine are **offensive tooling** with no login layer:

- **Never expose Postgres, Redis, or exploit-engine publicly** (not on a host port open to
  the internet, and **never** as a public Render/Fly/Koyeb URL for `SCOPE_PROXY_URL`).
  `exploit-engine` has an open HTTP forward proxy plus `/x/race` and `/x/fuzz` and
  `/__scope/log` — putting it on the public internet lets anyone relay traffic through
  your scope allowlist and read logs.
- **Only frontend nginx needs a public URL in Tier 1.** Our `frontend/nginx.conf` proxies
  `/api/*` (including `/api/ws/*` WebSocket upgrades) to `http://control-plane:8080/`
  *inside* the Docker network (stripping `/api` so Go's root `/scans/...` and
  `/ws/scan/...` routes match). Judges' browsers talk **only** to the public frontend URL —
  they never contact `:8080` directly, and control-plane, proxy, and stores can all stay
  private.
- **CORS / WS origin check:** browser requests through same-origin nginx `/api` do not need
  cross-origin CORS, and the WebSocket upgrade `Origin` header is your public frontend URL.
  Set `CORS_ALLOW_ORIGIN` to that exact public frontend origin (e.g.
  `https://xyz.trycloudflare.com`) when locking it down (`checkOrigin` compares exact match,
  allowing `""` / `"*"` to accept all).
- Start a scan from the console at `https://<frontend-domain>/?start` (enter a target +
  confirm authorization), then share its `https://<frontend-domain>/?scan=<scan-id>` link so
  judges watch the live run (`?scan=<non-empty UUID>` is required — a bare `?scan=` opens the
  landing page; `?demo` opens the clearly labelled `DEMO` fixture). The `?start` flow needs
  `SCOPE_ADMIN_TOKEN` set identically on the control-plane and exploit-engine (see
  [`SCAN_FLOW.md`](SCAN_FLOW.md)); unset = runtime allow disabled, scope from `allowlist.yaml`
  only.
- Keep `infra/scope/allowlist.yaml` tight (always-on dev/benchmark hosts only) and keep real
  MUST-NOT hosts in `never_allow_hosts`. Operator-approved targets enter scope at scan time,
  not by editing the file. Keep secrets in `.env` on the box or platform secrets manager —
  never commit `.env`.

---

## 2. Decision at a glance

| Tier | Cost | Effort | What a judge sees | Use when |
|---|---|---|---|---|
| **0 — Static frontend, demo mode** | **$0** | ~5 min | Full console UI on the labelled `DEMO` fixture (`DEMO` badge shown) | You need a guaranteed live URL fast |
| **1 — One always-free VM, full compose stack (recommended)** | **$0** | ~1–2 hr | **Real LIVE report + recorded findings** from Postgres via frontend nginx proxy | You want the real live platform reachable |
| **2 — Split managed tiers** | **$0** (within limits) | ~2–3 hr | Live, but fragile / cold-starts | Only if a VM is truly off the table — read constraints below |

**Recommendation:** ship **Tier 0** immediately as a safety net URL, then set up **Tier 1**
for the actual demo. Tier 1 on an Oracle Cloud *Always Free* VM is the steadiest genuinely
$0 option that runs Postgres + Redis + Juice Shop persistently.

---

## 3. Tier 0 — static frontend, demo mode (free, 5 minutes)

Build without `VITE_CP_BASE` so it renders the labelled `DEMO` fixture with zero backend:

```powershell
cd frontend
npm install
npm run build        # runs `tsc --noEmit && vite build`; leave VITE_CP_BASE unset -> demo mode
```

Deploy `frontend/dist/` to **Cloudflare Pages** (root `frontend`, build command
`npm run build`, output `dist`), **Vercel / Netlify** (root `frontend`), or **GitHub Pages**
(`vite.config.ts` uses `base: "./"`).

Open that URL with `?demo` -> it explicitly shows the `DEMO` badge and bundled
fixture (never presented as live data). To point it at a real live backend later, use
Tier 1 (same-origin `/api` proxy is recommended over static-host cross-origin API calls).

---

## 4. Tier 1 — full stack on one always-free VM (recommended for a real LIVE demo)

### 4a. Get a free VM
- **Oracle Cloud Always Free** — Ampere A1 (up to 4 OCPU / 24 GB RAM). Best fit: persistent and generous.
- Alternatives: GCP `e2-micro` or AWS `t3.micro` — tighter on RAM for Juice Shop + Postgres + agents.

### 4b. Bring it up on the VM
Run from the **repo root** unless a command specifies otherwise (use absolute paths or `cd` from repo root):

```bash
# on the VM
sudo apt-get update && sudo apt-get install -y docker.io docker-compose-plugin git
git clone <your-repo-url> rts && cd "$HOME/rts"     # remember repo root path
cp .env.example .env                                # set POSTGRES_PASSWORD / API keys if using agentic mode

docker compose -f infra/docker-compose.yml --env-file .env --profile apps up -d --build

# Wait until healthy (Juice Shop needs ~30–60s to boot), then apply schema if volume pre-existed
docker compose -f infra/docker-compose.yml --profile apps ps
```

> **Existing `pg-data` volume note:** `docker-entrypoint-initdb.d` schema runs only on a
> brand-new Postgres volume. On a pre-existing volume, apply schema updates explicitly with
> `docker cp infra/postgres/schema.sql <pg_container>:/tmp/s.sql` then
> `docker exec <pg_container> psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -f /tmp/s.sql`.

Note on `DEMO_TARGET_HOST` with `--env-file .env`: `.env.example` sets
`DEMO_TARGET_HOST=localhost:3000` (host-run tools). Inside compose, agents must target
`http://juice-shop:3000` (set `DEMO_TARGET_HOST` in compose env or export
`DEMO_TARGET_HOST=juice-shop:3000` when running `up` if compose maps it from env — check
`docker compose ... config` to confirm container `DEMO_TARGET_HOST` is `juice-shop:3000`,
never `localhost:3000`). Verify with:

```bash
docker compose -f infra/docker-compose.yml --profile apps exec -T agents printenv DEMO_TARGET_HOST
# expected: juice-shop:3000 (NOT localhost:3000)
```

### 4c. Populate a scan and expose ONLY frontend via HTTPS

Populate a scan first:

```bash
docker compose -f infra/docker-compose.yml --profile apps ps
# Run the demo script inside the repo's infra directory using Git Bash on Windows or bash on Linux:
bash infra/demo-run.sh
# It prints a scan id and URLs like http://localhost:3001/?scan=<uuid>
```

Compose already builds frontend with **`VITE_CP_BASE=/api`** (same-origin nginx proxy to
`http://control-plane:8080/`), and frontend nginx listens on container port **8080** mapped
to host **`3001`**. You do **not** need to rebuild frontend per domain and you do **not**
need to publish port `8080`:

- **Cloudflare Tunnel (recommended, zero open firewall ports):**
  `cloudflared tunnel --url http://localhost:3001` -> gives `https://<random>.trycloudflare.com`
  with free TLS. Because `VITE_CP_BASE=/api` is relative and WS URL protocol is derived from
  `window.location` (`wss://` under HTTPS), HTTP API calls go to
  `https://<host>/api/scans/...` and WebSocket connects to `wss://<host>/api/ws/scan/...` on
  the same public hostname — nginx proxies both privately to `control-plane:8080`.
  If `CORS_ALLOW_ORIGIN` is set, set it to `https://<that-public-hostname>` and recreate
  `control-plane` (`docker compose -f infra/docker-compose.yml --profile apps up -d control-plane`).
- **Caddy (if you prefer your own domain):** proxy everything straight to frontend nginx on
  `127.0.0.1:3001` — nginx already handles `/api/` internally, so one simple block works:
  ```caddyfile
  your-domain.example.com {
      reverse_proxy 127.0.0.1:3001
  }
  ```
  (If you ever proxy `/api` directly to `:8080` *bypassing* nginx, you MUST strip the prefix
  with `uri strip_prefix /api` before `reverse_proxy localhost:8080` — without stripping,
  Go mux returns 404 on `/api/scans/...`. Simply proxying to `3001` avoids that pitfall.)

Now open/share `https://<your-public-frontend>/?scan=<scan_id>`. Judges see real persisted
findings from Postgres (`LIVE` report) without firing attacks on page load.

### 4d. Hardening checklist (do these — docs relying on UFW alone is not enough)

- Bind published host ports to loopback in compose or an override file
  (`docker-compose.override.yml` or edit `ports`):
  `"127.0.0.1:5433:5432"`, `"127.0.0.1:6380:6379"`, `"127.0.0.1:8080:8080"`,
  `"127.0.0.1:8081:8081"`, `"127.0.0.1:3000:3000"`. Keep only frontend `3001` on
  localhost (`"127.0.0.1:3001:8080"`) when using Cloudflare Tunnel (tunnel connects via
  loopback too!). *(Docker's NAT port publishing commonly bypasses plain `ufw` rules — loopback
  binding or `DOCKER-USER` firewall rules is the reliable enforcement.)*
- Keep control-plane/exploit-engine/Postgres/Redis off the target's network segment so a
  compromised target cannot reach DB/Redis directly (loopback-only publishing already keeps
  LAN peers out).
- `allowlist.yaml` = only your Juice Shop / owned targets (`allowed_ports` restricted to target ports).
- `.env` stays on the VM only; rotate any gateway keys ever shared.

---

## 5. Tier 2 — split across managed free tiers (no VM — read hard constraints)

Splitting this stack across public PaaS services is **hard to make safe and reliable** because
`exploit-engine` is an unauthenticated proxy/engine and agents need low-latency access to it
plus Postgres/Redis.

| Piece | Where it can safely run |
|---|---|
| Frontend (static) | Cloudflare Pages / Vercel / Netlify — ONLY safe if control-plane API is reachable by judges' browsers (either behind Cloudflare Access/auth, or same-origin proxy on a host you control). Static host + "private localhost:8080 control-plane" does **not** work — browsers can't reach the server's localhost. |
| Control-plane (Go) | Render / Fly.io / Koyeb web service — reachable by judges' browsers (or front via your domain + restrict `CORS_ALLOW_ORIGIN`). Requires managed Postgres with `schema.sql` applied and `/playbooks` present (already baked into `control-plane/Dockerfile`). |
| Exploit-engine + Agents + Scanner | **Run together on one private network (one small VM or same private Docker/PaaS network). NEVER deploy `exploit-engine` as a public web service or set `SCOPE_PROXY_URL` to a public URL.** If agents run on a PaaS, `exploit-engine` must be a private service reachable only over private networking (e.g. Render private service / Fly `.internal` private address). |
| Postgres | **Neon** or **Supabase** free tier — MUST initialize schema yourself (`psql "$POSTGRES_URL" -f infra/postgres/schema.sql` — initdb scripts only exist on local Docker Postgres!). |
| Redis | **Upstash** free (`rediss://...` TLS URL) |

### Required env & build settings on PaaS Docker deploys

- **Build context = repo root.** Go Dockerfiles do `COPY shared/ ...` — use root build
  context and `dockerfile: control-plane/Dockerfile` (on Render set Root Directory to
  empty/repo root and Dockerfile Path `control-plane/Dockerfile`, **not** Root Directory
  `control-plane`, which breaks `COPY shared/`).
- **Listen address / port:** set `CONTROL_PLANE_ADDR=:${PORT}` (control-plane reads
  `CONTROL_PLANE_ADDR`) so it binds Render/Fly's assigned `$PORT` rather than hardcoded `:8080`.
- **DSNs (compose with external managed stores):** compose defaults `POSTGRES_URL` /
  `REDIS_URL` to in-network `postgres:5432` / `redis:6379` on purpose so a host `.env`
  `POSTGRES_URL=...localhost:5433` never breaks containers. To point compose services at
  **managed Postgres/Redis** (Neon/Supabase/Upstash), set the dedicated `COMPOSE_*` overrides
  in `.env` — already parameterized on `control-plane`, `agents`, `scanner`, `exploit-engine`:
  ```
  COMPOSE_POSTGRES_URL=postgres://USER:URL_ENCODED_PASSWORD@ep-xxx.neon.tech/neondb?sslmode=require
  COMPOSE_REDIS_URL=rediss://default:PASSWORD@xxx.upstash.io:6379
  ```
  URL-encode special password characters; `asyncpg` (`0.32`) supports `sslmode` in DSN and
  `redis.asyncio` supports `rediss://` TLS. Apply the schema first:
  `psql "$COMPOSE_POSTGRES_URL" -v ON_ERROR_STOP=1 -f infra/postgres/schema.sql`.
  `exploit-engine` and `agents` must still reach each other over private DNS/IP.
- **CORS / WebSocket origins:** when calling the control-plane cross-origin (no nginx `/api`
  proxy), set `CORS_ALLOW_ORIGIN` to the exact frontend origin (`https://<your-domain>`), or a
  **comma-separated list** of origins (e.g. `http://localhost:3001,https://<your-domain>`) —
  both HTTP CORS reflection and WS `checkOrigin` support comma-separated allowlists.
- **Cold starts:** free web services sleep after ~15 min idle -> first judge request can
  hang/fail. Ping URLs right before demoing. For a graded demo, prefer **Tier 1**.

---

## 6. Populating data on the deployed stack

Today there is **no autonomous squad worker pool running by default** (agent/scanner
service images run lightweight placeholder processes; `run_scan` and `scan_target` are
run on demand via `docker compose exec`). Operator flow on a VM:

1. `bash infra/demo-run.sh` (from repo root in bash) — populates one Postgres scan and
   prints the `?scan=<uuid>` URL.
2. Open the shared public URL `https://<frontend>/?scan=<scan_id>` for judges.
3. Because findings persist in Postgres, the URL keeps showing those results reliably.
4. Live watching: when opened with `VITE_CP_BASE` + `?scan=<id>` (live backend reachable),
   the 3D web, proof panel and list view auto-refresh from the backend on live WS `finding`/`status`/
   `error` events (debounced 400ms) and catch up on WS reconnect, and the header honestly
   shows `Live` only while the WebSocket is connected (`Reconnecting` otherwise).
   Run `demo-run.sh` / the sweep script and open `http://<frontend>/?scan=<scan_id>` — either
   while playbooks are still running (panels update live) or after (results persist in Postgres).

---

## 7. Bottom line

1. **Now:** Tier 0 static deploy → guaranteed $0 HTTPS URL (explicitly labelled `DEMO`).
2. **For the live demo:** Tier 1 on an Always-Free VM with frontend nginx's `/api/` proxy
   and a Cloudflare Tunnel to `localhost:3001` → real `LIVE` report and WebSocket with
   **control-plane, exploit-engine, Postgres, and Redis never publicly exposed**.
3. Tier 2 only if no VM is available — and never expose `exploit-engine` publicly.

See `docs/RUNBOOK.md` for local commands and `docs/AUDIT_REMEDIATION_GUIDE.md` for the
remaining hardening batches (network segmentation, queue workers, live UI refresh).
