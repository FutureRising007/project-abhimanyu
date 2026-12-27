# RUNBOOK — running Abhimanyu locally

How to bring the whole platform up on your machine and drive a scan end-to-end.

There are two ways to run it:

- **Path A — Full Docker Compose** (recommended; identical to the deployed setup). One command brings up all 8 services incl. the demo target.
- **Path B — Local dev loop** (for iterating on code without rebuilding images). Stores in Docker, Go + Python run from source.

> **Authorization:** only ever point the swarm at **OWASP Juice Shop** (bundled) or a target **you own / have written authorization to test**. The Go scope proxy enforces this: a host is reachable only if it is in `infra/scope/allowlist.yaml` (always-on dev/benchmark hosts) **or** was authorized for a scan you started from the console (which requires you to confirm authorization — see [`SCAN_FLOW.md`](SCAN_FLOW.md)). Hosts in `never_allow_hosts` are dropped even then. Do not add third-party production hosts.

---

## 0. Prerequisites

| Tool | Version | Needed for |
|---|---|---|
| Docker Desktop | current, **running** | Path A (all), Path B (stores + target) |
| Git | any | clone |
| Go | 1.27+ | Path B only (build control-plane + exploit-engine) |
| Node | 22+ / npm 10+ | Path B only (frontend dev server) |
| Python + uv | 3.12 + uv | Path B only (scanner + agents) |

Check: `docker --version`, and for Path B `go version`, `node -v`, `uv --version`.

---

## 1. One-time setup

```powershell
git clone <your-repo-url> redteam-swarm
cd redteam-swarm
copy .env.example .env
```

Then open `.env`. For **deterministic (direct) mode you need no keys** — leave them blank. For the **AI agentic layer**, add the gateway key(s) you have (see `.env.example`); OpenRouter alone covers most roles. **Never commit `.env`** (it's gitignored).

---

## 2. Path A — Full stack via Docker Compose

From the repo root:

```powershell
# Run from the repo root (do NOT `cd infra` — keeps every block below rooted at repo root).
docker compose -f infra/docker-compose.yml --env-file .env --profile apps up -d --build
```

- First build pulls images + compiles the Go/Python services (a few minutes).
- `--env-file .env` makes Compose pass your gateway keys into the containers (needed only for agentic mode).
- `--profile apps` includes the app services (control-plane, exploit-engine, agents, scanner, frontend) AND the target (`juice-shop`) on top of the stores. Plain `docker compose up -d` (without `--profile apps`) starts **only** `postgres` and `redis` — not Juice Shop.

Wait for everything healthy (Juice Shop takes ~30–60 s to boot):

```powershell
docker compose -f infra/docker-compose.yml --profile apps ps
```

### Run a scan and see it in the console

```powershell
bash infra/demo-run.sh
```

`demo-run.sh` runs recon + the scanner (Layer-1) and fires a handful of playbooks through the stack, then prints a **scan id** and the console URL. Open:

- **Console (live):** `http://localhost:3001/?scan=<scan-id>`
- **Report JSON:** `http://localhost:8080/scans/<scan-id>/report`

The console shows the swarm hive, the surface→source→proof swimlanes, findings, and the X-ray drawer (oracle + request/response per finding).

### Optional — full 18-module sweep

`demo-run.sh` fires 5 playbooks. To run **every** playbook against one fresh scan, run this in **Git Bash** from the **repo root** (`cd` into the repo root first — script uses `infra/` paths). It fails fast with visible output if scanner fails (never runs 18 playbooks with an empty `SCAN`):

```bash
set -euo pipefail
if OUT=$(docker compose -f infra/docker-compose.yml exec -T scanner \
         /app/scanner/.venv/bin/python -m src.scan_target --target http://juice-shop:3000 2>&1); then
  printf '%s\n' "$OUT"
else
  rc=$?; printf 'Scanner FAILED (exit %d):\n%s\n' "$rc" "$OUT" >&2; exit 1
fi
SCAN=$(printf '%s\n' "$OUT" | grep -oE 'SCAN [0-9a-f-]{36}' | head -n1 | awk '{print $2}')
if [[ ! "$SCAN" =~ ^[0-9a-f-]{36}$ ]]; then echo "No valid SCAN UUID captured" >&2; exit 1; fi
echo "scan=$SCAN"
for f in playbooks/*.yaml; do
  pb=$(basename "$f" .yaml)
  if docker compose -f infra/docker-compose.yml exec -T agents \
       /app/agents/.venv/bin/python -m src.run_scan --mode direct --playbook "$pb" --scan-id "$SCAN"; then
    echo "attached $pb"
  else
    rc=$?
    if [ "$rc" -eq 1 ]; then echo "clean (control held): $pb"; else echo "FAILED ($rc): $pb"; fi
  fi
done
# Finalize the shared scan status once at the end of the sweep (attached runs leave it to the sweep).
docker compose -f infra/docker-compose.yml exec -T agents \
  /app/agents/.venv/bin/python -m src.run_scan --finalize "$SCAN"
echo "Open: http://localhost:3001/?scan=$SCAN"
```

The scanner prints its id as `SCAN <uuid>`; every playbook id is just its filename under `playbooks/`. `run_scan` exits `0` when a finding is emitted, `1` when cleanly completed with no finding (control held), and `2` on crash/setup error. Swap `--mode direct` for `--mode agent` once you've added gateway keys and reviewed the prompts.

> **White-box (optional):** `scan_target` also accepts `--repo <path>` for a local directory path (URL strings are rejected cleanly with exit `2` — clone first). Inside containers the scanner image only contains `scanner/` and `shared/` — mount the source repo read-only into the scanner container (uncomment the `volumes` block on `scanner` in `infra/docker-compose.yml`, e.g. `- ${SCANNER_REPO_PATH:-../repos/target-src}:/repo:ro`) and pass its container path `--repo /repo`. The scanner container runs as non-root UID 10001 (`rts`), so on Linux hosts make the host repo world-readable (`chmod -R a+rX <repo-dir>`). Adds CodeFile→Endpoint→CodeSink nodes and `potential` static findings to the graph.

### Tear down

```powershell
docker compose -f infra/docker-compose.yml --profile apps down          # stop; keep data
docker compose -f infra/docker-compose.yml --profile apps down -v       # stop + wipe Postgres/Redis volumes
```

---

## 3. Path B — Local dev loop (iterate on source)

Use this when you're changing Go/Python/frontend code and don't want to rebuild images each time.
**First set `$ROOT` to your repo root in every PowerShell terminal you use** (blocks below use `$ROOT` + `Push-Location`/`Pop-Location` so relative `cd` chains never break):

```powershell
$ROOT = (Get-Location).Path   # run from repo root (folder containing control-plane/, agents/, infra/)
```

### 3a. Stores + target in Docker

```powershell
docker compose -f "$ROOT\infra\docker-compose.yml" up -d redis postgres
docker compose -f "$ROOT\infra\docker-compose.yml" --profile apps up -d juice-shop
```

### 3b. Go services from source (two terminals)

**Scope proxy / exploit-engine (:8081, loopback only):**
```powershell
Push-Location "$ROOT\exploit-engine"
try {
  $env:SCOPE_DIR = "$ROOT\infra\scope"
  $env:EXPLOIT_ENGINE_ADDR = "127.0.0.1:8081"   # loopback-only (':8081' would listen on all interfaces)
  go run ./cmd/exploit-engine
} finally { Pop-Location }
```

**Control-plane API + WS (:8080, loopback only):**
```powershell
Push-Location "$ROOT\control-plane"
try {
  $env:POSTGRES_URL = "postgres://rts:rts_postgres_dev_change_me@localhost:5433/redteam"   # matches compose POSTGRES_PASSWORD default
  $env:REDIS_URL = "redis://:rts_redis_dev_change_me@localhost:6380"   # compose Redis requires this password (REDIS_PASSWORD)
  $env:RTS_PLAYBOOKS_DIR = "$ROOT\playbooks"
  $env:CORS_ALLOW_ORIGIN = "http://localhost:3001"
  $env:CONTROL_PLANE_ADDR = "127.0.0.1:8080"
  go run ./cmd/control-plane
} finally { Pop-Location }
```

### 3c. Recon + attacks from source (Python, via uv — via scope proxy)

Set these env vars in your Python shell before running CLIs (missing `SCOPE_PROXY_URL` fails closed with `ScopeProxyRequiredError` unless `RTS_ALLOW_DIRECT=1`):

```powershell
$env:SCOPE_PROXY_URL = "http://127.0.0.1:8081"
$env:POSTGRES_URL = "postgres://rts:rts_postgres_dev_change_me@localhost:5433/redteam"   # matches compose POSTGRES_PASSWORD default
$env:REDIS_URL = "redis://:rts_redis_dev_change_me@localhost:6380"   # compose Redis requires this password (REDIS_PASSWORD)

Push-Location "$ROOT\scanner"
try {
  # populate a scan + its graph; note the printed scan id
  uv run --no-sync python -m src.scan_target --target http://localhost:3000
} finally { Pop-Location }

Push-Location "$ROOT\agents"
try {
  uv run --no-sync python -m src.run_scan --mode direct --playbook sqli-auth-bypass --scan-id <scan-id>
} finally { Pop-Location }
```

### 3d. Frontend dev server (:3001)

```powershell
Push-Location "$ROOT\frontend"
try {
  $env:VITE_CP_BASE = "http://localhost:8080"
  npm install
  npm run dev
} finally { Pop-Location }
```

Open `http://localhost:3001/?scan=<scan-id>`. With `VITE_CP_BASE` set and non-empty `?scan=` the console pulls the **live** report + graph; `?demo` (or an unset `VITE_CP_BASE`) renders the explicitly labelled `DEMO` fixture.

**Start a scan from the console (`?start`).** With `VITE_CP_BASE` set, open `http://localhost:3001/?start`, enter a target URL, tick the authorization box, and submit. The console calls `POST /scans`, which records your consent and authorizes the target host into the scope proxy at scan time (no `allowlist.yaml` edit). This needs `SCOPE_ADMIN_TOKEN` set to the **same** value on both the control-plane and the exploit-engine; leave it unset to disable the runtime allow endpoint (fail closed) and fall back to `allowlist.yaml`. Full flow: [`docs/SCAN_FLOW.md`](SCAN_FLOW.md).

---

## 4. Ports

| Service | Host port | Notes |
|---|---|---|
| Frontend console | 3001 | `http://localhost:3001` |
| Control-plane (API + WS) | 8080 | `/scans/<id>/report`, `/scans/<id>/graph`, `/healthz` |
| Exploit-engine (scope proxy) | 8081 | all attack traffic tunnels here |
| Juice Shop (target) | 3000 | bundled demo target |
| Postgres | 5433 | host 5433 → container 5432 (avoids a local 5432) |
| Redis | 6380 | host 6380 → container 6379 |

---

## 5. Agentic mode (AI swarm)

Direct mode needs nothing. For the AI layer:

1. Add a gateway key to `.env` (e.g. `OPENROUTER_API_KEY=...`). Each sub-agent role activates as its gateway's key appears; see the squad→role→model table in `agents/src/routing.py`. Override any model id with `RTS_<ROLE>_MODEL` / `RTS_<ROLE>_GATEWAY`.
2. Run a playbook with `--mode agent` (Path A: inside the `agents` container; Path B: from `agents/`).
3. If a role's gateway key is missing it falls back to a direct provider, and if none is set it drops to deterministic mode automatically — it never hard-fails.

---

## 6. Troubleshooting

| Symptom | Fix |
|---|---|
| `port is already allocated` on 3000/8080/8081/3001/5433/6380 | A previous run or a local service holds the port. `docker compose --profile apps down`, and stop any standalone `juice-shop`/dev server. |
| Landing page or demo data shows, not your scan | You opened `/` or `/?demo` instead of `/?scan=<id>`, or the frontend was built without `VITE_CP_BASE`. Use the full URL / rebuild with the env arg. |
| Console can't reach the backend (CORS/network) | Control-plane must be up on :8080 and `CORS_ALLOW_ORIGIN` must allow the console origin (default `*`). |
| Saved report loads but shows **Reconnecting** | The WebSocket checks the browser origin. Compose defaults to `http://localhost:3001` and `http://127.0.0.1:3001`. A custom `CORS_ALLOW_ORIGIN` replaces that list and must include the exact console origin, including its port. |
| Juice Shop connection refused right after `up` | It's still booting (~30–60 s). Re-check `docker compose --profile apps ps`. |
| Agents container "no playbooks" | Ensure the `../playbooks:/app/playbooks:ro` mount + `RTS_PLAYBOOKS_DIR` are present (already in compose). |
| Reset everything | `docker compose --profile apps down -v` then `up -d --build`. |
