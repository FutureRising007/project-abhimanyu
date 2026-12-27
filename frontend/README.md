# Abhimanyu console (`/frontend`)

Lean **Vite + React + TypeScript** SPA — no runtime backend required to render.
(Path B overrides the Phase-0 Next.js note: a static bundle deploys to any static
host, which serves the live-deploy requirement better than SSR.)

```bash
npm install
npm run dev        # http://localhost:3001   (3000 is the Juice Shop target)
npm run build      # -> dist/  (static, deploy anywhere)
npm run preview
npm test           # mapping, redaction and web physics (Node 22.18+, no test packages)
```

## Pages

| Address | Opens |
|---|---|
| `/` | Landing page: the web tears as the visitor scrolls, using the bundled demo scan |
| `/?start` | **Start a scan**: enter a target + confirm authorization, then watch the live run (live builds only) |
| `/?demo` | Console with the bundled demo scan |
| `/?scan=<id>` | Console with that scan (used to open/share an existing run) |

The landing page lives in `src/landing/`. `story.ts` holds the scroll stages and the address rule (tested),
`backdrop.ts` draws the web. In builds with `VITE_CP_BASE`, the landing CTA is **Start a scan** (`?start`),
which renders `src/components/StartScan.tsx` → `POST /scans`. See [`../docs/SCAN_FLOW.md`](../docs/SCAN_FLOW.md).

For the hackathon demo, open `/?demo` for the bundled fixture or `/?scan=<id>` for a saved report. When the API creates a scan record without queuing recon, the console confirms that outcome and links to the record.
The old "paste a Scan ID" box has been removed; a `?scan=<id>` deep link still opens an existing scan.

## Loading animation

`src/loading/` draws the Chakravyuha, seven turning rings of spears that Abhimanyu breaks one by one. It covers the
first landing visit in a tab and every scan that opens.

- The attacker holds at the last ring until the report has arrived. It never shows progress the backend has not made.
- A click, key press or scroll cuts the show short once the data is there.
- With reduced motion, the page appears as soon as it is ready.
- `formation.ts` holds the timing (tested), `drawFormation.ts` the drawing, `Mark.tsx` the logo and small busy mark.

The product name and tagline live in `src/brand.ts`, plus the page title in `index.html`.

## The console

One 3D spider web surrounds the target. Every attack module is a thread, grouped by squad.

- **Confirmed finding:** the thread burns from the target to the rim, then tears the web.
- **Potential finding:** the thread glows as a gold dashed line and the web stays whole.
- **Held, error, budget stop:** the thread stays intact. The squad label and the list view name the status.
- **Not run:** the thread is dimmer.
- **Proof panel:** the kill-chain stops (route, source), the recorded request and response, and the
  non-LLM oracle verdict. It shows **recorded proof**, never a live re-execution.
- **Replay findings:** plays the recorded findings again in the order they were found.
- **List view:** every module, finding and recent event as plain text, for keyboards, screen readers and slow devices.

Drag or use the arrow keys to orbit. Scroll or use `+` and `-` to zoom. With reduced motion set in the
operating system, the web shows results without animation.

### How live events move the web

- A `probe`, `thought` or `status` event shakes the thread of its playbook and draws that squad's agents to it.
- Probe events carry no playbook id. The console uses the last playbook the squad named, or its only running
  module. If several modules run in one squad, the whole squad stirs instead of guessing.
- A thread only breaks when `/report` contains the finding, so the web never shows more than the backend recorded.
- The paths the small lights take while idle are decoration, not telemetry.

### Code map

| File | Job |
|---|---|
| `src/web/model.ts` | Report and events to threads, squads and kill-chain stops (pure, tested) |
| `src/web/sim.ts` | Web physics, burning, tearing, agents (tested) |
| `src/web/camera.ts`, `draw.ts`, `labels.ts` | View, canvas drawing, HTML labels |
| `src/web/engine.ts` | Frame loop, live updates, replay, input |
| `src/telemetry.ts` | Event text with credentials redacted (tested) |
| `src/components/` | Stage, header, proof panel, list view |

No 3D library is used: the projection and physics are plain TypeScript on a 2D canvas. Fonts are bundled, so the
console makes no third-party requests.

## Data

Renders the control-plane `GET /scans/{id}/report` model (see
`control-plane/internal/synth`). Types mirror it in `src/types.ts`.

- **Demo mode (explicitly labelled `DEMO`):** renders `src/demo.ts`, a bundled fixture,
  at `?demo`, and for any `?scan=` when `VITE_CP_BASE` is unset. Zero backend — safe for static
  deployment, never shown as `LIVE`.
- **Live mode:** set `VITE_CP_BASE`, then **Start a scan** at `?start` (or open `?scan=<id>`
  with a non-empty scan id). The app fetches `/report` (+ `/graph` for node labels) and
  subscribes to `/ws/scan/<id>`.
  - `VITE_CP_BASE=http://localhost:8080` for direct local control-plane access.
  - `VITE_CP_BASE=/api` (compose default) uses the built-in nginx `/api/` reverse proxy
    (`nginx.conf`), so both HTTP and WebSocket traffic share the frontend origin
    (works unchanged behind a Cloudflare Tunnel or Caddy domain with HTTPS → `wss://`).

> Discovery & proof only — no "fix / patch / remediate" UI anywhere.
