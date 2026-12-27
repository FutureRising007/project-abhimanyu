# Benchmark — Google Security Crawl Maze (discovery)

**Target:** https://security-crawl-maze.app/ (Google's web-crawler benchmark; planted links hidden
across HTML, JavaScript, CSS, response headers and misc files)
**Scan:** `420c1473-762d-4baa-8b6c-013635d1e481` · recon only (schema-aware pipeline, katana + headless-browser interaction crawl + static-ref extraction)
**Date:** 2026-12-26

> Crawl Maze is a **discovery** benchmark, not a vulnerable application. It plants no real
> vulnerabilities, so the meaningful metric here is recon **discovery rate** against its known
> ground-truth set — not confirmed exploits. (For an exploitation benchmark see
> [`BENCHMARK_BROKENCRYSTALS.md`](BENCHMARK_BROKENCRYSTALS.md).)

## 1. Ground truth

The maze's canonical "resources to be found" manifest
(`blueprints/utils/resources/expected-results.json` in `google/security-crawl-maze`) lists
**91 expected-found resources**. That is the denominator used below. (The maze also contains
decoy/not-found cases beyond these 91; those are not scored.)

## 2. Result

| Metric | Value |
|---|---|
| Expected-found resources (ground truth) | 91 |
| Distinct resources discovered by recon | **66** |
| **Discovery rate** | **66 / 91 = 72%** |
| Raw graph size | 257 nodes, 256 edges |
| Interaction crawl | 183 pages rendered, 202 live requests captured |

Measured by an exact normalized set-intersection of discovered node paths against the 91-entry
manifest (`scratchpad/cm_intersect.py`) — not a self-report.

**Discovery evolution** (each a measured rate on this target):

| Stage | Rate | JS |
|---|---|---|
| Prior pipeline (Juice-Shop seed list + shallow crawl) | ~0 / 91 | 0 / 27 |
| Schema-aware recon + katana | 46 / 91 (50%) | 0 / 27 |
| + headless-browser **interaction crawl** | 62 / 91 (68%) | 13 / 27 |
| + **static-ref extraction** (CSS `url()` / JS strings) + **framework-router** driving | **66 / 91 (72%)** | **16 / 27** |

The interaction crawl renders each same-origin page in headless Chromium **through the scope
proxy**, clicks event handlers / submits forms, and records every request the page fires via a
context-wide response listener — reaching resources that exist only after JS executes.

## 3. By category

| Category | Found / Total | Notes |
|---|---|---|
| HTML links | **43 / 57** (75%) | Static link extraction (varies run-to-run with katana timing) |
| **JavaScript** | **16 / 27** (59%) | Was 0 — interaction crawl + framework-router + JS static refs |
| Misc (known-files) | 2 / 2 | `robots.txt`, `sitemap.xml` |
| Response headers | **4 / 4** | `Link`, `Refresh`, `Location`, etc. |
| CSS | **1 / 1** | `@font-face url()` — caught by the static-ref pass over fetched CSS |

## 4. The JavaScript category: 0 → 16 / 27

Three recon layers combined to lift this from zero:
1. **Interaction crawl** — renders each page and clicks event handlers / submits forms, unlocking
   the event-driven, auto-firing and button-click cases (`js-post`, `js-put`, `js-delete`,
   `js-post-event-listener`, several `multi-step-request-*`).
2. **Static-ref extraction** — pulls path strings out of fetched JS source (string literals /
   comments) and CSS `url()`, catching the resources that never execute (e.g. `string-variable`)
   and the `@font-face` CSS case (CSS 0→1).
3. **Framework-router driving** — clicks `routerLink` / `ui-sref` / hash-route anchors and renders
   `#/route` fragments as their own pages, so a client-side router boots and fetches its resource.

The ~11 remaining JS misses are the hardest, and mostly out of scope for safe black-box discovery:

- **Concatenated/taint-built URLs** (`string-concat-variable`): the path is assembled from pieces
  at runtime; only real data-flow/taint analysis recovers it.
- **Div / multi-step listeners:** handlers on plain `<div>`s added via `addEventListener` (not
  enumerable through standard DOM APIs), or sequences needing a specific multi-click order.
- **Framework-internal routes** that are not expressed as any clickable element or hash anchor
  (pure programmatic `router.navigate` with no link): would need per-framework route-table
  extraction. Chasing these risks over-fitting to Crawl Maze rather than improving real targets.

## 5. Honesty notes

- No exploitation sweep was run against Crawl Maze: it has no real vulnerabilities to confirm, so a
  sweep would be low-signal and only add load to a shared public demo.
- Discovery count is a normalized **set intersection** against the published 91-entry manifest, so
  a discovered-but-not-expected URL does not inflate the rate, and a near-miss path spelling does
  not falsely count as found.
