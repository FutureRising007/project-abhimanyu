# `/shared` — the integration seam

Language-neutral JSON contracts imported by **both** the Go services and the Python
services. Changing a schema here is a cross-cutting change: update the Go structs
(`control-plane/internal/contracts`) and the Python models (`agents/src/contracts`)
in the same PR so neither side drifts.

| File | Contract | Flow |
|---|---|---|
| `finding.schema.json` | **Finding** — the report unit / Postgres `findings` row | agents/scanner → Postgres → frontend |
| `job.schema.json` | **Job** — a unit of work | Go control-plane → `tasks:<squad>` → Python agent |
| `event.schema.json` | **Event** — live telemetry | everyone → `events:scan:{id}` → Go → UI |
| `constants.json` | Canonical names (streams, squads, oracle ids) | both |

## Ground rules baked into these contracts

- **Discovery & proof only.** There is no `fix`, `patch`, or `remediation` field anywhere,
  and none may be added. A finding is reported, never repaired.
- **Confidence, never discard.** `confidence` is `confirmed` (a non-LLM oracle verified it
  live) or `potential` (located + evidenced, not yet exploited). `potential` is a complete,
  actionable finding — not a lesser tier.
- Schemas are JSON Schema **draft 2020-12**. Validate against them in CI and in each
  service's contract tests.
