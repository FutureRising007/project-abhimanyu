import test from "node:test";
import assert from "node:assert/strict";
import { attribute, buildWeb, headline, replayOrder, runProgress, STATUS_LABELS, squadSummary, stopsFor, coreLabel } from "./model.ts";
import { DEMO_REPORT } from "../demo.ts";
import type { Finding, Report, ScoreRow } from "../types.ts";

const row = (playbook: string, squad: string, status: ScoreRow["status"]): ScoreRow => ({ playbook, squad, status });
const finding = (id: string, type: string, squad: string, confidence: Finding["confidence"] = "confirmed"): Finding =>
  ({ id, type, squad, confidence, scan_id: "s", location: { endpoint: "GET /x" }, evidence: {} });
const report = (rows: ScoreRow[], findings: Finding[] = []): Report => ({
  scan: { id: "s", target: "https://example.test" }, findings, chains: [],
  scoreboard: { rows, by_squad: {}, total: rows.length, confirmed: 0, potential: 0, not_fired: 0 },
  totals: { findings: findings.length, confirmed: 0, potential: 0, chains: 0 },
});

test("gives every scoreboard module one thread, grouped by squad", () => {
  const web = buildWeb(DEMO_REPORT);
  assert.equal(web.threads.length, 18);
  assert.equal(web.squads.length, 5);
  for (const s of web.squads) for (let i = s.from; i < s.from + s.count; i++) assert.equal(web.threads[i].squad, s.id);
});

test("adds a thread for a finding whose type has no scoreboard row", () => {
  const web = buildWeb(report([row("a", "Identity", "ran_failed")], [finding("1", "static-secret", "Recon")]));
  assert.equal(web.threads.find((t) => t.id === "static-secret")?.status, "confirmed");
});

test("keeps every finding of one type, oldest first, and lets confirmed win", () => {
  const web = buildWeb(report([row("a", "Exposure", "potential")], [finding("new", "a", "Exposure", "potential"), finding("old", "a", "Exposure")]));
  assert.deepEqual(web.threads[0].findings.map((f) => f.id), ["old", "new"]);
  assert.equal(web.threads[0].status, "confirmed");
});

test("returns an empty web for a scan with no modules", () => {
  assert.deepEqual(buildWeb(report([])), { squads: [], threads: [] });
});

test("counts reported modes and keeps current activity separate from an older finding", () => {
  const rows: ScoreRow[] = [
    { ...row("a", "Identity", "confirmed"), mode: "agent", in_flight: true },
    { ...row("b", "Identity", "running"), mode: "direct" },
    { ...row("c", "Identity", "ran_failed"), mode: "direct" },
    row("d", "Identity", "not_fired"),
  ];
  const active = buildWeb(report(rows, [finding("f", "a", "Identity")]));
  assert.deepEqual(runProgress(active.threads), {
    active: 2, modes: [
      { mode: "direct", total: 2, finished: 1 },
      { mode: "agent", total: 1, finished: 0 },
    ],
  });
  assert.equal(active.threads[0].status, "confirmed");
  rows[0].in_flight = false;
  assert.equal(runProgress(buildWeb(report(rows)).threads).active, 1);
});

test("does not infer missing surface from an unrun module", () => {
  assert.equal(STATUS_LABELS.not_fired, "Not run");
  assert.equal(STATUS_LABELS.no_surface, "No surface");
  assert.equal(squadSummary(buildWeb(report([row("a", "Identity", "no_surface")])).threads), "1 no surface");
});

test("keeps the run stop reason alongside recorded evidence", () => {
  const module = { ...row("a", "Recon", "budget_stopped"), termination: "tool_budget_exhausted" };
  const web = buildWeb(report([module], [finding("f", "a", "Recon")]));
  assert.equal(web.threads[0].status, "confirmed");
  assert.equal(web.threads[0].termination, "tool_budget_exhausted");
});

test("does not reorder or mutate the report", () => {
  const before = JSON.stringify(DEMO_REPORT);
  buildWeb(DEMO_REPORT);
  replayOrder(buildWeb(DEMO_REPORT));
  assert.equal(JSON.stringify(DEMO_REPORT), before);
});

test("reads chain stops between host and finding", () => {
  const stops = stopsFor(DEMO_REPORT, DEMO_REPORT.findings.find((f) => f.id === "f_sqli")!);
  assert.deepEqual(stops.map((s) => s.label), ["Route", "Source"]);
  assert.equal(stops[0].value, "POST /rest/user/login");
});

test("falls back to the finding location when no chain was assembled", () => {
  const f = { ...finding("1", "a", "Identity"), location: { file: "app.ts", line: 4 } };
  assert.deepEqual(stopsFor(report([], [f]), f), [{ label: "Source", value: "app.ts:4" }]);
});

test("attributes a probe to the playbook its squad last named", () => {
  const web = buildWeb(report([row("a", "Identity", "running"), row("b", "Identity", "not_fired")]));
  const named = attribute({}, { ts: "", actor: "agent:Identity", kind: "status", data: { phase: "llm_usage", playbook_id: "b" } }, web);
  const probe = attribute(named.active, { ts: "", actor: "agent:Identity", kind: "probe", data: { tool: "http" } }, web);
  assert.deepEqual([probe.signal?.squad, probe.signal?.thread], ["Identity", "b"]);
});

test("forgets the playbook when a run ends or a new one starts", () => {
  const web = buildWeb(report([row("a", "Identity", "not_fired")]));
  for (const data of [{ phase: "mode_resolved", playbook_id: "a" }, { phase: "run_finished", playbook_id: "a" }, { squad: "Identity", role: "exploit" }])
    assert.equal(attribute({ Identity: "a" }, { ts: "", actor: "agent:Identity", kind: "status", data }, web).active.Identity, undefined);
});

test("uses the only running module when no playbook was named", () => {
  const web = buildWeb(report([row("a", "Identity", "running"), row("b", "Identity", "not_fired")]));
  assert.equal(attribute({}, { ts: "", actor: "agent:Identity", kind: "probe", data: {} }, web).signal?.thread, "a");
});

test("does not guess a playbook when several run in one squad", () => {
  const web = buildWeb(report([row("a", "Identity", "running"), row("b", "Identity", "running")]));
  assert.equal(attribute({ Identity: "a" }, { ts: "", actor: "agent:Identity", kind: "probe", data: {} }, web).signal?.thread, undefined);
});

test("ignores events with missing data or an unknown actor", () => {
  const web = buildWeb(DEMO_REPORT);
  assert.equal(attribute({}, { ts: "", actor: "control-plane", kind: "status", data: null }, web).signal, undefined);
  assert.equal(attribute({}, { ts: "", actor: undefined as any, kind: "probe", data: undefined }, web).signal, undefined);
});

test("counts broken threads in the headline, not potential ones", () => {
  assert.equal(headline(4), "Four threads broke");
  assert.equal(headline(1), "One thread broke");
  assert.equal(headline(0), "No thread has broken");
  assert.equal(headline(14), "14 threads broke");
});

test("summarises a squad by its strongest result", () => {
  const web = buildWeb(DEMO_REPORT);
  const say = (id: string) => squadSummary(web.threads.filter((t) => t.squad === id));
  assert.equal(say("WebExploit"), "2 of 4 broke");
  assert.equal(say("SupplyChain"), "1 of 3 potential");
  assert.equal(say("AIGauntlet"), "4 not run");
  assert.equal(squadSummary(buildWeb(report([row("a", "Identity", "ran_failed"), row("b", "Identity", "run_error")])).threads), "1 held, 1 error");
});

test("shortens a target URL to its host", () => {
  assert.equal(coreLabel("http://localhost:3000/a?b"), "localhost:3000");
  assert.equal(coreLabel("not a url"), "not a url");
});
