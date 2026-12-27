import test from "node:test";
import assert from "node:assert/strict";
import { RINGS, TRACE_LENGTH, WebSim } from "./sim.ts";
import type { WebModel } from "./model.ts";

const web = (...statuses: string[]): WebModel => ({
  squads: statuses.length ? [{ id: "Identity", label: "Identity", from: 0, count: statuses.length }] : [],
  threads: statuses.map((status, i) => ({ id: `t${i}`, squad: "Identity", status: status as any, findings: [] })),
});
const run = (sim: WebSim, steps: number) => { for (let i = 0; i < steps; i++) sim.step(); };
const cuts = (sim: WebSim) => sim.ring.filter((r) => r === 0).length;

test("a confirmed thread burns, then tears the web and reports it once", () => {
  const sim = new WebSim(web("not_fired", "confirmed", "not_fired"), true);
  const broke: number[] = [];
  sim.onBreak = (i) => broke.push(i);
  sim.ignite(1);
  assert.equal(cuts(sim), 0);
  run(sim, 80);
  assert.deepEqual(broke, [1]);
  assert.equal(sim.broken(), 1);
  assert.ok(cuts(sim) > 0);
});

test("a potential thread marks but never tears the web", () => {
  const sim = new WebSim(web("potential", "not_fired"), true);
  sim.ignite(0);
  run(sim, 80);
  assert.equal(sim.heat[0], 1);
  assert.equal(sim.broken(), 0);
  assert.equal(cuts(sim), 0);
});

test("a thread without a finding cannot be lit", () => {
  const sim = new WebSim(web("ran_failed", "running"), true);
  sim.ignite(0);
  run(sim, 60);
  assert.deepEqual(sim.heat, [0, 0]);
});

test("concurrent activity pulses at different phases and fades when a check ends", () => {
  const sim = new WebSim(web("running", "running"), false);
  run(sim, 8);
  assert.notEqual(sim.pulse(0), sim.pulse(1));
  sim.model = web("ran_failed", "running");
  run(sim, 6);
  assert.ok(sim.pulse(0) > 0 && sim.activity[0] < 1);
  run(sim, 20);
  assert.equal(sim.pulse(0), 0);
  assert.ok(sim.pulse(1) > 0);
  assert.deepEqual(sim.heat, [0, 0]);
});

test("reduced motion gives running threads a steady highlight", () => {
  const sim = new WebSim(web("running"), true);
  sim.step();
  const glow = sim.pulse(0);
  run(sim, 29);
  assert.ok(glow > 0);
  assert.equal(sim.pulse(0), glow);
  sim.model = web("ran_failed");
  sim.step();
  assert.equal(sim.pulse(0), 0);
});

test("settling known results is silent and leaves a calm web", () => {
  const sim = new WebSim(web("confirmed", "confirmed", "not_fired"), true);
  sim.onBreak = () => assert.fail("no live break expected");
  sim.settle([0, 1]);
  assert.equal(sim.broken(), 2);
  assert.equal(sim.sparks.length, 0);
});

test("constant probing keeps positions finite and the trace bounded", () => {
  const sim = new WebSim(web(...Array(28).fill("confirmed")), true);
  sim.settle([...Array(28).keys()]);
  sim.recording = true;
  for (let i = 0; i < 900; i++) { sim.probe(i % 28, 9); sim.step(); }
  assert.ok(sim.nodes.every((n) => n.p.every((v) => Number.isFinite(v) && Math.abs(v) < 2000)));
  assert.equal(sim.trace.length, TRACE_LENGTH);
});

test("a scan without modules still has a web, and one module does not crash", () => {
  for (const m of [web(), web("confirmed")]) {
    const sim = new WebSim(m, false);
    sim.ignite(0);
    run(sim, 100);
    assert.equal(sim.nodes.length, sim.count * RINGS);
  }
});
