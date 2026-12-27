import test from "node:test";
import assert from "node:assert/strict";
import { buildWeb } from "../web/model.ts";
import { DEMO_REPORT } from "../demo.ts";
import { STAGES, brokenAt, routeFor, stageAt } from "./story.ts";

test("opens the landing page at the bare address", () => {
  for (const s of ["", "?", "?utm_source=x", "?scan="]) assert.equal(routeFor(s), "landing");
});
test("keeps every scan link on the console", () => {
  for (const s of ["?scan=abc", "?utm=1&scan=abc", "?demo", "?demo=1"]) assert.equal(routeFor(s), "console");
});
test("opens the console on the start route", () => {
  for (const s of ["?start", "?start=1", "?utm=1&start"]) assert.equal(routeFor(s), "console");
});
test("each stage keeps what earlier stages broke", () => {
  for (let i = 1; i < STAGES.length; i++)
    for (const id of brokenAt(i - 1)) assert.ok(brokenAt(i).includes(id), `${id} lost at stage ${i}`);
});
test("starts whole and ends showing every demo finding", () => {
  assert.deepEqual(brokenAt(0), []);
  assert.deepEqual([...brokenAt(STAGES.length - 1)].sort(), DEMO_REPORT.findings.map((f) => f.type).sort());
});
test("only names threads the demo web has", () => {
  const ids = buildWeb(DEMO_REPORT).threads.map((t) => t.id);
  for (const s of STAGES) for (const id of [...s.breaks, s.focus]) if (id) assert.ok(ids.includes(id));
});

test("a stage waits until its whole text is on screen", () => {
  const gone = { top: -600, bottom: -300 };
  assert.equal(stageAt([gone, { top: 700, bottom: 1000 }], 900), 0);
  assert.equal(stageAt([gone, { top: 500, bottom: 800 }], 900), 1);
});
test("a text taller than the screen starts its stage once its top is well in view", () => {
  assert.equal(stageAt([{ top: -900, bottom: -10 }, { top: 300, bottom: 1300 }], 900), 1);
});
test("the first stage is active before any text qualifies", () => {
  assert.equal(stageAt([{ top: 500, bottom: 1300 }], 900), 0);
});
