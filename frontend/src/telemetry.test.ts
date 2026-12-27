import test from "node:test";
import assert from "node:assert/strict";
import { describeEvent } from "./telemetry.ts";
const say = (kind: string, data: unknown) => describeEvent({ ts: "", actor: "agent:Identity", kind, data });

test("redacts credential arguments in a probe", () => {
  const s = say("probe", { tool: "login", args: { user: "jim", password: "hunter2", api_key: "k123" } });
  assert.match(s, /user=jim/);
  assert.doesNotMatch(s, /hunter2|k123/);
});
test("redacts bearer tokens in an error", () => {
  assert.doesNotMatch(say("probe", { tool: "x", error: "401 Bearer abc.def.ghi" }), /abc\.def/);
});
test("shows why a run fell back to another mode", () => {
  assert.match(say("status", { phase: "mode_resolved", mode: "direct", requested_mode: "agent", fallback_reason: "no key" }), /agent to direct.*no key/);
});
test("copes with empty data", () => {
  assert.equal(say("status", null), "Identity");
  assert.equal(say("thought", "looking"), "Identity: looking");
});
test("explains when the agent never ran a probe", () => {
  assert.equal(say("status", { phase: "run_finished", termination: "no_probe" }),
    "Identity: Agent stopped before running a probe");
});
test("redacts credentials nested inside a request body", () => {
  const s = say("probe", { tool: "http", args: { body: { email: "a@b.c", password: "hunter2" } } });
  assert.match(s, /a@b\.c/);
  assert.doesNotMatch(s, /hunter2/);
});
