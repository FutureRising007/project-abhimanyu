import test from "node:test";
import assert from "node:assert/strict";
import { HOLD_AT, RING_COUNT, STRIKE_MS, breachedAt, heroAt, laneRadius, strikeTime } from "./formation.ts";

test("breaks one ring at a time from the outside in", () => {
  assert.equal(breachedAt(0, Infinity), 0);
  let last = 0;
  for (let t = 0; t <= HOLD_AT; t += 10) {
    const n = breachedAt(t, Infinity);
    assert.ok(n === last || n === last + 1);
    last = n;
  }
  assert.equal(last, RING_COUNT - 1);
});
test("holds outside the last ring for as long as the data takes", () => {
  for (const t of [HOLD_AT, HOLD_AT + 500, 60_000]) {
    assert.equal(breachedAt(t, Infinity), RING_COUNT - 1);
    assert.equal(heroAt(t, Infinity).r, laneRadius(RING_COUNT - 2));
  }
});
test("strikes at once when late data arrives, and not before the rings are down", () => {
  assert.equal(strikeTime(9000, null), 9000);
  assert.equal(strikeTime(20, null), HOLD_AT);
});
test("never strikes without data, even when skipped", () => {
  assert.equal(strikeTime(null, 100), Infinity);
  assert.equal(strikeTime(null, null), Infinity);
});
test("a skip strikes right away once the data is there", () => {
  assert.equal(strikeTime(50, 300), 300);
  assert.equal(strikeTime(700, 300), 700);
});
test("the strike runs without a jump to the center", () => {
  const strike = 640;
  assert.ok(Math.abs(heroAt(strike, strike).r - heroAt(strike, Infinity).r) < 1e-9);
  assert.equal(heroAt(strike + STRIKE_MS, strike).r, 0);
  assert.equal(breachedAt(strike + STRIKE_MS, strike), RING_COUNT);
});
