import test from "node:test";
import assert from "node:assert/strict";
import {
  COOLDOWNS_MS,
  RING_SCALE_HZ,
  WEB_SCALE_HZ,
  canFire,
  impulseSample,
  panForAngle,
  parseSoundPref,
  ringFreq,
  threadFreq,
} from "./profile.ts";

test("threadFreq stays within the dark scale with slight silk detune", () => {
  const min = WEB_SCALE_HZ[0] * 0.98;
  const max = WEB_SCALE_HZ[WEB_SCALE_HZ.length - 1] * 1.02;
  for (let i = 0; i < 50; i++) {
    const f = threadFreq(i, 50);
    assert.ok(f >= min && f <= max, `freq ${f} out of range`);
  }
  assert.ok(threadFreq(0, 1) > 0);
  assert.ok(threadFreq(-3, 18) > 0);
});

test("ringFreq ascends strictly across all 6 outer Chakravyuha rings", () => {
  for (let k = 1; k < RING_SCALE_HZ.length; k++) {
    assert.ok(ringFreq(k) > ringFreq(k - 1));
  }
  assert.equal(ringFreq(-1), RING_SCALE_HZ[0]);
  assert.equal(ringFreq(99), RING_SCALE_HZ[RING_SCALE_HZ.length - 1]);
});

test("panForAngle maps angles relative to camera yaw and clamps to soft stereo", () => {
  assert.equal(panForAngle(0, 0), 0);
  assert.ok(panForAngle(Math.PI / 2, 0) > 0.6);
  assert.ok(panForAngle(-Math.PI / 2, 0) < -0.6);
  assert.ok(Math.abs(panForAngle(Math.PI / 2, Math.PI / 2)) < 1e-9);
});

test("canFire enforces per-kind cooldown windows", () => {
  assert.equal(canFire(0, 50, COOLDOWNS_MS.probe), true);
  assert.equal(canFire(100, 150, COOLDOWNS_MS.probe), false);
  assert.equal(canFire(100, 100 + COOLDOWNS_MS.probe, COOLDOWNS_MS.probe), true);
});

test("parseSoundPref defaults on and respects explicit off values", () => {
  assert.equal(parseSoundPref(null), true);
  assert.equal(parseSoundPref(undefined), true);
  assert.equal(parseSoundPref(""), true);
  assert.equal(parseSoundPref("on"), true);
  for (const off of ["off", "OFF", "0", "false"]) assert.equal(parseSoundPref(off), false);
});

test("impulseSample decays toward zero at the tail of the chamber reverb", () => {
  const len = 1000;
  let head = 0;
  let tail = 0;
  for (let i = 0; i < 100; i++) head += Math.abs(impulseSample(i, len, 1));
  for (let i = 900; i < len; i++) tail += Math.abs(impulseSample(i, len, 1));
  assert.ok(tail < head * 0.05);
});
