// The Chakravyuha: seven turning rings of spears around a target. One attacker breaks through
// them from the outside in. Everything here is a pure function of time, so it can be tested.
export const RING_COUNT = 7;
export const STEP_MS = 270; // time per ring
export const STRIKE_MS = 240; // from the last hold to the center
export const REVEAL_MS = 700; // the formation flies apart and the page appears
export const HOLD_AT = (RING_COUNT - 1) * STEP_MS; // the attacker waits here for the data

const DIVE_FROM = 0.45; // share of a step spent running along the ring before cutting in
const TURN = 0.0042; // attacker's sweep, radians per ms
const START_ANGLE = 2.5;

/** Radius of a ring, 0 is the outermost. The formation has radius 1. */
export const ringRadius = (k: number) => 1 - k * 0.125;
/** The gap just inside ring k. Lane -1 is outside the formation. */
export const laneRadius = (k: number) => (k < 0 ? 1.3 : ringRadius(k) - 0.0625);
/** When the attacker crosses ring k on the way in. */
export const breachTime = (k: number) => (k + (1 + DIVE_FROM) / 2) * STEP_MS;

const smooth = (u: number) => u * u * (3 - 2 * u);

function march(t: number) {
  const steps = Math.min(RING_COUNT - 1, t / STEP_MS);
  const k = Math.min(RING_COUNT - 2, Math.floor(steps));
  const dive = smooth(Math.max(0, (steps - k - DIVE_FROM) / (1 - DIVE_FROM)));
  return laneRadius(k - 1) + (laneRadius(k) - laneRadius(k - 1)) * dive;
}

/** Where the attacker is. After `strike` it goes straight for the center. */
export function heroAt(t: number, strike: number): { angle: number; r: number } {
  const angle = START_ANGLE + TURN * Math.min(t, strike);
  if (t <= strike) return { angle, r: march(t) };
  const u = Math.min(1, (t - strike) / STRIKE_MS);
  return { angle, r: march(strike) * (1 - u * u) };
}

/** How many rings are broken. */
export function breachedAt(t: number, strike: number): number {
  if (t >= strike + STRIKE_MS) return RING_COUNT;
  let n = 0;
  while (n < RING_COUNT - 1 && breachTime(n) <= Math.min(t, strike)) n++;
  return n;
}

/** The strike waits for the data. A skip cuts the show short but never the data. */
export function strikeTime(readyAt: number | null, skippedAt: number | null): number {
  if (readyAt === null) return Infinity;
  return Math.max(readyAt, skippedAt ?? HOLD_AT);
}
