export type Vec = [number, number, number];
export const TAU = Math.PI * 2;
export const clamp = (v: number, lo: number, hi: number) => Math.max(lo, Math.min(hi, v));
export const mix = (a: Vec, b: Vec, u: number): Vec => [a[0] + (b[0] - a[0]) * u, a[1] + (b[1] - a[1]) * u, a[2] + (b[2] - a[2]) * u];
/** The turn equal to `angle` that is closest to `to`, so the camera takes the short way round. */
export const nearestTurn = (to: number, angle: number) => angle + Math.round((to - angle) / TAU) * TAU;

/** Repeatable random numbers: the same scan always tears the same way. */
export function seeded(seed = 7): () => number {
  let s = seed;
  return () => (s = (s * 16807) % 2147483647) / 2147483647;
}
