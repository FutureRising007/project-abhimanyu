// Pure acoustic mapping and gating rules for the Abhimanyu sound engine.
// Kept DOM-free so it can be tested directly under `node --test`.

export type SoundKind = "probe" | "stir" | "fuse" | "break" | "pot" | "select" | "ring" | "strike" | "replay";

// D Bhairav / Phrygian-dominant leaning scale across ~2 octaves:
// tense, obsidian, and rooted in the Abhimanyu / Chakravyuha theme.
export const WEB_SCALE_HZ = [
  146.83, // D3
  155.56, // Eb3
  185.0,  // F#3
  220.0,  // A3
  233.08, // Bb3
  293.66, // D4
  311.13, // Eb4
  369.99, // F#4
  440.0,  // A4
  466.16, // Bb4
  587.33, // D5
] as const;

// Ascending metallic spear-ring pitches for the 6 outer Chakravyuha rings.
export const RING_SCALE_HZ = [
  293.66, // D4
  311.13, // Eb4
  369.99, // F#4
  440.0,  // A4
  466.16, // Bb4
  587.33, // D5
] as const;

export const COOLDOWNS_MS: Record<SoundKind, number> = {
  probe: 130,
  stir: 280,
  fuse: 220,
  break: 95,
  pot: 120,
  select: 110,
  ring: 80,
  strike: 400,
  replay: 350,
};

const clamp = (v: number, lo: number, hi: number) => Math.max(lo, Math.min(hi, v));

/** Maps a radial thread index to a dark harmonic pitch with slight organic spread. */
export function threadFreq(index: number, count: number): number {
  const safeCount = Math.max(1, count);
  const safeIdx = ((Math.round(index) % safeCount) + safeCount) % safeCount;
  const pos = safeCount === 1 ? 0 : safeIdx / (safeCount - 1);
  // Fold around the scale so adjacent squads step cleanly instead of jumping an octave.
  const scaled = Math.round(pos * (WEB_SCALE_HZ.length - 1));
  const base = WEB_SCALE_HZ[clamp(scaled, 0, WEB_SCALE_HZ.length - 1)];
  // Tiny deterministic per-thread detune (±0.9%) so tension feels like real silk.
  const spread = (((safeIdx * 7) % 11) - 5) * 0.0018;
  return base * (1 + spread);
}

/** Pitch for piercing one of the outer Chakravyuha rings (0 = outermost). */
export function ringFreq(ringIndex: number): number {
  return RING_SCALE_HZ[clamp(Math.round(ringIndex), 0, RING_SCALE_HZ.length - 1)];
}

/** Stereo pan derived from a thread's angle relative to the camera yaw. */
export function panForAngle(threadAngle: number, cameraYaw = 0): number {
  return clamp(Math.sin(threadAngle - cameraYaw) * 0.68, -0.68, 0.68);
}

/** Cooldown gate so event bursts never clip or machine-gun. */
export function canFire(lastMs: number, nowMs: number, cooldownMs: number): boolean {
  return lastMs <= 0 || nowMs - lastMs >= cooldownMs;
}

/** Storage preference parser: defaults ON unless explicitly disabled. */
export function parseSoundPref(raw: string | null | undefined): boolean {
  if (raw == null || raw === "") return true;
  const low = raw.trim().toLowerCase();
  return low !== "off" && low !== "0" && low !== "false";
}

/** Deterministic PRNG for procedural impulse responses (keeps timbre consistent). */
export function impulseSample(index: number, length: number, seed: number): number {
  const t = length <= 1 ? 1 : index / (length - 1);
  const env = Math.pow(1 - t, 2.75);
  // Fast deterministic hash in [-1, 1]
  let x = (index + 1) * 374761393 + seed * 668265263;
  x = (x ^ (x >> 13)) * 1274126177;
  x = x ^ (x >> 16);
  const noise = ((x >>> 0) / 0xffffffff) * 2 - 1;
  return noise * env;
}
