// Draws the Chakravyuha on a 2D canvas, seen from above at an angle.
import { HOLD_AT, REVEAL_MS, RING_COUNT, STRIKE_MS, breachTime, breachedAt, heroAt, ringRadius } from "./formation";

const TAU = Math.PI * 2;
const TILT = 0.6;
const DEPTH = 0.26; // how much nearer things grow
const RISE_MS = 260; // a ring's spears going up
const FALL_MS = 420; // spears dropping after a breach
const GAP = 0.62; // half width of the hole torn in a ring, radians
const TRAIL = 26;
const HOT = "255,107,69";
const BONE = "255,244,234";

const clamp = (v: number) => Math.max(0, Math.min(1, v));
const wrap = (a: number) => Math.abs(((((a + Math.PI) % TAU) + TAU) % TAU) - Math.PI);

export interface Stage { g: CanvasRenderingContext2D; width: number; height: number }

export function drawFormation({ g, width, height }: Stage, t: number, strike: number) {
  const size = Math.min(width * 0.43, height * 0.36);
  const hit = strike + STRIKE_MS;
  const blast = clamp((t - hit) / REVEAL_MS);
  const out = 1 - (1 - blast) ** 3;
  const shake = t > hit ? (1 - blast) ** 4 * 12 : 0;
  const cx = width / 2 + (Math.random() - 0.5) * shake;
  const cy = height * 0.42 + (Math.random() - 0.5) * shake;
  const at = (angle: number, r: number, up = 0): [number, number, number] => {
    const z = Math.sin(angle) * r;
    const p = 1 / (1 - DEPTH * z);
    return [cx + Math.cos(angle) * r * size * p, cy + (z * TILT - up) * size * p, p];
  };

  g.globalCompositeOperation = "source-over";
  g.globalAlpha = 1;
  const back = g.createRadialGradient(cx, cy, 0, cx, cy, Math.hypot(width, height) * 0.6);
  back.addColorStop(0, "#3d1d31");
  back.addColorStop(0.45, "#26131f");
  back.addColorStop(1, "#140a13");
  g.fillStyle = back;
  g.fillRect(0, 0, width, height);

  const broken = breachedAt(t, strike);
  for (let k = 0; k < RING_COUNT; k++) ring(k);
  core();
  g.globalCompositeOperation = "lighter";
  for (let k = 0; k < Math.min(broken, RING_COUNT - 1); k++) burst(k);
  if (t < hit) hero();
  else shock();
  if (blast > 0) open();
  g.globalAlpha = 1;
  g.globalCompositeOperation = "source-over";

  function ring(k: number) {
    const r = ringRadius(k) * (1 + out * (1.4 - k * 0.1));
    const count = Math.round(12 + ringRadius(k) * 36);
    const turn = (k % 2 ? -1 : 1) * t * (0.00022 + k * 0.00006);
    const fall = k < broken ? clamp((t - Math.min(breachTime(k), strike)) / FALL_MS) : 0;
    const hole = heroAt(Math.min(breachTime(k), strike), strike).angle;
    const rise = clamp((t + 160 - k * 45) / RISE_MS);
    const fade = 1 - blast;
    if (rise === 0 || fade === 0) return;
    const spears = new Path2D();
    const down = new Path2D();
    const shields = new Path2D();
    const tips = new Path2D();
    const tall = 0.15 * rise;
    for (let i = 0; i < count; i++) {
      const a = (i / count) * TAU + turn;
      const torn = fall * clamp(1.5 - wrap(a - hole) / GAP);
      const lean = torn * 0.16;
      const foot = at(a, r + torn * 0.03);
      const tip = at(a + lean, r + torn * 0.07, tall * (1 - torn * 0.85));
      const path = torn > 0.3 ? down : spears;
      path.moveTo(foot[0], foot[1]);
      path.lineTo(tip[0], tip[1]);
      if (torn > 0.3) continue;
      const blade = size * 0.0085 * tip[2];
      tips.moveTo(tip[0], tip[1] - blade * 3.4);
      tips.lineTo(tip[0] + blade, tip[1]);
      tips.lineTo(tip[0], tip[1] + blade);
      tips.lineTo(tip[0] - blade, tip[1]);
      tips.closePath();
      const half = (TAU / count) * 0.3;
      const [s, m, e] = [at(a - half, r, tall * 0.34), at(a, r * 1.012, tall * 0.3), at(a + half, r, tall * 0.34)];
      shields.moveTo(s[0], s[1]);
      shields.quadraticCurveTo(m[0], m[1], e[0], e[1]);
    }
    const bright = 0.4 + 0.45 * (k / (RING_COUNT - 1));
    const heat = k < broken ? `rgba(${HOT},` : `rgba(${BONE},`;
    g.lineCap = "round";
    g.globalAlpha = fade * rise;
    g.lineWidth = Math.max(1, size * 0.0045);
    g.strokeStyle = `${heat}${bright * 0.75})`;
    g.stroke(spears);
    g.lineWidth = Math.max(2, size * 0.0115);
    g.strokeStyle = `${heat}${bright})`;
    g.stroke(shields);
    g.fillStyle = `rgba(${BONE},${bright + 0.1})`;
    g.fill(tips);
    g.lineWidth = 1.4;
    g.strokeStyle = `rgba(${HOT},${0.85 - fall * 0.5})`;
    g.stroke(down);
  }

  /** The hot ripple where a ring has just been cut. */
  function burst(k: number) {
    const age = clamp((t - breachTime(k)) / 380);
    if (age === 1 || breachTime(k) > strike) return;
    const [x, y, p] = at(heroAt(breachTime(k), strike).angle, ringRadius(k), 0.03);
    glow(x, y, size * 0.2 * p * (0.5 + age), HOT, (1 - age) * 0.9);
    g.strokeStyle = `rgba(${BONE},${(1 - age) ** 2})`;
    g.lineWidth = 1.6;
    g.beginPath();
    for (let i = 0; i < 9; i++) {
      const a = i * 2.4 + k;
      const near = size * (0.03 + age * 0.12);
      const far = near + size * 0.07 * (1 - age);
      g.moveTo(x + Math.cos(a) * near, y + Math.sin(a) * near * 0.8);
      g.lineTo(x + Math.cos(a) * far, y + Math.sin(a) * far * 0.8);
    }
    g.stroke();
  }

  function core() {
    if (t >= hit) return;
    const [x, y] = at(0, 0, 0.03);
    const r = size * 0.07;
    glow(x, y, r * 4, HOT, 0.25 + 0.3 * Math.min(1, t / HOLD_AT));
    const fill = g.createRadialGradient(x - r * 0.35, y - r * 0.4, r * 0.1, x, y, r);
    fill.addColorStop(0, "#fff");
    fill.addColorStop(1, "#dcc6b8");
    g.globalAlpha = clamp(t / RISE_MS);
    g.fillStyle = fill;
    g.beginPath();
    g.arc(x, y, r, 0, TAU);
    g.fill();
  }

  function hero() {
    const points = Array.from({ length: TRAIL }, (_, i) => {
      const { angle, r } = heroAt(Math.max(0, t - i * 9), strike);
      return at(angle, r, 0.05);
    });
    g.lineCap = "round";
    g.globalAlpha = 1;
    for (let i = TRAIL - 1; i > 0; i--) {
      const left = 1 - i / TRAIL;
      g.strokeStyle = `rgba(${HOT},${left * 0.7})`;
      g.lineWidth = size * 0.046 * left * points[i][2];
      g.beginPath();
      g.moveTo(points[i][0], points[i][1]);
      g.lineTo(points[i - 1][0], points[i - 1][1]);
      g.stroke();
    }
    const [x, y, p] = points[0];
    const angle = Math.atan2(y - points[2][1], x - points[2][0]);
    const s = size * 0.08 * p;
    glow(x, y, s * 3.4, HOT, 0.95);
    g.save();
    g.translate(x, y);
    g.rotate(angle);
    g.globalCompositeOperation = "source-over";
    // An arrow: a long blade, a shaft and fletching.
    const metal = g.createLinearGradient(s * 1.7, 0, -s * 1.9, 0);
    metal.addColorStop(0, "#fff");
    metal.addColorStop(0.5, "#ffd9c4");
    metal.addColorStop(1, "#ff6b45");
    g.fillStyle = g.strokeStyle = metal;
    g.beginPath();
    g.moveTo(s * 1.7, 0);
    g.lineTo(s * 0.1, s * 0.38);
    g.lineTo(s * 0.35, 0);
    g.lineTo(s * 0.1, -s * 0.38);
    g.fill();
    g.lineWidth = s * 0.13;
    g.beginPath();
    g.moveTo(s * 0.4, 0);
    g.lineTo(-s * 1.9, 0);
    for (const back of [1.25, 1.5, 1.75]) {
      g.moveTo(-s * (back + 0.3), s * 0.3);
      g.lineTo(-s * back, 0);
      g.lineTo(-s * (back + 0.3), -s * 0.3);
    }
    g.stroke();
    g.restore();
    g.globalCompositeOperation = "lighter";
  }

  function shock() {
    const [x, y] = at(0, 0);
    glow(x, y, size * (0.8 + out * 1.6), HOT, (1 - blast) ** 2);
    glow(x, y, size * 0.7, BONE, (1 - blast) ** 5);
    g.globalAlpha = 1;
    g.strokeStyle = `rgba(${HOT},${(1 - blast) ** 1.5})`;
    g.lineWidth = 7 * (1 - blast) + 1;
    g.beginPath();
    g.ellipse(x, y, size * (0.1 + out * 2.1), size * (0.1 + out * 2.1) * TILT, 0, 0, TAU);
    g.stroke();
  }

  /** Cuts a growing hole so the page behind appears from the point of impact. */
  function open() {
    const [x, y] = at(0, 0);
    const reach = Math.hypot(width, height) * 1.05 * blast ** 1.7;
    const hole = g.createRadialGradient(x, y, reach * 0.62, x, y, Math.max(1, reach));
    hole.addColorStop(0, "#000");
    hole.addColorStop(1, "transparent");
    g.globalAlpha = 1;
    g.globalCompositeOperation = "destination-out";
    g.fillStyle = hole;
    g.fillRect(0, 0, width, height);
  }

  function glow(x: number, y: number, r: number, rgb: string, alpha: number) {
    if (alpha <= 0) return;
    const light = g.createRadialGradient(x, y, 0, x, y, r);
    light.addColorStop(0, `rgba(${rgb},${alpha})`);
    light.addColorStop(0.35, `rgba(${rgb},${alpha * 0.32})`);
    light.addColorStop(1, `rgba(${rgb},0)`);
    g.globalAlpha = 1;
    g.fillStyle = light;
    g.fillRect(x - r, y - r, r * 2, r * 2);
  }
}
