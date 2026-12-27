// Draws the web on a 2D canvas. Glow uses pre-drawn sprites added as light, not blur filters,
// which keeps a frame cheap on machines without a strong GPU.
import type { Camera, Projected } from "./camera";
import type { Stop } from "./model";
import { TAU, mix, type Vec } from "./math";
import { CORE, RADIUS, RINGS, TRACE_LENGTH, onFunnel, type WebSim } from "./sim";

export interface Scene {
  sim: WebSim;
  cam: Camera;
  selected: number; // thread index, -1 for none
  stops: Stop[]; // of the selected finding
  stopCount: (thread: number) => number;
  target: string;
  width: number;
  height: number;
  wide: boolean;
  anchor: { x: number; y: number } | null; // where the proof panel receives its thread
  low: boolean; // reduced detail
  strip: boolean; // the tremor strip along the bottom
  replaying?: boolean;
}
type G = CanvasRenderingContext2D;

const LEVELS = 7;
const NEAR = 140; // anything closer than this to the camera is skipped
const HOT = "255,107,69";
const POT = "242,193,78";
const INK = "#21131f";
const BONE = "#fff4ea";
const FONT = '"Familjen Grotesk Variable", system-ui, sans-serif';

const FAR = Array.from({ length: 14 }, (_, i) => [0, 1, 2, 3].map((k) => onFunnel((i / 14) * TAU + 0.2, 300 + k * 170, -520 + k * k * 62)));
const CRACKS = Array.from({ length: 9 }, (_, i) => {
  const a = (i / 9) * TAU + 0.3;
  return [[1, a], [0.9, a + 0.07], [0.83, a - 0.05], [0.73, a + 0.03]];
});
const DUST = Array.from({ length: 110 }, (_, i) => ({
  x: (Math.random() - 0.5) * 1500, y: Math.random() * 760, z: (Math.random() - 0.5) * 1500,
  r: 1 + Math.random() * 2.2, rise: 4 + Math.random() * 9, hot: i % 5 === 0,
}));

function sprite(rgb: string): HTMLCanvasElement {
  const el = document.createElement("canvas");
  el.width = el.height = 96;
  const x = el.getContext("2d")!;
  const fade = x.createRadialGradient(48, 48, 0, 48, 48, 48);
  for (const [at, alpha] of [[0, 1], [0.12, 0.62], [0.3, 0.24], [0.6, 0.06], [1, 0]]) fade.addColorStop(at, `rgba(${rgb},${alpha})`);
  x.fillStyle = fade;
  x.fillRect(0, 0, 96, 96);
  return el;
}

/** Which ring a kill-chain stop sits on: spread evenly between target and finding. */
const stopRing = (index: number, total: number) => 1 + Math.round(((index + 1) * (RINGS - 2)) / (total + 1));

export class Renderer {
  private light = { hot: sprite(HOT), pot: sprite(POT), bone: sprite("255,236,220") };
  private readonly g: G;
  constructor(g: G) {
    this.g = g;
  }

  draw(s: Scene, now: number): Projected[] {
    const { g } = this;
    const { sim, cam } = s;
    g.globalCompositeOperation = "source-over";
    g.globalAlpha = 1;
    g.clearRect(0, 0, s.width, s.height);
    const core = cam.project(CORE);
    const at = sim.nodes.map((n) => cam.project(n.p));
    const tipDepth = (i: number) => at[i * RINGS + RINGS - 1][2];
    const burning = sim.heat.map((_, i) => i).filter((i) => sim.heat[i] > 0).sort((a, b) => tipDepth(b) - tipDepth(a));
    const time = sim.calm ? 0 : now / 1000;
    const pulse = sim.calm ? 0 : Math.sin(now / 620) * 0.5 + 0.5;
    const broken = sim.broken();

    this.background(s, core, broken, pulse);
    this.dust(s, time, false);
    this.threads(s, at, core, this.lightFrom(s, burning), time);
    this.agents(s);
    for (const i of burning) this.burningThread(s, i, at, core, now, pulse);
    this.target(s, core, broken);
    this.effects(s, at);
    this.dust(s, time, true);
    if (s.strip) this.tremor(s);
    return at;
  }

  private glow(q: Projected, r: number, img: HTMLCanvasElement, alpha: number) {
    if (q[2] < NEAR || alpha < 0.01) return;
    this.g.globalAlpha = Math.min(1, alpha);
    this.g.drawImage(img, q[0] - r, q[1] - r, r * 2, r * 2);
  }

  private ball(q: Projected, radius: number, inner: string, outer: string) {
    if (q[2] < NEAR) return;
    const { g } = this;
    const r = Math.min(radius, 64);
    const fill = g.createRadialGradient(q[0] - r * 0.35, q[1] - r * 0.4, r * 0.1, q[0], q[1], r);
    fill.addColorStop(0, inner);
    fill.addColorStop(1, outer);
    g.fillStyle = fill;
    g.beginPath();
    g.arc(q[0], q[1], r, 0, TAU);
    g.fill();
  }

  private segment(path: Path2D, a: Projected, b: Projected) {
    if (a[2] < 90 || b[2] < 90) return;
    path.moveTo(a[0], a[1]);
    path.lineTo(b[0], b[1]);
  }

  /** Light each burning thread throws on the threads around it. */
  private lightFrom(s: Scene, burning: number[]): Float32Array {
    const { count, heat } = s.sim;
    const lit = new Float32Array(count * RINGS);
    for (const i of burning)
      for (let d = -3; d <= 3; d++)
        for (let k = 0; k < RINGS; k++) {
          if (heat[i] * RINGS <= k) continue;
          const strength = (i === s.selected ? 1 : 0.6) * (s.sim.kind(i) === "pot" ? 0.35 : 1);
          lit[((i + d + count) % count) * RINGS + k] += (1 - Math.abs(d) / 4) ** 2 * strength;
        }
    return lit;
  }

  private background(s: Scene, core: Projected, broken: number, pulse: number) {
    const { g } = this;
    const path = new Path2D();
    const far = FAR.map((spoke) => spoke.map(s.cam.project));
    far.forEach((spoke, i) => {
      const next = far[(i + 1) % far.length];
      spoke.forEach((p, k) => {
        this.segment(path, p, next[k]);
        if (k) this.segment(path, spoke[k - 1], p);
      });
    });
    g.lineWidth = 1.2;
    g.strokeStyle = "rgba(207,196,210,.055)";
    g.stroke(path);
    g.globalCompositeOperation = "lighter";
    this.glow(core, Math.min(620, 430 * core[3]), this.light.bone, 0.16 + pulse * 0.03);
    this.glow(core, Math.min(760, 560 * core[3]), this.light.hot, 0.1 + Math.min(4, broken) * 0.075 + pulse * 0.03);
    g.globalAlpha = 1;
    g.globalCompositeOperation = "source-over";
  }

  private dust(s: Scene, time: number, near: boolean) {
    const { g } = this;
    g.globalCompositeOperation = "lighter";
    for (const p of s.low || !s.wide ? DUST.slice(0, 50) : DUST) {
      const q = s.cam.project([p.x + Math.sin(time * 0.3 + p.z) * 14, ((p.y + time * p.rise) % 760) - 430, p.z]);
      if (q[2] < s.cam.dist !== near) continue;
      const blur = Math.abs(q[2] - s.cam.dist) / s.cam.dist;
      this.glow(q, p.r * q[3] * (2.6 + blur * 16), p.hot ? this.light.hot : this.light.bone, 0.5 / (1 + blur * 7));
    }
    g.globalAlpha = 1;
    g.globalCompositeOperation = "source-over";
  }

  private threads(s: Scene, at: Projected[], core: Projected, lit: Float32Array, time: number) {
    const { g } = this;
    const { sim, cam } = s;
    const paths = () => Array.from({ length: LEVELS }, () => new Path2D());
    const silk = paths(); // modules that ran
    const depth = paths();
    const idle = paths(); // modules that never ran
    const errors = new Path2D();
    const warnings: Projected[] = [];
    const active: { path: Path2D; rim: Projected; alpha: number }[] = [];
    const torn = paths();
    const warm = [0, 1, 2, 3].map(() => new Path2D());
    const dew = new Path2D();
    const warmDew = new Path2D();
    const level = (a: Projected, b: Projected) => cam.fog((a[2] + b[2]) / 2, LEVELS);
    const warmth = (l: number) => (l < 0.06 ? null : warm[Math.min(3, Math.floor(l * 3.2))]);

    for (let i = 0; i < sim.count; i++) {
      const o = i * RINGS;
      const next = ((i + 1) % sim.count) * RINGS;
      const thread = sim.model.threads[i];
      const status = thread?.status ?? "not_fired";
      const failed = status === "run_error";
      const spoke = status === "not_fired" || status === "no_surface" ? idle : thread?.mode === "agent" ? depth : silk;
      const alpha = s.replaying ? 0 : sim.pulse(i);
      const current = alpha > 0 ? new Path2D() : null;
      const add = (a: Projected, b: Projected) => {
        this.segment(failed ? errors : spoke[level(a, b)], a, b);
        if (current) this.segment(current, a, b);
      };
      if (sim.heat[i] < 1) {
        add(core, at[o]);
        for (let k = 1; k < RINGS; k++) {
          const [a, b] = [at[o + k - 1], at[o + k]];
          add(a, b);
          const w = warmth((lit[o + k] + lit[o + k - 1]) / 2);
          if (w) this.segment(w, a, b);
        }
      }
      const rim = at[o + RINGS - 1];
      const anchor = cam.project(onFunnel(sim.angles[i], RADIUS + 58, 16));
      add(rim, anchor);
      if (current) active.push({ path: current, rim, alpha });
      if (failed && rim[2] > NEAR) warnings.push(rim);
      for (let k = 0; k < RINGS; k++) {
        const a = at[o + k];
        if (a[2] > NEAR && status !== "no_surface") {
          const drop = lit[o + k] > 0.25 ? warmDew : dew;
          const r = Math.min(5, 1.9 * a[3]);
          drop.moveTo(a[0] + r, a[1]);
          drop.arc(a[0], a[1], r, 0, TAU);
        }
        const b = at[next + k];
        if (!sim.ring[o + k] || a[2] < 90 || b[2] < 90) continue;
        const [p, q] = [sim.nodes[o + k].p, sim.nodes[next + k].p];
        const sag = cam.project([(p[0] + q[0]) * 0.45, (p[1] + q[1]) / 2 - 5, (p[2] + q[2]) * 0.45]);
        for (const path of [silk[cam.fog(sag[2], LEVELS)], warmth((lit[o + k] + lit[next + k]) / 2)]) {
          path?.moveTo(a[0], a[1]);
          path?.quadraticCurveTo(sag[0], sag[1], b[0], b[1]);
        }
      }
    }
    const ends = sim.strands.map(({ pts }) => {
      const on = pts.map((p) => cam.project(p.p));
      for (let j = 1; j < on.length; j++) this.segment(torn[level(on[j - 1], on[j])], on[j - 1], on[j]);
      return on[on.length - 1];
    });

    g.lineCap = "round";
    for (let l = LEVELS - 1; l >= 0; l--) {
      const near = 1 - l / (LEVELS - 1);
      g.lineWidth = 0.6 + near * 1.9;
      g.strokeStyle = `rgba(214,202,217,${0.1 + near * near * 0.72})`;
      g.stroke(silk[l]);
      g.strokeStyle = `rgba(214,202,217,${0.05 + near * near * 0.26})`;
      g.stroke(idle[l]);
      g.lineWidth += 0.5;
      g.strokeStyle = `rgba(255,244,234,${0.1 + near * near * 0.72})`;
      g.stroke(depth[l]);
      g.lineWidth = 0.9 + near * 1.9;
      g.strokeStyle = `rgba(${HOT},${0.25 + near * 0.7})`;
      g.stroke(torn[l]);
    }
    g.fillStyle = "rgba(235,224,236,.6)";
    g.fill(dew);
    g.setLineDash([5, 5]);
    g.lineWidth = 1.4;
    g.strokeStyle = "rgba(203,188,203,.7)";
    g.stroke(errors);
    g.setLineDash([]);
    g.fillStyle = `rgb(${POT})`;
    g.textAlign = "center";
    g.font = `bold 13px ${FONT}`;
    for (const tip of warnings) g.fillText("!", tip[0], tip[1] - 4);
    for (const { path, rim, alpha } of active) {
      g.globalAlpha = 1;
      g.lineWidth = 2;
      g.strokeStyle = `rgba(255,244,234,${alpha})`;
      g.stroke(path);
      this.glow(rim, Math.min(30, (14 + alpha * 5) * rim[3]), this.light.bone, alpha);
    }
    g.globalAlpha = 1;
    g.globalCompositeOperation = "lighter";
    warm.forEach((path, i) => {
      g.lineWidth = 5;
      g.strokeStyle = `rgba(${HOT},${0.05 + i * 0.05})`;
      g.stroke(path);
      g.lineWidth = 1.6;
      g.strokeStyle = `rgba(${HOT},${0.14 + i * 0.17})`;
      g.stroke(path);
    });
    g.fillStyle = "#ffb08e";
    g.fill(warmDew);
    if (!s.low) ends.forEach((q, i) => this.glow(q, 9 * q[3], this.light.hot, 0.45 + Math.sin(time * 3 + i) * 0.2));
    g.globalAlpha = 1;
  }

  private agents({ sim, cam }: Scene) {
    const { g } = this;
    for (const a of sim.agents) {
      const [from, to] = [sim.node(a.i, a.k).p, sim.node(a.i2, a.k2).p];
      const q = cam.project(mix(from, to, a.t));
      const hunting = a.goal >= 0;
      this.glow(q, (hunting ? 17 : 11) * q[3], this.light.bone, hunting ? 0.95 : 0.6);
      if (q[2] < NEAR) continue;
      g.globalAlpha = 1;
      g.fillStyle = "#fff";
      // An arrowhead pointing where the agent is going.
      const [p, e] = [cam.project(from), cam.project(to)];
      const turn = Math.atan2(e[1] - p[1], e[0] - p[0]);
      const [c, n, r] = [Math.cos(turn), Math.sin(turn), Math.min(9, (hunting ? 4.6 : 3.4) * q[3])];
      g.beginPath();
      g.moveTo(q[0] + c * r * 1.3, q[1] + n * r * 1.3);
      g.lineTo(q[0] - c * r - n * r * 0.7, q[1] - n * r + c * r * 0.7);
      g.lineTo(q[0] - c * r * 0.4, q[1] - n * r * 0.4);
      g.lineTo(q[0] - c * r + n * r * 0.7, q[1] - n * r - c * r * 0.7);
      g.fill();
    }
    g.globalAlpha = 1;
    g.globalCompositeOperation = "source-over";
  }

  private burningThread(s: Scene, i: number, at: Projected[], core: Projected, now: number, pulse: number) {
    const { g } = this;
    const { sim, cam } = s;
    const pot = sim.kind(i) === "pot";
    const on = i === s.selected;
    const done = sim.heat[i] === 1;
    const strong = on || !done;
    const rgb = pot ? POT : HOT;
    const pts = [core, ...at.slice(i * RINGS, i * RINGS + RINGS)];
    const reach = sim.heat[i] * RINGS;
    const pieces: [Projected, [number, number], number][] = [];
    for (let j = 0; j < Math.ceil(reach); j++) {
      const [a, b] = [pts[j], pts[j + 1]];
      if (a[2] < NEAR || b[2] < NEAR) continue;
      const u = Math.min(1, reach - j);
      pieces.push([a, [a[0] + (b[0] - a[0]) * u, a[1] + (b[1] - a[1]) * u], (a[3] + b[3]) / 2]);
    }
    const pass = (width: number, color: string, cap: CanvasLineCap, dashed = false) => {
      g.lineCap = cap;
      g.strokeStyle = color;
      for (const [a, b, scale] of pieces) {
        g.setLineDash(dashed ? [9 * scale, 8 * scale] : []);
        g.lineWidth = width * scale;
        g.beginPath();
        g.moveTo(a[0], a[1]);
        g.lineTo(b[0], b[1]);
        g.stroke();
      }
      g.setLineDash([]);
    };
    g.globalCompositeOperation = "lighter";
    pass(strong ? 34 : 18, `rgba(${rgb},${strong ? 0.075 : 0.05})`, "butt");
    pass(strong ? 16 : 9, `rgba(${rgb},${strong ? 0.17 : 0.1})`, "butt");
    g.globalCompositeOperation = "source-over";
    pass(strong ? 5 : 3.6, `rgba(${rgb},${strong ? 1 : 0.85})`, "round", pot);
    if (strong) pass(1.7, "rgba(255,238,224,.95)", "round", pot);
    const light = pot ? this.light.pot : this.light.hot;
    if (!done) {
      const q = cam.project(sim.fuse(i));
      g.globalCompositeOperation = "lighter";
      this.glow(q, 95 * q[3], light, 0.9);
      this.glow(q, 34 * q[3], this.light.bone, 1);
      g.globalAlpha = 1;
      g.globalCompositeOperation = "source-over";
      return;
    }
    this.chainStops(s, i, pts, rgb);
    const tip = pts[RINGS];
    g.globalCompositeOperation = "lighter";
    this.glow(tip, Math.min(210, (on ? 92 + pulse * 16 : 50) * tip[3]), light, on ? 0.8 : 0.5);
    if (on) {
      if (!sim.calm) this.packets(pts, now);
      if (s.anchor) this.leader(tip, s.anchor, rgb);
    }
    g.globalAlpha = 1;
    g.globalCompositeOperation = "source-over";
    this.ball(tip, (on ? 15 : 11) * tip[3], pot ? "#fff3cf" : "#ffe0d0", pot ? "#c08a1a" : "#d63f17");
  }

  private chainStops(s: Scene, i: number, pts: Projected[], rgb: string) {
    const { g } = this;
    const total = Math.min(4, s.stopCount(i));
    for (let n = 0; n < total; n++) {
      const q = pts[stopRing(n, total)];
      if (q[2] < NEAR) continue;
      g.beginPath();
      g.arc(q[0], q[1], 7 * q[3], 0, TAU);
      g.fillStyle = INK;
      g.fill();
      g.lineWidth = 3.4 * q[3];
      g.strokeStyle = `rgb(${rgb})`;
      g.stroke();
      if (i === s.selected && s.wide && s.stops[n]) this.text(s.stops[n].label, q[0] + 13 * q[3] + 3, q[1] - 14, 15);
    }
  }

  private text(value: string, x: number, y: number, size: number, align: CanvasTextAlign = "left") {
    const { g } = this;
    g.font = `600 ${size}px ${FONT}`;
    g.textAlign = align;
    g.textBaseline = "middle";
    g.lineJoin = "round";
    g.lineWidth = 5;
    g.strokeStyle = INK;
    g.strokeText(value, x, y);
    g.fillStyle = BONE;
    g.fillText(value, x, y);
  }

  private packets(pts: Projected[], now: number) {
    for (let m = 0; m < 4; m++) {
      const u = ((now / 1500 + m / 4) % 1) * RINGS;
      const j = Math.floor(u);
      const [a, b] = [pts[j], pts[j + 1]];
      if (a[2] < NEAR || b[2] < NEAR) continue;
      this.glow([a[0] + (b[0] - a[0]) * (u - j), a[1] + (b[1] - a[1]) * (u - j), a[2], a[3]], 17 * a[3], this.light.bone, 1);
    }
  }

  private leader(tip: Projected, to: { x: number; y: number }, rgb: string) {
    const { g } = this;
    g.globalAlpha = 1;
    for (const [width, alpha] of [[12, 0.1], [2, 1]]) {
      g.lineWidth = width;
      g.strokeStyle = `rgba(${rgb},${alpha})`;
      g.beginPath();
      g.moveTo(tip[0], tip[1]);
      g.bezierCurveTo(tip[0] + 90, tip[1] - 50, to.x - 130, to.y, to.x, to.y);
      g.stroke();
    }
  }

  private target(s: Scene, core: Projected, broken: number) {
    const { g } = this;
    const r = Math.min(64, 34 * core[3]);
    this.ball(core, r, "#ffffff", broken ? "#e0a48c" : "#d9c3b6");
    if (core[2] < NEAR) return;
    if (broken) {
      g.lineCap = "round";
      for (const [width, color] of [[4.5, `rgba(${HOT},.5)`], [1.6, "#c2330d"]] as [number, string][]) {
        g.lineWidth = width * Math.min(1.8, core[3]);
        g.strokeStyle = color;
        g.beginPath();
        for (const crack of CRACKS.slice(0, 1 + broken * 2))
          crack.forEach(([d, a], j) => g[j ? "lineTo" : "moveTo"](core[0] + Math.cos(a) * r * d, core[1] + Math.sin(a) * r * d));
        g.stroke();
      }
    }
    this.text(s.target, core[0], core[1] + r + 14, 15, "center");
  }

  private effects(s: Scene, at: Projected[]) {
    const { g } = this;
    const { sim, cam } = s;
    g.globalCompositeOperation = "lighter";
    g.lineCap = "round";
    for (const q of sim.sparks) {
      const [a, b] = [cam.project(q.o), cam.project(q.p)];
      if (a[2] < NEAR || b[2] < NEAR) continue;
      g.globalAlpha = q.life;
      g.lineWidth = 1.5 * b[3] * q.life + 0.3;
      g.strokeStyle = q.pot ? "#ffd97a" : q.life > 0.6 ? "#ffe9d8" : "#ff7d55";
      g.beginPath();
      g.moveTo(b[0] + (a[0] - b[0]) * 2.2, b[1] + (a[1] - b[1]) * 2.2);
      g.lineTo(b[0], b[1]);
      g.stroke();
    }
    if (!sim.calm) for (const w of sim.waves) for (const [size, alpha] of [[1, 1], [0.72, 0.45]]) this.shockRing(cam, w, size, alpha);
    if (sim.flash > 0.02 && !sim.calm) {
      const q = at[sim.flashAt * RINGS + RINGS - 1];
      this.glow(q, 560, sim.kind(sim.flashAt) === "pot" ? this.light.pot : this.light.hot, sim.flash);
      this.glow(q, 190, this.light.bone, sim.flash);
    }
    g.globalAlpha = 1;
    g.globalCompositeOperation = "source-over";
  }

  private shockRing(cam: Camera, w: { p: Vec; t: number; pot: boolean }, size: number, alpha: number) {
    const { g } = this;
    const u = w.t / 55;
    const radius = (1 - (1 - u) ** 2.4) * 430 * size;
    g.globalAlpha = (1 - u) ** 1.6 * alpha;
    g.lineWidth = 1 + 7 * (1 - u);
    g.strokeStyle = w.pot ? "#f2c14e" : "#ff8a62";
    g.beginPath();
    let down = false;
    for (let j = 0; j <= 48; j++) {
      const a = (j / 48) * TAU;
      const q = cam.project([w.p[0] + Math.cos(a) * radius, w.p[1], w.p[2] + Math.sin(a) * radius]);
      if (q[2] < NEAR) {
        down = false;
        continue;
      }
      g[down ? "lineTo" : "moveTo"](q[0], q[1]);
      down = true;
    }
    g.stroke();
  }

  /** The strip at the bottom: how hard the web shook, with each break marked. */
  private tremor(s: Scene) {
    const { g } = this;
    const { sim } = s;
    const margin = s.wide ? 32 : 16;
    const width = s.width - 2 * margin;
    const y = s.height - (s.wide ? 40 : 30);
    const x = (sample: number) => margin + (sample / TRACE_LENGTH) * width;
    g.lineWidth = 1.6;
    g.strokeStyle = "#5d405e";
    g.beginPath();
    g.moveTo(x(sim.trace.length), y);
    g.lineTo(margin + width, y);
    g.stroke();
    g.strokeStyle = `rgb(${HOT})`;
    g.beginPath();
    g.moveTo(margin, y);
    sim.trace.forEach((e, i) => g.lineTo(x(i), y + (i % 2 ? 1 : -1) * Math.min(s.wide ? 30 : 22, e * 8)));
    g.stroke();
    if (!s.wide) return;
    g.font = `14px ${FONT}`;
    g.textAlign = "left";
    g.textBaseline = "middle";
    g.fillStyle = "#cbbccb";
    let free = 0; // names that would run into the previous one are skipped
    for (const m of sim.marks) {
      const name = sim.model.threads[m.thread]?.id ?? "";
      const from = x(m.at - sim.traceStart) + 4;
      const to = from + g.measureText(name).width;
      if (from < free || to > margin + width) continue;
      g.fillText(name, from, s.height - 72);
      free = to + 10;
    }
  }
}
