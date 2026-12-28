// The physical web: a funnel of threads with the target at the bottom. Nodes pass movement to
// their neighbours, torn cross-threads hang as strands, and agents crawl along what is left.
import type { SquadArc, WebModel } from "./model";
import { isRunning } from "./model.ts";
import { TAU, clamp, mix, seeded, type Vec } from "./math.ts";

export const RINGS = 8; // nodes along one thread, centre to rim
export const RADIUS = 330;
export const DEPTH = 250;
export const CORE: Vec = [0, -DEPTH - 22, 0];
const INNER = 58;
const SQUAD_GAP = 0.9; // extra space between squads, in threads
const EMPTY_THREADS = 18; // drawn when the scan reports no modules
const AGENTS_PER_SQUAD = 7;
const PROBE_TICKS = 240;
const FUSE_SPEED = 0.026;
const STRAND_POINTS = 5;
export const TRACE_LENGTH = 720;
const TREMOR_THRESHOLD = 0.25;

export type Heat = "hot" | "pot" | null;
export interface Node { h: Vec; d: Vec; v: Vec; p: Vec }
interface Strand { n: Node; pts: { p: Vec; o: Vec }[]; len: number }
interface Spark { p: Vec; o: Vec; v: Vec; life: number; fade: number; pot: boolean }
interface Wave { p: Vec; t: number; pot: boolean }
export interface Agent { lo: number; n: number; i: number; k: number; i2: number; k2: number; t: number; speed: number; goal: number; until: number }

export const radiusAt = (k: number) => INNER + ((RADIUS - INNER) * k) / (RINGS - 1);
export const onFunnel = (angle: number, r: number, y = -DEPTH * (1 - r / RADIUS) ** 1.5): Vec => [Math.cos(angle) * r, y, Math.sin(angle) * r];

export class WebSim {
  readonly count: number;
  readonly angles: number[] = [];
  readonly squadAngles: number[] = [];
  readonly nodes: Node[] = [];
  readonly heat: number[];
  readonly activity: Float32Array;
  readonly ring: Uint8Array; // 1 while the cross-thread from thread i to i+1 at ring k holds
  readonly agents: Agent[] = [];
  strands: Strand[] = [];
  sparks: Spark[] = [];
  waves: Wave[] = [];
  flash = 0;
  flashAt = 0;
  shake = 0;
  trace: number[] = [];
  marks: { at: number; thread: number }[] = [];
  traceStart = 0;
  quiet = false; // true while settling: no sparks, flash or callbacks
  recording = false;
  onBreak: (thread: number) => void = () => {};
  onIgnite: (thread: number) => void = () => {};
  private tick = 0;
  private random = seeded();

  model: WebModel; // replaced when results change but the layout does not
  readonly calm: boolean;

  constructor(model: WebModel, calm: boolean) {
    this.model = model;
    this.calm = calm; // reduced motion: no wind, no crawling
    this.count = model.threads.length || EMPTY_THREADS;
    this.heat = Array(this.count).fill(0);
    this.activity = new Float32Array(this.count);
    this.ring = new Uint8Array(this.count * RINGS).fill(1);
    this.layout(model.squads);
    for (const a of this.angles)
      for (let k = 0; k < RINGS; k++) this.nodes.push({ h: onFunnel(a, radiusAt(k)), d: [0, 0, 0], v: [0, 0, 0], p: onFunnel(a, radiusAt(k)) });
  }

  private layout(squads: SquadArc[]) {
    if (!squads.length) {
      for (let i = 0; i < this.count; i++) this.angles.push((i / this.count) * TAU);
      return;
    }
    const unit = TAU / (this.count + SQUAD_GAP * squads.length);
    let a = 0;
    for (const s of squads) {
      this.squadAngles.push(a + ((s.count - 1) * unit) / 2);
      for (let j = 0; j < s.count; j++) this.angles.push(a + j * unit);
      a += (s.count + SQUAD_GAP) * unit;
      for (let j = 0; j < AGENTS_PER_SQUAD; j++) {
        const i = s.from + (j % s.count);
        const k = 1 + (j % (RINGS - 2));
        this.agents.push({ lo: s.from, n: s.count, i, k, i2: i, k2: k, t: Math.random(), speed: 0.6 + Math.random() * 0.8, goal: -1, until: 0 });
      }
    }
  }

  node = (i: number, k: number): Node => this.nodes[((i + this.count) % this.count) * RINGS + k];
  kind(i: number): Heat {
    const s = this.model.threads[i]?.status;
    return s === "confirmed" ? "hot" : s === "potential" ? "pot" : null;
  }
  broken = () => this.heat.filter((h, i) => h === 1 && this.kind(i) === "hot").length;
  burning = () => this.heat.some((h) => h > 0 && h < 1);

  kick(i: number, force: number) {
    for (let k = 1; k < RINGS; k++) {
      const n = this.node(i, k);
      n.v[1] += force * (0.5 + this.random());
      n.v[0] += (this.random() - 0.5) * force;
      n.v[2] += (this.random() - 0.5) * force;
    }
  }

  /** An agent request against one thread: the web shivers and the squad gathers there. */
  probe(i: number, force = 2.4) {
    this.kick(i, force);
    for (const a of this.agents) if (i >= a.lo && i < a.lo + a.n) [a.goal, a.until] = [i, this.tick + PROBE_TICKS];
  }

  /** Lights the fuse. The thread breaks when the burn reaches the rim. */
  ignite(i: number) {
    if (!this.kind(i) || this.heat[i]) return;
    this.heat[i] = 0.001;
    if (!this.quiet) this.onIgnite(i);
  }

  reset(i: number) {
    this.heat[i] = 0;
  }

  /** Steps between lighting a thread and the break. */
  static readonly FUSE_STEPS = Math.ceil(1 / FUSE_SPEED);

  /** Runs without effects until nothing burns, for results that were already known. */
  settle(threads: number[], budget = 420) {
    this.quiet = this.recording = true;
    const gap = clamp(Math.floor(budget / Math.max(1, threads.length)), 8, 66);
    for (const i of threads) {
      this.heat[i] = 1 - FUSE_SPEED / 2;
      for (let s = 0; s < gap; s++) this.step();
    }
    this.recording = false;
    for (let s = 0; s < 60; s++) this.step();
    this.quiet = false;
    this.flash = this.shake = 0;
  }

  /** Where the burn is now. */
  fuse(i: number): Vec {
    const u = this.heat[i] * RINGS;
    const j = Math.min(RINGS - 1, Math.floor(u));
    return mix(j ? this.node(i, j - 1).p : CORE, this.node(i, j).p, Math.min(1, u - j));
  }

  step() {
    this.tick++;
    for (let i = 0; i < this.count; i++) {
      const active = isRunning(this.model.threads[i]);
      this.activity[i] = this.calm ? Number(active) : clamp(this.activity[i] + (active ? 0.24 : -1 / 18), 0, 1);
    }
    const energy = this.moveNodes();
    this.moveStrands();
    this.burn();
    if (!this.calm) this.agents.forEach((a) => this.crawl(a));
    this.flash *= 0.93;
    this.shake *= 0.9;
    for (const q of this.sparks) {
      q.o = [...q.p];
      q.v[1] -= 0.13;
      for (let c = 0; c < 3; c++) q.p[c] += q.v[c] *= 0.965;
      q.life -= q.fade;
    }
    this.sparks = this.sparks.filter((q) => q.life > 0);
    this.waves = this.waves.filter((w) => ++w.t < 55);
    if (this.recording || energy > TREMOR_THRESHOLD) this.record(energy);
  }

  pulse(i: number): number {
    const wave = this.calm ? 0.5 : 0.5 + 0.5 * Math.sin(this.tick * TAU / 54 + i * 0.4);
    return this.activity[i] * (0.35 + 0.35 * wave);
  }

  private record(energy: number) {
    this.trace.push(energy);
    if (this.trace.length <= TRACE_LENGTH) return;
    this.trace.shift();
    this.traceStart++;
    this.marks = this.marks.filter((m) => m.at >= this.traceStart);
  }

  private moveNodes(): number {
    const wind = this.calm ? 0 : 0.012;
    const N = this.count;
    const t = this.tick / 78;
    let energy = 0;
    for (let i = 0; i < N; i++)
      for (let k = 0; k < RINGS; k++) {
        const n = this.node(i, k);
        const near: Node[] = [];
        if (k) near.push(this.node(i, k - 1));
        if (k < RINGS - 1) near.push(this.node(i, k + 1));
        if (this.ring[i * RINGS + k]) near.push(this.node(i + 1, k));
        if (this.ring[((i - 1 + N) % N) * RINGS + k]) near.push(this.node(i - 1, k));
        const tie = k === RINGS - 1 ? 0.11 : 0.025;
        for (let c = 0; c < 3; c++) {
          let f = -tie * n.d[c];
          for (const m of near) f += 0.09 * (m.d[c] - n.d[c]);
          n.v[c] = clamp((n.v[c] + f) * 0.955, -14, 14);
        }
        n.v[1] += Math.sin(t + i * 0.9 + k * 0.5) * wind;
        energy += n.v[0] ** 2 + n.v[1] ** 2 + n.v[2] ** 2;
      }
    for (const n of this.nodes) for (let c = 0; c < 3; c++) n.p[c] = n.h[c] + (n.d[c] += n.v[c]);
    return Math.sqrt(energy / this.nodes.length);
  }

  private moveStrands() {
    for (const { n, pts, len } of this.strands) {
      for (let j = 1; j < STRAND_POINTS; j++) {
        const q = pts[j];
        for (let c = 0; c < 3; c++) {
          const v = (q.p[c] - q.o[c]) * 0.975;
          q.o[c] = q.p[c];
          q.p[c] += v - (c === 1 ? 0.22 : 0);
        }
      }
      pts[0].p = [...n.p];
      for (let pass = 0; pass < 3; pass++)
        for (let j = 1; j < STRAND_POINTS; j++) {
          const a = pts[j - 1].p;
          const b = pts[j].p;
          const dist = Math.hypot(b[0] - a[0], b[1] - a[1], b[2] - a[2]) || 1;
          const f = ((dist - len) / dist) * (j === 1 ? 1 : 0.5);
          for (let c = 0; c < 3; c++) {
            const d = (b[c] - a[c]) * f;
            b[c] -= d;
            if (j > 1) a[c] += d;
          }
        }
    }
  }

  private burn() {
    this.heat.forEach((h, i) => {
      if (!h || h >= 1) return;
      this.heat[i] = Math.min(1, h + FUSE_SPEED);
      if (!this.quiet) this.spray(this.fuse(i), 2, 1.6, this.kind(i) === "pot");
      if (this.heat[i] === 1) this.detonate(i);
    });
  }

  private detonate(i: number) {
    const pot = this.kind(i) === "pot";
    const p = this.node(i, RINGS - 1).p;
    this.marks.push({ at: this.traceStart + this.trace.length, thread: i });
    for (const a of this.agents) if (a.goal === i) a.goal = -1;
    this.flashAt = i;
    if (pot) this.kick(i, 3);
    else this.tear(i);
    this.flash = pot ? 0.3 : 1;
    this.shake = pot ? 0 : 1;
    if (this.quiet) return;
    this.spray(p, pot ? 16 : 90, pot ? 3 : 8, pot);
    this.waves.push({ p: [...p], t: 0, pot });
    this.onBreak(i);
  }

  private tear(i: number) {
    for (const side of [i - 1, i]) {
      const s = (side + this.count) % this.count;
      for (let k = 2; k < RINGS; k++) {
        if (!this.ring[s * RINGS + k] || this.random() > 0.88) continue;
        this.ring[s * RINGS + k] = 0;
        const [a, b] = [this.node(s, k), this.node(s + 1, k)];
        this.strand(a, b.h);
        this.strand(b, a.h);
      }
    }
    this.kick(i, 9);
  }

  private strand(n: Node, to: Vec) {
    const len = Math.hypot(to[0] - n.h[0], to[1] - n.h[1], to[2] - n.h[2]) * (0.08 + this.random() * 0.05);
    const jitter = () => (this.random() - 0.5) * 5;
    const pts = Array.from({ length: STRAND_POINTS }, (_, j) => {
      const p = mix(n.h, to, j * 0.12);
      return { p, o: [p[0] + jitter(), p[1] + jitter(), p[2] + jitter()] as Vec };
    });
    this.strands.push({ n, pts, len });
  }

  private spray(p: Vec, count: number, force: number, pot: boolean) {
    if (this.calm) return;
    for (let j = 0; j < count; j++) {
      const a = Math.random() * TAU;
      const m = force * (0.3 + Math.random());
      this.sparks.push({ p: [...p], o: [...p], v: [Math.cos(a) * m, (Math.random() * 2 - 0.6) * m, Math.sin(a) * m], life: 1, fade: 0.012 + Math.random() * 0.022, pot });
    }
  }

  private crawl(b: Agent) {
    if (b.goal >= 0 && this.tick > b.until) b.goal = -1;
    b.t += (b.goal < 0 ? 0.022 : 0.075) * b.speed;
    if (b.t < 1) return;
    b.t = 0;
    b.i = b.i2;
    b.k = b.k2;
    const dir = Math.random() < 0.5 ? 1 : -1;
    const holds = (j: number) => this.ring[Math.min(b.i, j) * RINGS + b.k];
    if (b.goal >= 0 && b.i !== b.goal) {
      const j = b.i + Math.sign(b.goal - b.i);
      if (b.k < 2 || holds(j)) b.i2 = j;
      else b.k2--;
      return;
    }
    const j = b.i + dir;
    if (b.goal < 0 && Math.random() < 0.45 && j >= b.lo && j < b.lo + b.n && holds(j)) b.i2 = j;
    else b.k2 = clamp(b.k + dir, 0, RINGS - 1);
  }
}
