// The web behind the landing page. It follows the scroll stage and takes no pointer input,
// so the page scrolls normally.
import { DEMO_REPORT } from "../demo";
import { Camera } from "../web/camera";
import { Renderer, type Scene } from "../web/draw";
import { buildWeb, stopsFor, type Stop } from "../web/model";
import { RINGS, WebSim } from "../web/sim";
import { STAGES, brokenAt } from "./story";
import { soundEngine } from "../audio/engine";

const STEP_MS = 16.6;
const PROBE_EVERY = 150; // steps between requests while agents work on a thread
const FIRST_BREAK = 40; // steps for the camera to reach the target before the thread burns
const BREAK_GAP = 34; // steps between breaks that belong to one stage
const SLOW_FRAME_MS = 14;
const NARROW = 820;

export class Backdrop {
  private readonly web = buildWeb(DEMO_REPORT);
  private readonly still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  private readonly cam = new Camera(this.still);
  private readonly renderer: Renderer;
  private readonly stops: Map<string, Stop[]>;
  private readonly observer: ResizeObserver;
  private sim = new WebSim(this.web, this.still);
  private stage = 0;
  private queue: string[] = [];
  private wait = 0;
  private ticks = 0;
  private raf = 0;
  private last = 0;
  private lag = 0;
  private skipped = false;
  private cost = 0;
  private low = false;
  private size = { width: 0, height: 0, wide: true };

  private readonly canvas: HTMLCanvasElement;
  private readonly g: CanvasRenderingContext2D;

  constructor(canvas: HTMLCanvasElement) {
    const g = canvas.getContext("2d");
    if (!g) throw new Error("Canvas 2D is not available");
    this.canvas = canvas;
    this.g = g;
    this.renderer = new Renderer(g);
    this.stops = new Map(DEMO_REPORT.findings.map((f) => [f.type, stopsFor(DEMO_REPORT, f)]));
    this.observer = new ResizeObserver(() => this.fit());
    this.observer.observe(canvas);
    this.fit();
    this.wire(this.sim);
    this.cam.home();
    soundEngine.setAmbient(true);
    this.raf = requestAnimationFrame(this.frame);
  }

  destroy() {
    cancelAnimationFrame(this.raf);
    this.observer.disconnect();
    soundEngine.stopFuses();
    soundEngine.setAmbient(false);
  }

  private wire(sim: WebSim) {
    sim.onIgnite = (i) => {
      const id = sim.model.threads[i]?.id ?? String(i);
      soundEngine.playFuse(`landing:${id}`, i, sim.count, WebSim.FUSE_STEPS * STEP_MS, sim.angles[i], this.cam.shot.yaw);
    };
    sim.onBreak = (i) => {
      const id = sim.model.threads[i]?.id ?? String(i);
      soundEngine.playBreak(`landing:${id}`, i, sim.count, sim.kind(i) === "pot", sim.angles[i], this.cam.shot.yaw);
    };
  }

  /** Forward burns the new threads. Backward shows the earlier web again, without effects. */
  goTo(stage: number) {
    if (stage === this.stage) return;
    const back = stage < this.stage;
    this.stage = stage;
    const wanted = brokenAt(stage);
    if (back || this.still) {
      soundEngine.stopFuses();
      this.sim = new WebSim(this.web, this.still);
      this.wire(this.sim);
      this.sim.settle(wanted.map(this.index));
      this.queue = [];
    } else {
      this.queue = wanted.filter((id) => this.sim.heat[this.index(id)] === 0);
      this.wait = this.queue.length ? FIRST_BREAK : 0;
    }
    this.ticks = 0;
    this.look();
  }

  private index = (id: string) => this.web.threads.findIndex((t) => t.id === id);

  private look() {
    const { focus, view } = STAGES[this.stage];
    const i = focus ? this.index(focus) : -1;
    if (view === "above") return this.cam.ease({ x: 0, y: -70, z: 0, yaw: this.cam.shot.yaw + 0.7, pitch: 1.2, dist: 1180 }, 2400);
    if (view === "all") return this.cam.ease({ x: 0, y: -60, z: 0, yaw: this.cam.shot.yaw + 0.5, pitch: 1.25, dist: 1240 }, 1800);
    if (i < 0) return this.cam.home(1200);
    const tip = this.sim.node(i, RINGS - 1).h;
    if (view === "follow") return this.cam.follow(tip, this.sim.angles[i]);
    if (view === "watch") return this.cam.watch(tip, this.sim.angles[i]);
    const rest = this.cam.restFor(tip, this.sim.angles[i]);
    this.cam.ease({ ...rest, x: tip[0] * 0.62, y: tip[1] - 40, z: tip[2] * 0.62, pitch: 0.34, dist: 500 }, 1500);
  }

  private step() {
    const { focus, breaks } = STAGES[this.stage];
    if (this.queue.length && --this.wait <= 0) {
      this.sim.ignite(this.index(this.queue[0]));
      this.queue = this.queue.slice(1);
      this.wait = BREAK_GAP;
    }
    if (focus && !breaks.length && this.ticks++ % PROBE_EVERY === 0 && !this.still) {
      const i = this.index(focus);
      this.sim.probe(i, 1.6);
      if (i >= 0) soundEngine.playProbe(i, this.sim.count, this.sim.angles[i], this.cam.shot.yaw, 0.75);
    }
    this.sim.step();
  }

  private fit() {
    const ratio = this.low ? 1 : Math.min(2, devicePixelRatio || 1);
    const [width, height] = [this.canvas.clientWidth, this.canvas.clientHeight];
    const wide = innerWidth > NARROW;
    this.size = { width, height, wide };
    this.canvas.width = width * ratio;
    this.canvas.height = height * ratio;
    this.g.setTransform(ratio, 0, 0, ratio, 0, 0);
    // Wide: the web fills the right side, beside the text. Narrow: the pinned panel above it.
    if (wide) this.cam.frame(width * 0.7, height * 0.5, Math.min(width * 0.86, height * 1.45));
    else this.cam.frame(width / 2, height * 0.54, Math.min(width * 1.35, height * 1.4));
  }

  private frame = (now: number) => {
    this.raf = requestAnimationFrame(this.frame);
    if (!this.size.width) return;
    this.lag = Math.min(300, this.lag + (now - this.last) * (this.sim.flash > 0.5 ? 0.55 : 1));
    this.last = now;
    for (; this.lag >= STEP_MS; this.lag -= STEP_MS) this.step();
    const resting = !this.cam.moving && !this.sim.sparks.length && !this.sim.burning();
    this.skipped = resting && !this.skipped;
    if (this.skipped) return;
    this.cam.sway = this.still ? 0 : Math.sin(now / 5200) * 0.08;
    this.cam.update(now, this.sim.shake * 0.6, this.sim.flash);
    const began = performance.now();
    this.renderer.draw(this.scene(), now);
    this.cost += (performance.now() - began - this.cost) * 0.05;
    if (!this.low && this.cost > SLOW_FRAME_MS) {
      this.low = true;
      this.fit();
    }
  };

  private scene(): Scene {
    const { focus } = STAGES[this.stage];
    return {
      ...this.size, sim: this.sim, cam: this.cam, low: this.low, anchor: null, strip: false,
      selected: focus ? this.index(focus) : -1,
      stops: this.stops.get(focus ?? "") ?? [],
      stopCount: (i) => this.stops.get(this.web.threads[i]?.id)?.length ?? 0,
      target: "Juice Shop (demo)",
    };
  }
}
