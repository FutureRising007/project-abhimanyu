// Runs the web: the frame loop, live updates, replay and input. React talks only to this class.
import { Camera } from "./camera";
import { Renderer, type Scene } from "./draw";
import { Labels } from "./labels";
import { isBroken, replayOrder, type Signal, type Stop, type WebModel } from "./model";
import { RINGS, WebSim } from "./sim";
import type { Finding } from "../types";
import { soundEngine } from "../audio/engine";

export interface EngineEvents {
  onPick: (thread: string) => void;
  onBroken: (broken: number) => void;
  onReplayStep: (thread: string, phase: "probe" | "break") => void;
  onReplayEnd: () => void;
}
export interface EngineData {
  web: WebModel;
  findings: Finding[];
  target: string;
  stops: Map<string, Stop[]>; // per thread id
}

const STEP_MS = 16.6;
const REPLAY_PROBE = 110; // steps an attack is watched before the thread lights
const REPLAY_AFTER = 80; // steps between a break and the next attack
const SLOW_FRAME_MS = 14;
const PANEL_WIDTH = 422;
const SIGNAL_GAP_MS = 120;

export class WebEngine {
  private cam: Camera;
  private renderer: Renderer;
  private labels: Labels;
  private sim: WebSim | null = null;
  private data: EngineData | null = null;
  private waiting: EngineData | null = null; // arrived during a replay
  private selected: string | null = null;
  private script: { thread: number; wait: number; lit: boolean }[] | null = null;
  private userMoved = false;
  private placed = false; // the first view is a cut, later ones are moves
  private lastSignal = 0;
  private raf = 0;
  private last = 0;
  private lag = 0;
  private skipped = false;
  private cost = 0;
  private low = false;
  private size = { width: 0, height: 0, wide: true };
  private fingers = new Map<number, [number, number]>();
  private pinch = 0;
  private readonly still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  private readonly observer: ResizeObserver;
  private readonly abort = new AbortController();

  private readonly stage: HTMLElement;
  private readonly canvas: HTMLCanvasElement;
  private readonly panel: () => HTMLElement | null;
  private readonly events: EngineEvents;

  constructor(stage: HTMLElement, canvas: HTMLCanvasElement, tags: HTMLElement, panel: () => HTMLElement | null, events: EngineEvents) {
    const g = canvas.getContext("2d");
    if (!g) throw new Error("Canvas 2D is not available");
    this.stage = stage;
    this.canvas = canvas;
    this.panel = panel;
    this.events = events;
    this.cam = new Camera(this.still);
    this.renderer = new Renderer(g);
    this.labels = new Labels(tags, (i) => this.sim && events.onPick(this.sim.model.threads[i].id));
    this.observer = new ResizeObserver(() => this.fit());
    this.observer.observe(stage);
    this.listen();
    this.fit();
    soundEngine.setAmbient(true);
    document.fonts?.ready.then(() => this.labels.measure());
    this.raf = requestAnimationFrame(this.frame);
  }

  destroy() {
    cancelAnimationFrame(this.raf);
    this.observer.disconnect();
    this.abort.abort();
    soundEngine.stopFuses();
    soundEngine.setAmbient(false);
  }

  get replaying() {
    return this.script !== null;
  }

  /** Shows a report. Results already on screen stay; new ones burn through live. */
  setData(data: EngineData) {
    if (this.script) {
      this.waiting = data;
      return;
    }
    const old = this.sim;
    const first = !this.data;
    this.data = data;
    const key = (m: WebModel) => m.threads.map((t) => t.squad + t.id).join();
    const same = old && key(old.model) === key(data.web);
    const before = new Map(old?.model.threads.map((t, i) => [t.id, old.heat[i] > 0 ? t.status : ""]));
    if (same && old) {
      // Same layout: carry on with the physical state and swap only the meaning of the threads.
      old.model = data.web;
      data.web.threads.forEach((t, i) => {
        const was = before.get(t.id);
        if (isBroken(t) && was && was !== t.status) old.reset(i); // potential became confirmed
        old.ignite(i);
      });
    } else {
      const sim = new WebSim(data.web, this.still);
      const known = replayOrder(data.web, data.findings).filter((id) => first || before.get(id));
      sim.settle(known.map((id) => this.index(id, sim)));
      this.use(sim);
      data.web.threads.forEach((_, i) => sim.ignite(i));
    }
    if (this.still) this.finishBurning();
    this.changed();
  }

  select(thread: string | null, fly: boolean) {
    this.selected = thread;
    const { sim } = this;
    const i = thread && sim ? this.index(thread, sim) : -1;
    if (sim && i >= 0 && !this.script) {
      const tip = sim.node(i, RINGS - 1).h;
      if (fly) {
        sim.kick(i, 1.6);
        this.cam.flyAlong(tip, sim.angles[i]);
        soundEngine.playSelect(i, sim.count, sim.angles[i], this.cam.shot.yaw);
      } else if (!this.userMoved) {
        const rest = this.cam.restFor(tip, sim.angles[i]);
        if (this.placed) this.cam.ease(rest);
        else this.cam.cut(rest);
      }
      this.placed = true;
    }
    this.labels.refresh(this.replaying, i);
  }

  /** Live agent activity. Without a certain playbook the whole squad stirs instead. */
  signal(s: Signal) {
    const { sim } = this;
    const now = performance.now();
    // Reconnecting can deliver a long backlog at once; one shiver stands for all of it.
    if (!sim || this.script || now - this.lastSignal < SIGNAL_GAP_MS) return;
    this.lastSignal = now;
    const i = s.thread ? this.index(s.thread, sim) : -1;
    if (i >= 0) {
      const intensity = s.kind === "probe" ? 1.0 : 0.55;
      soundEngine.playProbe(i, sim.count, sim.angles[i], this.cam.shot.yaw, intensity);
      return sim.probe(i, s.kind === "probe" ? 1.8 : 0.9);
    }
    const arc = sim.model.squads.find((a) => a.id === s.squad);
    if (arc) soundEngine.playStir();
    for (let j = 0; arc && j < arc.count; j++) sim.kick(arc.from + j, 0.5);
  }

  /** Plays the recorded findings again from a whole web. */
  replay() {
    if (!this.data || this.script) return;
    const sim = new WebSim(this.data.web, this.still);
    this.use(sim);
    const order = replayOrder(this.data.web, this.data.findings);
    this.script = order.map((id) => ({ thread: this.index(id, sim), wait: REPLAY_PROBE, lit: false }));
    this.userMoved = false;
    sim.recording = true;
    this.cam.home(1000);
    soundEngine.stopFuses();
    soundEngine.playReplayStart();
    this.changed();
    if (this.still || !order.length) this.skip();
  }

  /** Ends a replay at its final state. */
  skip() {
    if (!this.script || !this.data) return;
    soundEngine.stopFuses();
    const sim = new WebSim(this.data.web, this.still);
    sim.settle(replayOrder(this.data.web, this.data.findings).map((id) => this.index(id, sim)));
    this.use(sim);
    this.endReplay(false);
  }

  resetView() {
    this.userMoved = false;
    this.cam.home();
  }

  private index = (id: string, sim: WebSim) => sim.model.threads.findIndex((t) => t.id === id);

  private use(sim: WebSim) {
    this.sim = sim;
    sim.onBreak = (i) => this.broke(i);
    sim.onIgnite = (i) => {
      const id = sim.model.threads[i]?.id ?? String(i);
      soundEngine.playFuse(`web:${id}`, i, sim.count, WebSim.FUSE_STEPS * STEP_MS, sim.angles[i], this.cam.shot.yaw);
    };
    this.labels.build(sim);
  }

  private changed() {
    if (!this.sim) return;
    this.labels.refresh(this.replaying, this.selected ? this.index(this.selected, this.sim) : -1);
    this.events.onBroken(this.sim.broken());
  }

  private broke(i: number) {
    const sim = this.sim!;
    const id = sim.model.threads[i]?.id ?? String(i);
    soundEngine.playBreak(`web:${id}`, i, sim.count, sim.kind(i) === "pot", sim.angles[i], this.cam.shot.yaw);
    if (this.script) this.events.onReplayStep(id, "break");
    this.changed();
  }

  private finishBurning() {
    const sim = this.sim!;
    for (let s = 0; s < 200 && sim.burning(); s++) sim.step();
  }

  private advance() {
    const sim = this.sim!;
    const now = this.script?.[0];
    if (!now) return;
    if (now.wait === REPLAY_PROBE && !now.lit) {
      sim.probe(now.thread);
      soundEngine.playProbe(now.thread, sim.count, sim.angles[now.thread], this.cam.shot.yaw, 1.15);
      if (!this.userMoved) this.cam.watch(sim.node(now.thread, RINGS - 1).h, sim.angles[now.thread]);
      this.events.onReplayStep(sim.model.threads[now.thread].id, "probe");
    }
    if (--now.wait > 0) return;
    if (!now.lit) {
      sim.ignite(now.thread);
      now.lit = true;
      now.wait = WebSim.FUSE_STEPS + REPLAY_AFTER;
    } else {
      this.script = this.script!.slice(1);
      if (!this.script.length) this.endReplay(true);
    }
  }

  private endReplay(survey: boolean) {
    this.script = null;
    const sim = this.sim!;
    sim.recording = false;
    this.events.onReplayEnd();
    const i = this.selected ? this.index(this.selected, sim) : -1;
    if (survey && i >= 0 && !this.userMoved) this.cam.survey(sim.node(i, RINGS - 1).h, sim.angles[i]);
    else if (i >= 0 && !this.userMoved) this.cam.cut(this.cam.restFor(sim.node(i, RINGS - 1).h, sim.angles[i]));
    this.changed();
    const next = this.waiting;
    this.waiting = null;
    if (next) this.setData(next);
  }

  private fit() {
    const ratio = this.low ? 1 : Math.min(2, devicePixelRatio || 1);
    const [width, height] = [this.stage.clientWidth, this.stage.clientHeight];
    const wide = innerWidth > 820;
    this.size = { width, height, wide };
    this.canvas.width = width * ratio;
    this.canvas.height = height * ratio;
    this.canvas.getContext("2d")!.setTransform(ratio, 0, 0, ratio, 0, 0);
    const room = wide ? width - PANEL_WIDTH : width;
    const lost = wide ? 90 : 120;
    this.cam.frame(room / 2, (height - lost) / 2 + (wide ? 10 : 56), Math.min(room * (wide ? 1.2 : 1.3), (height - lost) * 1.5));
    this.labels.measure();
  }

  private frame = (now: number) => {
    this.raf = requestAnimationFrame(this.frame);
    const { sim, data, cam } = this;
    if (!sim || !data || !this.size.width) return;
    const slow = this.script && sim.flash > 0.35 ? 0.4 : 1;
    this.lag = Math.min(300, this.lag + (now - this.last) * slow);
    this.last = now;
    let live = this.sim!;
    while (this.lag >= STEP_MS) {
      this.lag -= STEP_MS;
      if (this.script) this.advance();
      live = this.sim!;
      live.step();
    }
    // A resting web is drawn at half rate to save power.
    const resting = !this.script && !cam.moving && !this.fingers.size && !live.sparks.length && !live.burning();
    this.skipped = resting && !this.skipped;
    if (this.skipped) return;

    cam.sway = this.still || this.fingers.size ? 0 : Math.sin(now / 5200) * 0.06;
    cam.update(now, live.shake, live.flash);
    const began = performance.now();
    this.paint(live, data, now);
    this.cost += (performance.now() - began - this.cost) * 0.05;
    if (!this.low && this.cost > SLOW_FRAME_MS) {
      this.low = true;
      this.fit();
    }
  };

  private paint(sim: WebSim, data: EngineData, now: number) {
    const { width, height, wide } = this.size;
    const selected = this.selected ? this.index(this.selected, sim) : -1;
    const panel = wide ? this.panel() : null;
    const box = panel?.getBoundingClientRect();
    const stage = this.stage.getBoundingClientRect();
    const scene: Scene = {
      sim, cam: this.cam, selected, width, height, wide, target: data.target, low: this.low, strip: true,
      replaying: Boolean(this.script),
      stops: data.stops.get(this.selected ?? "") ?? [],
      stopCount: (i) => data.stops.get(sim.model.threads[i]?.id)?.length ?? 0,
      anchor: box ? { x: box.left - stage.left, y: box.top - stage.top + 118 } : null,
    };
    const at = this.renderer.draw(scene, now);
    const right = box ? box.left - stage.left - 8 : wide ? width - PANEL_WIDTH : width - 8;
    this.labels.place(at, this.cam, { width, height, right, wide, selected, replaying: this.replaying, calmDown: this.cam.flying && !this.script });
  }

  private listen() {
    const { canvas } = this;
    const on = <K extends keyof HTMLElementEventMap>(type: K, fn: (e: HTMLElementEventMap[K]) => void, passive = true) =>
      canvas.addEventListener(type, fn, { signal: this.abort.signal, passive });
    on("pointerdown", (e) => {
      this.fingers.set(e.pointerId, [e.clientX, e.clientY]);
      canvas.setPointerCapture(e.pointerId);
      this.userMoved = true;
      this.cam.stop();
      this.pinch = 0;
    });
    on("pointermove", (e) => {
      const was = this.fingers.get(e.pointerId);
      if (!was) return;
      this.fingers.set(e.pointerId, [e.clientX, e.clientY]);
      if (this.fingers.size === 2) {
        const [a, b] = [...this.fingers.values()];
        const gap = Math.hypot(a[0] - b[0], a[1] - b[1]) || 1;
        if (this.pinch) this.cam.zoom(this.pinch / gap);
        this.pinch = gap;
      } else this.cam.turn((was[0] - e.clientX) * 0.006, (e.clientY - was[1]) * 0.005);
    });
    const release = (e: PointerEvent) => {
      this.fingers.delete(e.pointerId);
      this.pinch = 0;
    };
    on("pointerup", release);
    on("pointercancel", release);
    on("wheel", (e) => {
      if (!this.size.wide) return;
      e.preventDefault();
      this.userMoved = true;
      this.cam.zoom(Math.exp(e.deltaY * 0.001));
    }, false);
    on("keydown", (e) => {
      const turn = ({ ArrowLeft: [-0.1, 0], ArrowRight: [0.1, 0], ArrowUp: [0, 0.08], ArrowDown: [0, -0.08] } as Record<string, [number, number]>)[e.key];
      const zoom = ({ "+": 0.9, "=": 0.9, "-": 1.1 } as Record<string, number>)[e.key];
      if (!turn && !zoom) return;
      e.preventDefault();
      this.userMoved = true;
      if (turn) this.cam.turn(...turn);
      else this.cam.zoom(zoom);
    }, false);
  }
}
