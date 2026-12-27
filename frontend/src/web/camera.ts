// Camera state, scripted moves and the perspective projection.
import { clamp, nearestTurn, type Vec } from "./math";
import { DEPTH, RADIUS } from "./sim";

export interface Shot { x: number; y: number; z: number; yaw: number; pitch: number; dist: number }
export type Projected = [x: number, y: number, depth: number, scale: number];
interface Leg { to: Shot; ms: number; from?: Shot; start?: number }

const HOME: Shot = { x: 0, y: -80, z: 0, yaw: -0.35, pitch: 0.9, dist: 1130 };
const FACING = 0.75; // where a chosen thread sits relative to the camera
const MIN_DEPTH = 40;

export class Camera {
  shot: Shot = { ...HOME };
  sway = 0;
  dist = HOME.dist; // after the flash punch-in
  private path: Leg[] = [];
  private cx = 0;
  private cy = 0;
  private focal = 1;
  private jx = 0;
  private jy = 0;
  private trig = [1, 0, 1, 0];

  readonly still: boolean;
  constructor(still: boolean) {
    this.still = still;
  }

  frame(cx: number, cy: number, focal: number) {
    [this.cx, this.cy, this.focal] = [cx, cy, focal];
  }

  get moving() {
    return this.path.length > 0;
  }
  /** True while flying close to the web, when far labels would only be clutter. */
  get flying() {
    return this.path.length > 1;
  }
  stop() {
    this.path = [];
  }

  restFor(tip: Vec, angle: number): Shot {
    return { x: tip[0] * 0.1, y: -70, z: tip[2] * 0.1, yaw: nearestTurn(this.shot.yaw, FACING - angle), pitch: 0.86, dist: 1130 };
  }

  private go(legs: [Shot, number][]) {
    if (this.still) {
      this.shot = { ...legs[legs.length - 1][0] };
      this.path = [];
    } else this.path = legs.map(([to, ms]) => ({ to, ms }));
  }

  cut(to: Shot) {
    this.shot = { ...to };
    this.path = [];
  }
  ease(to: Shot, ms = 1200) {
    this.go([[to, ms]]);
  }
  home(ms = 800) {
    this.go([[{ ...HOME, yaw: nearestTurn(this.shot.yaw, HOME.yaw) }, ms]]);
  }
  /** Down to the target, out along the thread, then back to a full view. */
  flyAlong(tip: Vec, angle: number) {
    const end = this.restFor(tip, angle);
    this.go([
      [{ x: 0, y: -DEPTH, z: 0, yaw: end.yaw - 0.25, pitch: 0.42, dist: 400 }, 900],
      [{ x: tip[0], y: tip[1] - 10, z: tip[2], yaw: end.yaw, pitch: 0.36, dist: 430 }, 1300],
      [end, 1100],
    ]);
  }
  /** Down to the target, then outward with the burn. */
  follow(tip: Vec, angle: number) {
    const yaw = nearestTurn(this.shot.yaw, FACING - angle);
    this.go([
      [{ x: 0, y: -DEPTH * 0.7, z: 0, yaw: yaw - 0.2, pitch: 0.5, dist: 640 }, 800],
      [{ x: tip[0] * 0.75, y: tip[1] - 40, z: tip[2] * 0.75, yaw, pitch: 0.42, dist: 640 }, 1700],
      [{ x: tip[0] * 0.4, y: -75, z: tip[2] * 0.4, yaw, pitch: 0.62, dist: 860 }, 1200],
    ]);
  }
  /** Swings an attacked thread into view. */
  watch(tip: Vec, angle: number) {
    this.go([[{ x: tip[0] * 0.3, y: -85, z: tip[2] * 0.3, yaw: nearestTurn(this.shot.yaw, 0.6 - angle), pitch: 0.6, dist: 900 }, 1300]]);
  }
  /** Overhead look at all the damage, then back to rest. */
  survey(tip: Vec, angle: number) {
    const end = this.restFor(tip, angle);
    this.go([[{ x: 0, y: -60, z: 0, yaw: end.yaw + 0.9, pitch: 1.3, dist: 1250 }, 2200], [end, 2000]]);
  }

  turn(yaw: number, pitch: number) {
    this.stop();
    this.shot = { ...this.shot, yaw: this.shot.yaw + yaw, pitch: clamp(this.shot.pitch + pitch, 0.08, 1.5) };
  }
  zoom(factor: number) {
    this.stop();
    this.shot = { ...this.shot, dist: clamp(this.shot.dist * factor, 380, 1700) };
  }

  update(now: number, shake: number, flash: number) {
    const leg = this.path[0];
    if (leg) {
      leg.start ??= now;
      leg.from ??= { ...this.shot };
      const u = Math.min(1, (now - leg.start) / leg.ms);
      const e = u * u * (3 - 2 * u);
      const next = { ...leg.to };
      for (const key of Object.keys(next) as (keyof Shot)[]) next[key] = leg.from[key] + (leg.to[key] - leg.from[key]) * e;
      this.shot = next;
      if (u === 1) this.path.shift();
    }
    const yaw = this.shot.yaw + this.sway;
    this.trig = [Math.cos(yaw), Math.sin(yaw), Math.cos(this.shot.pitch), Math.sin(this.shot.pitch)];
    const jolt = this.still ? 0 : shake * 13;
    this.jx = (Math.random() - 0.5) * jolt;
    this.jy = (Math.random() - 0.5) * jolt;
    this.dist = this.shot.dist * (1 - (this.still ? 0 : flash * 0.07));
  }

  project = (p: Vec): Projected => {
    const [cy, sy, cp, sp] = this.trig;
    const x = p[0] - this.shot.x;
    const y = p[1] - this.shot.y;
    const z = p[2] - this.shot.z;
    const x1 = x * cy - z * sy;
    const z1 = x * sy + z * cy;
    const depth = Math.max(MIN_DEPTH, this.dist - (y * sp + z1 * cp));
    const s = this.focal / depth;
    return [this.cx + this.jx + x1 * s, this.cy + this.jy - (y * cp - z1 * sp) * s, depth, s];
  };

  /** 0 for the nearest threads up to levels - 1 for the farthest. */
  fog = (depth: number, levels: number) => clamp(Math.floor(((depth - this.shot.dist + RADIUS) / (2 * RADIUS)) * levels), 0, levels - 1);
}
