// HTML labels that follow the 3D web. Findings are real buttons, so they work with a keyboard
// and a screen reader. A name with no free space shrinks to a hit area over its bead.
import type { Camera, Projected } from "./camera";
import { RADIUS, RINGS, onFunnel, type WebSim } from "./sim";
import { squadSummary } from "./model";

type Box = [x: number, y: number, w: number, h: number];
interface Label { el: HTMLElement; w: number; h: number }
export interface View { width: number; height: number; right: number; wide: boolean; selected: number; calmDown: boolean; replaying: boolean }

const DOT = 32;

export class Labels {
  private tags = new Map<number, Label>();
  private squads: Label[] = [];
  private sim: WebSim | null = null;
  private header: Box = [0, 0, 0, 0];
  private readonly root: HTMLElement;
  private readonly onPick: (thread: number) => void;

  constructor(root: HTMLElement, onPick: (thread: number) => void) {
    this.root = root;
    this.onPick = onPick;
  }

  build(sim: WebSim) {
    this.sim = sim;
    this.tags.clear();
    this.squads = [];
    this.root.replaceChildren();
    sim.model.threads.forEach((t, i) => {
      const el = document.createElement("button");
      el.type = "button";
      el.className = "tag";
      el.hidden = true;
      el.onclick = () => this.onPick(i);
      this.root.append(el);
      this.tags.set(i, { el, w: 0, h: 0 });
    });
    for (const s of sim.model.squads) {
      const el = document.createElement("div");
      el.className = "squad";
      const name = document.createElement("b");
      name.textContent = s.label;
      el.append(name, document.createElement("span"));
      this.root.append(el);
      this.squads.push({ el, w: 0, h: 0 });
    }
    this.refresh(false, -1);
  }

  /** Updates text and visibility after a result changed. */
  refresh(replaying: boolean, selected: number) {
    const { sim } = this;
    if (!sim) return;
    this.tags.forEach(({ el }, i) => {
      const t = sim.model.threads[i];
      const name = t.findings.length > 1 ? `${t.id} (${t.findings.length})` : t.id;
      el.textContent = name;
      el.title = name;
      el.setAttribute("aria-label", `${name}, ${t.status}`);
      el.setAttribute("aria-pressed", String(i === selected));
      el.classList.toggle("pot", sim.kind(i) === "pot");
      el.hidden = sim.heat[i] < 1;
    });
    sim.model.squads.forEach((s, j) => {
      const own = sim.model.threads.slice(s.from, s.from + s.count);
      const shown = own.filter((_, n) => sim.heat[s.from + n] === 1);
      const waiting = replaying && !shown.length;
      const seen = replaying ? own.map((t, n) => (sim.heat[s.from + n] === 1 ? t : { ...t, status: "not_fired" as const })) : own;
      this.squads[j].el.lastElementChild!.textContent = waiting ? "Waiting" : squadSummary(seen);
    });
    this.measure();
  }

  measure() {
    const stage = this.root.parentElement;
    const head = stage?.querySelector<HTMLElement>("[data-header]");
    if (head) this.header = [0, 0, head.offsetLeft + head.offsetWidth, head.offsetTop + head.offsetHeight + 4];
    for (const label of [...this.tags.values(), ...this.squads]) {
      const { el } = label;
      const { hidden } = el;
      el.hidden = false;
      el.classList.remove("dot");
      label.w = el.offsetWidth;
      label.h = el.offsetHeight;
      el.hidden = hidden;
    }
  }

  place(at: Projected[], cam: Camera, view: View) {
    const { sim } = this;
    if (!sim) return;
    const used: Box[] = [this.header];
    const centre = cam.project([0, 0, 0]);
    const floor = view.height - (view.wide ? 170 : 140);
    const hit = ([x, y, w, h]: Box, taken = used) => taken.find((r) => x < r[0] + r[2] + 4 && r[0] < x + w + 4 && y < r[1] + r[3] + 2 && r[1] < y + h + 2);
    const outside = (q: Projected, { w, h }: Label, gap: number): Box => {
      const len = Math.hypot(q[0] - centre[0], q[1] - centre[1]) || 1;
      const [ux, uy] = [(q[0] - centre[0]) / len, (q[1] - centre[1]) / len];
      return [
        Math.max(8, Math.min(view.right - w, q[0] + ux * (gap + w / 2) - w / 2)),
        Math.max(8, Math.min(floor - h, q[1] + uy * (gap + h / 2) - h / 2)), w, h,
      ];
    };
    const order = [...this.tags.keys()].filter((i) => !this.tags.get(i)!.el.hidden).sort((a, b) => Number(b === view.selected) - Number(a === view.selected));
    const beads = new Map(order.map((i) => {
      const q = at[i * RINGS + RINGS - 1];
      const r = 9 * q[3];
      return [i, [q[0] - r, q[1] - r, 2 * r, 2 * r] as Box];
    }));
    for (const i of order) {
      const label = this.tags.get(i)!;
      const q = at[i * RINGS + RINGS - 1];
      const off = q[2] < 140 || q[0] < -20 || q[0] > view.right + 20 || q[1] < -20 || q[1] > view.height - 70;
      const visible = !off && (!view.calmDown || i === view.selected);
      label.el.style.visibility = visible ? "" : "hidden";
      if (!visible) continue;
      let box: Box = outside(q, label, 8 + 16 * q[3]);
      const bead = (i === view.selected ? 15 : 11) * q[3] + 3;
      if (q[0] > box[0] - bead && q[0] < box[0] + box[2] + bead && q[1] > box[1] - bead && q[1] < box[1] + box[3] + bead)
        box[1] = q[1] > view.height * 0.5 ? q[1] - bead - box[3] : q[1] + bead;
      const taken = [...used, ...[...beads].filter(([j]) => j !== i).map(([, b]) => b)];
      let clash = hit(box, taken);
      for (let tries = 0; clash && tries < 6; tries++) {
        const up = box[1] < clash[1] && clash[1] - box[3] - 3 > 8;
        box = [box[0], up ? clash[1] - box[3] - 3 : clash[1] + clash[3] + 3, box[2], box[3]];
        clash = hit(box, taken);
      }
      const dot = Boolean(clash) || Math.abs(box[1] - q[1]) > 110;
      if (dot) box = [q[0] - DOT / 2, q[1] - DOT / 2, DOT, DOT];
      label.el.classList.toggle("dot", dot);
      used.push(box);
      this.move(label.el, box);
    }
    this.squads.forEach((label, j) => {
      if (!view.wide) return;
      const box = outside(cam.project(onFunnel(sim.squadAngles[j], RADIUS + 70, 16)), label, 8);
      const visible = !hit(box) && !view.calmDown;
      label.el.style.visibility = visible ? "" : "hidden";
      if (visible) used.push(box);
      this.move(label.el, box);
    });
  }

  private move(el: HTMLElement, [x, y]: Box) {
    el.style.transform = `translate(${x}px,${y}px)`;
  }
}
