// Pure mapping from the report and live events to the web the console draws.
// No DOM and no canvas here, so every rule about what a thread means can be tested.
import type { CoverageStatus, Finding, LiveEvent, Report, RunMode } from "../types";

export interface Thread {
  id: string; // playbook id, or the finding type when no playbook row exists
  squad: string;
  owasp?: string;
  termination?: string;
  status: CoverageStatus;
  mode?: RunMode;
  inFlight?: boolean;
  findings: Finding[]; // oldest first
}
export interface SquadArc {
  id: string;
  label: string;
  from: number;
  count: number;
}
export interface WebModel {
  squads: SquadArc[];
  threads: Thread[];
}
export interface Stop {
  label: string;
  value: string;
}
export interface Signal {
  squad: string;
  thread?: string; // absent when the event cannot be tied to one playbook
  kind: string;
}
export type ActiveRuns = Record<string, string | undefined>;

const SQUAD_LABELS: Record<string, string> = {
  WebExploit: "Web exploit",
  SaaSLogic: "SaaS logic",
  Identity: "Identity",
  SupplyChain: "Supply chain",
  AIGauntlet: "AI gauntlet",
  Exposure: "Exposure",
};
const SQUAD_ORDER = Object.keys(SQUAD_LABELS);
const STOP_LABELS: Record<string, string> = {
  Endpoint: "Route",
  AIEndpoint: "AI route",
  CodeFile: "Source",
  CodeSink: "Source",
  Secret: "Secret",
  AuthIdentity: "Identity",
};
export const STATUS_LABELS: Record<CoverageStatus, string> = {
  confirmed: "Confirmed",
  potential: "Potential",
  running: "Running",
  ran_failed: "Held",
  run_error: "Run error",
  budget_stopped: "Budget stop",
  inconclusive: "Inconclusive",
  not_fired: "Not run",
  no_surface: "No surface",
};

export const MODE_LABELS = { direct: "Breadth · deterministic", agent: "Depth · AI agent" };

export const isRunning = (thread?: Thread): boolean => Boolean(thread?.inFlight || thread?.status === "running");

export function runProgress(threads: Thread[]) {
  const modes = (["direct", "agent"] as const).flatMap((mode) => {
    const recorded = threads.filter((thread) => thread.mode === mode);
    return recorded.length ? [{
      mode, total: recorded.length, finished: recorded.filter((thread) => !isRunning(thread)).length,
    }] : [];
  });
  return { active: threads.filter(isRunning).length, modes };
}

export const squadLabel = (id: string): string => SQUAD_LABELS[id] ?? id;
export const isBroken = (t: Thread): boolean => t.status === "confirmed" || t.status === "potential";

const rank = (squad: string) => {
  const i = SQUAD_ORDER.indexOf(squad);
  return i < 0 ? SQUAD_ORDER.length : i;
};

/** One thread per scoreboard module. The backend lists findings newest first. */
export function buildWeb(report: Report): WebModel {
  const oldestFirst = [...report.findings].reverse();
  const byType = new Map<string, Finding[]>();
  for (const f of oldestFirst) byType.set(f.type, [...(byType.get(f.type) ?? []), f]);

  const statusOf = (findings: Finding[], fallback: CoverageStatus): CoverageStatus =>
    findings.some((f) => f.confidence === "confirmed") ? "confirmed" : findings.length ? "potential" : fallback;

  const threads: Thread[] = report.scoreboard.rows.map((r) => {
    const findings = byType.get(r.playbook) ?? [];
    return { id: r.playbook, squad: r.squad, owasp: r.owasp_ref, status: statusOf(findings, r.status),
      mode: r.mode === "direct" || r.mode === "agent" ? r.mode : undefined,
      inFlight: r.in_flight === true || r.status === "running", termination: r.termination, findings };
  });
  const known = new Set(threads.map((t) => t.id));
  for (const [type, findings] of byType) {
    if (known.has(type)) continue;
    threads.push({ id: type, squad: findings[0].squad, owasp: findings[0].owasp_ref, status: statusOf(findings, "potential"), findings });
  }

  const ids = [...new Set(threads.map((t) => t.squad))].sort((a, b) => rank(a) - rank(b) || a.localeCompare(b));
  const squads: SquadArc[] = [];
  const ordered: Thread[] = [];
  for (const id of ids) {
    const own = threads.filter((t) => t.squad === id);
    squads.push({ id, label: squadLabel(id), from: ordered.length, count: own.length });
    ordered.push(...own);
  }
  return { squads, threads: ordered };
}

/** Threads with findings, in the order their first finding was recorded. */
export function replayOrder(web: WebModel, findings: Finding[] = []): string[] {
  const position = new Map([...findings].reverse().map((f, i) => [f.id, i]));
  const first = (t: Thread) => position.get(t.findings[0]?.id) ?? 0;
  return web.threads.filter(isBroken).sort((a, b) => first(a) - first(b)).map((t) => t.id);
}

function chainFor(report: Report, f: Finding) {
  const last = (nodes: string[]) => nodes[nodes.length - 1];
  const nodes = report.nodes ?? {};
  // finding_id is the authoritative join. The type match only serves older graphs without it.
  return (
    report.chains.find((c) => c.finding_id === f.id) ??
    report.chains.find((c) => nodes[last(c.nodes)]?.finding_id === f.id) ??
    report.chains.find((c) => f.chain_id && last(c.nodes) === f.chain_id) ??
    report.chains.find((c) => !c.finding_id && nodes[last(c.nodes)]?.value === f.type)
  );
}

/** What the attack passed through between the target and the finding. */
export function stopsFor(report: Report, f: Finding): Stop[] {
  const chain = chainFor(report, f);
  const stops = (chain?.nodes ?? []).flatMap((id, i) => {
    const node = report.nodes?.[id];
    const label = STOP_LABELS[node?.kind ?? chain?.kinds?.[i] ?? ""];
    return label && node?.value ? [{ label, value: node.value }] : [];
  });
  if (stops.length) return stops;
  const loc = f.location ?? {};
  if (loc.endpoint) return [{ label: "Route", value: loc.endpoint }];
  if (loc.file) return [{ label: "Source", value: loc.line ? `${loc.file}:${loc.line}` : loc.file }];
  return [];
}

export const squadOf = (actor?: string): string => String(actor ?? "").replace(/^agent:/, "");

/** Ties a live event to a squad and, only when that is certain, to one playbook.
 *  Probe events carry no playbook id, so the squad's last named run is remembered. */
export function attribute(active: ActiveRuns, e: LiveEvent, web: WebModel): { active: ActiveRuns; signal?: Signal } {
  const squad = squadOf(e.actor);
  const own = web.threads.filter((t) => t.squad === squad);
  if (!own.length) return { active };
  const data = (e.data && typeof e.data === "object" ? e.data : {}) as Record<string, unknown>;
  const has = (id: unknown): id is string => typeof id === "string" && own.some((t) => t.id === id);

  let next = active;
  if (data.phase === "run_finished") {
    if (active[squad] === data.playbook_id) next = { ...active, [squad]: undefined };
    return { active: next };
  }
  if (data.role || data.phase === "mode_resolved") next = { ...active, [squad]: undefined };
  else if (has(data.playbook_id)) next = { ...active, [squad]: data.playbook_id };

  const running = own.filter(isRunning);
  let thread: string | undefined;
  if (e.kind === "finding" && has(data.type)) thread = data.type;
  else if (has(data.playbook_id)) thread = data.playbook_id;
  else if (running.length < 2) thread = next[squad] ?? running[0]?.id;
  return { active: next, signal: { squad, thread, kind: e.kind } };
}

const WORDS = ["", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten", "Eleven", "Twelve"];
export function headline(broken: number): string {
  if (broken === 0) return "No thread has broken";
  return `${WORDS[broken] ?? broken} thread${broken === 1 ? "" : "s"} broke`;
}

export function squadSummary(threads: Thread[]): string {
  const count = (s: CoverageStatus) => threads.filter((t) => t.status === s).length;
  const total = threads.length;
  if (count("confirmed")) return `${count("confirmed")} of ${total} broke`;
  if (count("potential")) return `${count("potential")} of ${total} potential`;
  const parts: [CoverageStatus, string][] = [
    ["running", "running"], ["ran_failed", "held"], ["run_error", "error"], ["budget_stopped", "budget stop"],
    ["inconclusive", "inconclusive"], ["no_surface", "no surface"], ["not_fired", "not run"],
  ];
  return parts.filter(([s]) => count(s)).slice(0, 2).map(([s, word]) => `${count(s)} ${word}`).join(", ");
}

export function coreLabel(target: string): string {
  try {
    return new URL(target).host || target;
  } catch {
    return target;
  }
}
