// What the landing page's web does at each scroll stop. Uses the bundled demo scan.
export interface Stage {
  id: string;
  breaks: string[]; // threads that burn when this stage is reached
  focus?: string; // thread the camera turns to
  view: "wide" | "all" | "follow" | "close" | "watch" | "above";
}

export const STAGES: Stage[] = [
  { id: "top", breaks: [], view: "wide" },
  { id: "probe", breaks: [], focus: "sqli-auth-bypass", view: "all" },
  { id: "break", breaks: ["sqli-auth-bypass"], focus: "sqli-auth-bypass", view: "follow" },
  { id: "verdict", breaks: [], focus: "sqli-auth-bypass", view: "close" },
  { id: "potential", breaks: ["dependency-vuln"], focus: "dependency-vuln", view: "watch" },
  { id: "record", breaks: ["bola-cross-tenant", "cred-default", "path-traversal"], view: "above" },
];

export const brokenAt = (stage: number): string[] => STAGES.slice(0, stage + 1).flatMap((s) => s.breaks);

const FULLY_IN = 0.97; // share of the screen height above which a text's end counts as visible
const WELL_IN = 0.45; // the same for the start of a text that is taller than the screen

/** The last stage whose text the visitor can already read. Nothing plays before its text. */
export function stageAt(texts: { top: number; bottom: number }[], height: number): number {
  const ready = texts.map((t) => t.bottom <= height * FULLY_IN || t.top <= height * WELL_IN);
  return Math.max(0, ready.lastIndexOf(true));
}

/** The bare address is the landing page. A scan link, ?demo, or ?start opens the console
 *  (?start shows the scan-start form). */
export function routeFor(search: string): "landing" | "console" {
  const query = new URLSearchParams(search);
  return query.get("scan") || query.has("demo") || query.has("start") ? "console" : "landing";
}
