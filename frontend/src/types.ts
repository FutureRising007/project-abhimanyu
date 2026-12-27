// Mirror of the control-plane /scans/{id}/report model (control-plane/internal/synth).

export type Confidence = "confirmed" | "potential";
export type CoverageStatus =
  | "confirmed"
  | "potential"
  | "not_fired"
  | "no_surface"
  | "ran_failed"
  | "run_error"
  | "budget_stopped"
  | "inconclusive"
  | "running";

export type RunMode = "direct" | "agent";

export interface Location {
  host?: string;
  endpoint?: string;
  file?: string;
  line?: number;
}

export interface Evidence {
  request?: string;
  response?: string;
  snippet?: string;
  notes?: string;
}

export interface OracleResult {
  oracle: string;
  verdict: "pass" | "fail" | "inconclusive";
  detail?: string;
}

export interface Finding {
  id: string;
  scan_id: string;
  type: string;
  squad: string;
  confidence: Confidence;
  location: Location;
  evidence: Evidence;
  oracle_result?: OracleResult;
  owasp_ref?: string;
  chain_id?: string;
}

export interface Chain {
  nodes: string[]; // node ids, entry -> ... -> finding
  relations: string[];
  kinds: string[];
  finding_id?: string; // findings.id this chain proves (from the Finding graph node) — authoritative join key
}

export interface NodeView {
  kind: string;
  value?: string;
  finding_id?: string; // on Finding nodes: the exact findings.id this node proves
}

export interface ScoreRow {
  playbook: string;
  squad: string;
  owasp_ref?: string;
  status: CoverageStatus;
  termination?: string;
  mode?: RunMode;
  in_flight?: boolean;
}

export interface Scoreboard {
  rows: ScoreRow[];
  by_squad: Record<string, Record<string, number>>;
  total: number;
  confirmed: number;
  potential: number;
  not_fired: number;
  // Run-outcome buckets (HIGH-09 Part B). Optional so an older backend response still parses.
  ran_failed?: number;
  run_error?: number;
  budget_stopped?: number;
  inconclusive?: number;
  running?: number;
}

export interface Totals {
  findings: number;
  confirmed: number;
  potential: number;
  chains: number;
}

export interface Scan {
  id: string;
  target: string;
  status?: string;
  repo_url?: string;
}

export interface Report {
  scan: Scan;
  findings: Finding[];
  chains: Chain[];
  scoreboard: Scoreboard;
  totals: Totals;
  nodes?: Record<string, NodeView>; // id -> label, joined from /graph (or bundled in demo)
}

export interface LiveEvent {
  ts: string;
  actor: string;
  kind: string; // thought | probe | finding | status | error
  scan_id?: string;
  data: unknown;
}
