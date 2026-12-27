import type { Chain, LiveEvent, NodeView, Report } from "./types";
import { DEMO_REPORT } from "./demo";
import { buildScanRequest } from "./scanStart";

// The control-plane base URL. Configure at deploy time via VITE_CP_BASE; empty means
// "demo mode" (render the bundled fixture, no backend needed).
const CP_BASE = (import.meta as any).env?.VITE_CP_BASE?.replace(/\/$/, "") ?? "";

export interface LoadResult {
  report: Report | null;
  live: boolean; // true only when fetched from a backend OK
  error?: string; // set when live mode was requested but the fetch failed
}

/** Load the synthesis report.
 *  - Demo mode (no VITE_CP_BASE or no ?scan): render the bundled fixture.
 *  - Live mode OK: render the backend report (+ /graph node labels).
 *  - Live mode FAILED: return an error (NOT the demo fixture) so the console can say
 *    "live backend unavailable" honestly instead of passing a fixture off as live data. */
export async function loadReport(scanId?: string): Promise<LoadResult> {
  if (!CP_BASE || !scanId) return { report: normalizeReport(DEMO_REPORT), live: false };
  try {
    const rep: Report = normalizeReport(await fetchJSON(`${CP_BASE}/scans/${encodeURIComponent(scanId)}/report`));
    if (!rep.nodes) rep.nodes = await loadNodeLabels(scanId, rep.chains);
    return { report: rep, live: true };
  } catch (e) {
    console.warn("live report unavailable:", e);
    return { report: null, live: false, error: e instanceof Error ? e.message : String(e) };
  }
}

// Coalesce any null/missing arrays the backend may emit (empty Go slices marshal to
// null on older builds; a recon-only or clean scan has no findings/chains) so no
// component ever calls .map()/.find() on null and white-screens the console.
function normalizeReport(rep: any): Report {
  const sb = rep?.scoreboard ?? {};
  return {
    ...rep,
    scan: rep?.scan && typeof rep.scan === "object" ? rep.scan : { id: "", target: "unknown", status: "unknown" },
    findings: Array.isArray(rep?.findings) ? rep.findings : [],
    chains: Array.isArray(rep?.chains) ? rep.chains : [],
    scoreboard: {
      ...sb,
      rows: Array.isArray(sb.rows) ? sb.rows : [],
      by_squad: sb.by_squad ?? {},
      total: sb.total ?? 0,
      confirmed: sb.confirmed ?? 0,
      potential: sb.potential ?? 0,
      not_fired: sb.not_fired ?? 0,
      ran_failed: sb.ran_failed ?? 0,
      run_error: sb.run_error ?? 0,
      budget_stopped: sb.budget_stopped ?? 0,
      inconclusive: sb.inconclusive ?? 0,
      running: sb.running ?? 0,
    },
    totals: rep?.totals ?? { findings: 0, confirmed: 0, potential: 0, chains: 0 },
  } as Report;
}

async function loadNodeLabels(scanId: string, chains: Chain[]): Promise<Record<string, NodeView>> {
  try {
    const g = await fetchJSON(`${CP_BASE}/scans/${encodeURIComponent(scanId)}/graph`);
    const want = new Set<string>();
    chains.forEach((c) => c.nodes.forEach((n) => want.add(n)));
    const map: Record<string, NodeView> = {};
    for (const n of g.nodes ?? []) {
      if (want.has(n.id)) {
        map[n.id] = { kind: n.kind, value: n.value, finding_id: n.attrs?.finding_id };
      }
    }
    return map;
  } catch {
    return {};
  }
}

async function fetchJSON(url: string): Promise<any> {
  const r = await fetch(url, { headers: { Accept: "application/json" } });
  if (!r.ok) throw new Error(`${url} -> HTTP ${r.status}`);
  return r.json();
}

/** Subscribe to the control-plane WebSocket telemetry for a scan. Returns a closer.
 *  Reconnects with capped exponential backoff if the socket drops mid-scan, so the
 *  live ticker recovers instead of going permanently silent. No-op in demo mode. */
export function subscribeEvents(
  scanId: string | undefined,
  onEvent: (e: LiveEvent) => void,
  onStatus?: (connected: boolean) => void,
): () => void {
  if (!CP_BASE || !scanId) return () => {};
  // Build an ABSOLUTE ws:// or wss:// URL even when CP_BASE is a relative path like '/api'
  // (new WebSocket('/api/ws/...') throws SyntaxError synchronously).
  const u = new URL(CP_BASE, window.location.origin);
  u.protocol = u.protocol === "https:" ? "wss:" : "ws:";
  const wsPath = u.pathname.replace(/\/$/, "");
  const url = `${u.protocol}//${u.host}${wsPath}/ws/scan/${encodeURIComponent(scanId)}`;
  let ws: WebSocket | null = null;
  let closed = false;
  let attempt = 0;
  let timer: ReturnType<typeof setTimeout> | null = null;

  const connect = () => {
    if (closed) return;
    try {
      ws = new WebSocket(url);
    } catch (e) {
      console.warn("ws unavailable:", e);
      schedule();
      return;
    }
    ws.onopen = () => {
      attempt = 0; // reset backoff once a connection succeeds
      onStatus?.(true);
    };
    ws.onmessage = (m) => {
      let parsed: unknown;
      try {
        parsed = JSON.parse(m.data);
      } catch {
        console.warn("ignoring non-JSON websocket frame");
        return; // only catch parse errors — never silently swallow onEvent handler bugs
      }
      if (
        !parsed ||
        typeof parsed !== "object" ||
        typeof (parsed as LiveEvent).kind !== "string" ||
        typeof (parsed as LiveEvent).ts !== "string"
      ) {
        console.warn("ignoring malformed websocket event shape");
        return;
      }
      onEvent(parsed as LiveEvent);
    };
    ws.onclose = () => {
      onStatus?.(false);
      schedule();
    };
    ws.onerror = () => {
      // onclose fires after onerror; let schedule() run there to avoid double timers.
      try {
        ws?.close();
      } catch {
        /* already closing */
      }
    };
  };

  const schedule = () => {
    if (closed || timer) return;
    const delay = Math.min(1000 * 2 ** attempt, 15000); // 1s,2s,4s,… capped at 15s
    attempt += 1;
    timer = setTimeout(() => {
      timer = null;
      connect();
    }, delay);
  };

  connect();
  return () => {
    closed = true;
    if (timer) clearTimeout(timer);
    ws?.close();
  };
}

export const isLiveConfigured = Boolean(CP_BASE);

export interface CreateScanResult {
  scanId: string;
  status: string;
  reconQueued: boolean;
  warning?: string;
}

/** Create and authorize a scan on the control-plane. `authorized` is the operator's explicit
 *  confirmation that they own or may test the target; the backend refuses the scan without it.
 *  Throws (with the backend's error message) when no backend is configured or the call fails. */
export async function createScan(
  target: string,
  authorized: boolean,
  attestation?: string,
): Promise<CreateScanResult> {
  if (!CP_BASE) throw new Error("No control-plane configured (set VITE_CP_BASE).");
  const req = buildScanRequest(CP_BASE, target, authorized, attestation);
  const r = await fetch(req.url, { method: req.method, headers: req.headers, body: req.body });
  let data: any = {};
  try {
    data = await r.json();
  } catch {
    /* non-JSON body: fall through to a status-based error below */
  }
  if (!r.ok) throw new Error(data?.error || `Scan request failed (HTTP ${r.status}).`);
  if (!data?.scan_id) throw new Error("Backend did not return a scan id.");
  return {
    scanId: data.scan_id,
    status: data.status ?? "created",
    reconQueued: Boolean(data.recon_queued),
    warning: data.warning,
  };
}
