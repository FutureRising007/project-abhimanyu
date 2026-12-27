// Turns a control-plane event into one readable, credential-free line.
import type { LiveEvent } from "./types";

const SENSITIVE_ARG = /pass(word)?|token|secret|authorization|cookie|api[_-]?key/i;
const MAX_ERROR = 120;
const MAX_ARGS = 90;
const cap = (s: string, max: number) => (s.length > max ? `${s.slice(0, max)}…` : s);

/** Masks token-like text so a crash message never shows a credential. */
export function redact(s: string): string {
  return cap(
    s.replace(/Bearer\s+[A-Za-z0-9._-]+/gi, "Bearer <redacted>").replace(/\b[A-Fa-f0-9]{24,}\b/g, "<redacted>"),
    MAX_ERROR,
  );
}

const hideSecrets = (key: string, value: unknown) => (SENSITIVE_ARG.test(key) ? "<redacted>" : value);

function summarizeArgs(args: unknown): string {
  if (!args || typeof args !== "object") return "";
  const parts = Object.entries(args as Record<string, unknown>).map(([k, v]) => {
    if (SENSITIVE_ARG.test(k)) return `${k}=<redacted>`;
    return `${k}=${v && typeof v === "object" ? JSON.stringify(v, hideSecrets) : String(v)}`;
  });
  return cap(parts.join(" "), MAX_ARGS);
}

export function describeTermination(reason: string): string {
  return reason === "no_probe" ? "Agent stopped before running a probe" : reason.replace(/_/g, " ");
}

function message(data: any): string {
  if (typeof data === "string") return data;
  if (!data || typeof data !== "object") return "";
  if (data.type) return `${data.type} (${data.confidence || "unknown"})`;
  if (data.tool) return data.error ? `${data.tool} failed: ${redact(String(data.error))}` : `${data.tool} ${summarizeArgs(data.args)}`.trim();
  if (data.error) return `error: ${redact(String(data.error))}`;
  if (data.role) return `routed to ${data.role}`;
  if (data.phase === "mode_resolved") {
    const why = data.fallback_reason ? `, fallback: ${redact(String(data.fallback_reason))}` : "";
    return `mode ${data.requested_mode || "?"} to ${data.mode || "?"}${why}`;
  }
  if (data.phase === "run_finished" && typeof data.termination === "string") {
    return describeTermination(data.termination);
  }
  const text = data.detail || data.text || data.narrative;
  if (text) return String(text);
  if (data.phase) return `${String(data.phase).replace(/_/g, " ")}${data.reason ? ` (${redact(String(data.reason))})` : ""}`;
  return Object.keys(data).length ? redact(JSON.stringify(data)) : "";
}

export function describeEvent(e: LiveEvent): string {
  const who = String(e.actor ?? "").replace(/^agent:/, "");
  const text = message(e.data);
  return text ? `${who}: ${text}` : who;
}

export function localTime(ts?: string): string {
  const d = new Date(ts ?? "");
  return isNaN(d.getTime()) ? "" : d.toLocaleTimeString();
}
