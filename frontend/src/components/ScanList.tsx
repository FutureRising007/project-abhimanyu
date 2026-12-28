import type { Finding, LiveEvent } from "../types";
import { isRunning, MODE_LABELS, STATUS_LABELS, squadSummary, type SquadArc, type WebModel } from "../web/model";
import { describeEvent, describeTermination, localTime } from "../telemetry";
import { SoundToggle } from "./SoundToggle";

interface Props {
  web: WebModel;
  events: LiveEvent[]; // oldest first
  live: boolean;
  selectedId?: string;
  onSelect: (f: Finding) => void;
  onWebView: () => void;
  children: React.ReactNode;
}

const where = (f: Finding) => f.location?.endpoint || f.location?.file || f.location?.host || "No location recorded";

/** The same scan as plain text: every module, finding and event without the 3D web. */
export function ScanList({ web, events, live, selectedId, onSelect, onWebView, children }: Props) {
  // Squads that found something come first, so proof is not buried under quiet modules.
  const found = (s: SquadArc) => web.threads.slice(s.from, s.from + s.count).reduce((n, t) => n + t.findings.length, 0);
  const squads = [...web.squads].sort((a, b) => found(b) - found(a));
  return (
    <div className="modules">
      {children}
      <div className="actions">
        <button type="button" onClick={onWebView}>3D view</button>
        <SoundToggle />
      </div>
      {web.squads.length === 0 && <p>No modules reported for this scan yet.</p>}
      {squads.map((s) => {
        const threads = web.threads.slice(s.from, s.from + s.count);
        return (
          <section key={s.id}>
            <h2>{s.label} <span>{squadSummary(threads)}</span></h2>
            <ul>
              {threads.map((t) => (
                <li key={t.id} className={t.status}>
                  <div className="module" title={t.owasp}>
                    <b>{t.id}</b>
                    <span title={t.status === "no_surface" ? "No matching surface was reported" : undefined}>
                      {t.status === "run_error" && <span aria-hidden="true">⚠ </span>}
                      {STATUS_LABELS[t.status] ?? t.status}
                    </span>
                  </div>
                  {(t.mode || (isRunning(t) && t.status !== "running")) && (
                    <small className="module-run">
                      {t.mode && MODE_LABELS[t.mode]}{t.mode && isRunning(t) && t.status !== "running" && " · "}
                      {isRunning(t) && t.status !== "running" && "Latest run in flight"}
                    </small>
                  )}
                  {t.termination && !["completed", "concluded"].includes(t.termination) && (
                    <small>Run ended · {describeTermination(t.termination)}</small>
                  )}
                  {t.findings.map((f) => (
                    <button type="button" key={f.id} aria-pressed={f.id === selectedId} onClick={() => onSelect(f)}>
                      {where(f)}<span>{f.confidence}</span>
                    </button>
                  ))}
                </li>
              ))}
            </ul>
          </section>
        );
      })}
      <section>
        <h2>Agent activity <span>{live ? "Live" : "Demo log"}</span></h2>
        {events.length === 0 && <p>Waiting for the first event.</p>}
        <ol className="activity">
          {[...events].reverse().map((e, i) => (
            <li key={events.length - i}><span>{e.kind}</span>{describeEvent(e)}<time>{localTime(e.ts)}</time></li>
          ))}
        </ol>
      </section>
    </div>
  );
}
