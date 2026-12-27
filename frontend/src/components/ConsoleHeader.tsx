import { PRODUCT } from "../brand";
import { Mark } from "../loading/Mark";
import type { Report } from "../types";
import { coreLabel, headline, MODE_LABELS, runProgress, type Thread } from "../web/model";

interface Props {
  report: Report;
  threads: Thread[];
  live: boolean;
  connected: boolean;
  broken: number;
}

export function ConsoleHeader({ report, threads, live, connected, broken }: Props) {
  // Only claim LIVE when the report came from the backend and the event socket is open.
  const mode = !live ? "Demo" : connected ? "Live" : "Reconnecting";
  const { scan, totals } = report;
  const { active, modes } = runProgress(threads);
  return (
    <header className="head" data-header>
      <div className="brand">
        <a href="./"><Mark busy={active > 0} />{PRODUCT}</a> <span className={`mode ${mode.toLowerCase()}`}>{mode}</span>
        <span aria-live="polite">{active > 0 && (
          <span className="inflight"><b>{active}</b> in flight</span>
        )}</span>
      </div>
      <h1 aria-live="polite">{headline(broken)}</h1>
      <p>
        {coreLabel(scan.target)}{scan.id && `, scan ${scan.id.slice(0, 8)}`}
        <br />
        {totals.confirmed} confirmed, {totals.potential} potential
      </p>
      {modes.length > 0 && <div className="lane-legend" role="group" aria-label="Recorded execution modes">
        {modes.map(({ mode: runMode, total, finished }) => (
          <span className={`lane-chip ${runMode}`} key={runMode}>
            {MODE_LABELS[runMode]} · {finished}/{total} finished
          </span>
        ))}
      </div>}
    </header>
  );
}
