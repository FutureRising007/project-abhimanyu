import { forwardRef } from "react";
import type { Finding, Report } from "../types";
import { squadLabel, stopsFor } from "../web/model";

interface Props {
  report: Report;
  finding: Finding | null;
  siblings: Finding[]; // findings on the same thread, oldest first
  hidden: boolean;
  onSelect: (f: Finding) => void;
}

function Block({ title, text }: { title: string; text?: string }) {
  if (!text) return null;
  return (
    <>
      <h3>{title}</h3>
      <pre tabIndex={0}>{text}</pre>
    </>
  );
}

export const ProofPanel = forwardRef<HTMLElement, Props>(function ProofPanel({ report, finding, siblings, hidden, onSelect }, ref) {
  if (!finding) {
    return (
      <section className="proof" ref={ref} aria-label="Recorded proof" hidden={hidden}>
        <h2>No findings recorded</h2>
        <p>Proof appears here as soon as an agent records a finding for this scan.</p>
      </section>
    );
  }
  // A malformed finding may omit nested objects; defaults keep the panel readable.
  const evidence = finding.evidence ?? {};
  const oracle = finding.oracle_result;
  const captured = Boolean(evidence.request || evidence.response || evidence.snippet);
  const at = siblings.findIndex((f) => f.id === finding.id);
  const confidence = finding.confidence === "confirmed" ? "Confirmed" : "Potential";

  return (
    <section className={`proof ${finding.confidence}`} ref={ref} aria-label="Recorded proof" hidden={hidden}>
      <div className="conf">{confidence}, {squadLabel(finding.squad)}</div>
      <h2>{finding.type}</h2>
      {siblings.length > 1 && (
        <div className="siblings">
          <button type="button" disabled={at <= 0} onClick={() => onSelect(siblings[at - 1])}>Previous</button>
          <span>{at + 1} of {siblings.length}</span>
          <button type="button" disabled={at >= siblings.length - 1} onClick={() => onSelect(siblings[at + 1])}>Next</button>
        </div>
      )}
      <dl>
        {stopsFor(report, finding).map((s, i) => (
          <div key={i}><dt>{s.label}</dt><dd>{s.value}</dd></div>
        ))}
        {finding.owasp_ref && <div><dt>Class</dt><dd>{finding.owasp_ref}</dd></div>}
      </dl>
      <Block title="Sent" text={evidence.request} />
      <Block title="Came back" text={evidence.response} />
      <Block title="Evidence" text={evidence.snippet} />
      {!captured && <p>No exchange was captured. This finding comes from detection or source analysis.</p>}
      {oracle && (
        <>
          <div className="oracle"><span>{oracle.oracle}</span><span>{oracle.verdict}</span></div>
          {oracle.detail && <p>{oracle.detail}</p>}
        </>
      )}
      {evidence.notes && <><h3>Agent note</h3><p>{evidence.notes}</p></>}
      <small>
        {captured && "Recorded proof, not a live re-run. "}
        {oracle && "The verdict comes from a non-LLM oracle."}
      </small>
    </section>
  );
});
