import { forwardRef, useEffect, useImperativeHandle, useMemo, useRef, useState } from "react";
import type { Finding, Report } from "../types";
import { WebEngine } from "../web/engine";
import { coreLabel, squadLabel, stopsFor, type Signal, type WebModel } from "../web/model";
import { SoundToggle } from "./SoundToggle";

export interface StageHandle {
  signal: (s: Signal) => void;
}
interface Props {
  report: Report;
  web: WebModel;
  selected: Finding | null;
  flight: number; // changes when the user picked a finding and wants to be taken there
  panel: React.RefObject<HTMLElement>;
  replaying: boolean;
  status: string;
  onPick: (thread: string) => void;
  onBroken: (count: number) => void;
  onReplaying: (on: boolean) => void;
  onListView: () => void;
  children: React.ReactNode; // the console heading
}

export const WebStage = forwardRef<StageHandle, Props>(function WebStage(props, ref) {
  const { report, web, selected, flight, panel, replaying, status, onListView, children } = props;
  const stage = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const tags = useRef<HTMLDivElement>(null);
  const engine = useRef<WebEngine | null>(null);
  const latest = useRef(props);
  latest.current = props;
  const [step, setStep] = useState("");
  const [failed, setFailed] = useState(false);

  const stops = useMemo(
    () => new Map(web.threads.filter((t) => t.findings.length).map((t) => {
      const shown = t.findings.find((f) => f.id === selected?.id) ?? t.findings[0];
      return [t.id, stopsFor(report, shown)];
    })),
    [report, web, selected?.id],
  );

  useEffect(() => {
    const threadOf = (id: string) => latest.current.web.threads.find((t) => t.id === id);
    let created: WebEngine;
    try {
      created = new WebEngine(stage.current!, canvas.current!, tags.current!, () => latest.current.panel.current, {
        onPick: (id) => latest.current.onPick(id),
        onBroken: (n) => latest.current.onBroken(n),
        onReplayStep: (id, phase) => {
          const t = threadOf(id);
          if (!t) return;
          if (phase === "break") latest.current.onPick(id);
          setStep(phase === "break" ? `${id}: ${t.status}` : `${squadLabel(t.squad)}: ${t.findings[0]?.location?.endpoint ?? id}`);
        },
        onReplayEnd: () => {
          setStep("");
          latest.current.onReplaying(false);
        },
      });
    } catch (e) {
      console.error("3D web unavailable:", e);
      setFailed(true);
      return;
    }
    engine.current = created;
    return () => {
      created.destroy();
      engine.current = null;
    };
  }, []);

  useEffect(() => {
    engine.current?.setData({ web, findings: report.findings, target: coreLabel(report.scan.target), stops });
  }, [web, report, stops]);

  const flown = useRef(flight);
  useEffect(() => {
    engine.current?.select(selected?.type ?? null, flown.current !== flight);
    flown.current = flight;
  }, [selected?.id, selected?.type, flight]);

  useImperativeHandle(ref, () => ({ signal: (s) => engine.current?.signal(s) }), []);

  const toggleReplay = () => {
    if (replaying) return engine.current?.skip();
    props.onReplaying(true);
    engine.current?.replay();
  };

  return (
    <div className="stage" ref={stage}>
      <canvas ref={canvas} tabIndex={0} aria-label="3D web around the target. Arrow keys orbit, plus and minus zoom. The findings are buttons after this." />
      {children}
      <div ref={tags} />
      <div className="actions">
        {report.findings.length > 0 && !failed && (
          <button type="button" onClick={toggleReplay}>{replaying ? "Skip to end" : "Replay findings"}</button>
        )}
        {!failed && <button type="button" onClick={() => engine.current?.resetView()}>Reset view</button>}
        <button type="button" onClick={onListView}>List view</button>
        <SoundToggle />
      </div>
      <p className="say">{failed ? "This browser cannot draw the web. Use the list view." : step || status}</p>
    </div>
  );
});
