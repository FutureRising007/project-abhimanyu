import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { Finding, LiveEvent, Report } from "./types";
import { loadReport, subscribeEvents, isLiveConfigured } from "./api";
import { DEMO_FEED } from "./demo";
import { describeEvent } from "./telemetry";
import { attribute, buildWeb, stopsFor, type ActiveRuns, type WebModel } from "./web/model";
import { ConsoleHeader } from "./components/ConsoleHeader";
import { ProofPanel } from "./components/ProofPanel";
import { ScanList } from "./components/ScanList";
import { Breach } from "./loading/Breach";
import { StartScan } from "./components/StartScan";
import { WebStage, type StageHandle } from "./components/WebStage";

// Scan id to load in live mode (?scan=<id>) is read into reactive component state below
// (NOT a module constant) so query-string / popstate navigation switches scans cleanly.
function readScanIdFromUrl(): string | undefined {
  return new URLSearchParams(window.location.search).get("scan") || undefined;
}

// Explicit demo request (?demo) renders the bundled fixture even when a backend is configured,
// so the sample run stays reachable without starting a real scan.
function readDemoFromUrl(): boolean {
  return new URLSearchParams(window.location.search).has("demo");
}

const EMPTY_WEB: WebModel = { squads: [], threads: [] };

/** The finding with the longest proven path tells the story best, so it opens first. */
function openingFinding(report: Report): Finding | null {
  const depth = (f: Finding) => (f.confidence === "confirmed" ? 10 : 0) + stopsFor(report, f).length;
  return [...report.findings].sort((a, b) => depth(b) - depth(a))[0] ?? null;
}

export default function App() {
  const [report, setReport] = useState<Report | null>(null);
  const [live, setLive] = useState(false);
  const [loadErr, setLoadErr] = useState<string | null>(null);
  // Store the SELECTED FINDING ID (not the object) so the proof panel survives a live
  // report refresh and shows the freshest data for that finding instead of going stale.
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [events, setEvents] = useState<LiveEvent[]>([]);
  const [wsConnected, setWsConnected] = useState(false);
  const [view, setView] = useState<"web" | "list">("web");
  const [replaying, setReplaying] = useState(false);
  const [broken, setBroken] = useState(0);
  const [flight, setFlight] = useState(0);
  const [opening, setOpening] = useState(true); // the loading animation still covers the console
  const pinned = useRef(false); // the user chose a finding, so live updates must not switch away
  const seen = useRef<Set<string> | null>(null);
  const stage = useRef<StageHandle>(null);
  const panel = useRef<HTMLElement>(null);
  const activeRuns = useRef<ActiveRuns>({});
  const mounted = useRef(true);
  const debounceRef = useRef<number | null>(null);
  const reqSeq = useRef(0);
  const [scanId, setScanId] = useState<string | undefined>(readScanIdFromUrl);
  const [demo, setDemo] = useState<boolean>(readDemoFromUrl);

  // Keep ?scan= / ?demo state in sync with browser back/forward (popstate) navigation.
  useEffect(() => {
    const onPopState = () => {
      setScanId(readScanIdFromUrl());
      setDemo(readDemoFromUrl());
    };
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  // Started a scan: move to its live console (?scan=<id>) without a full reload.
  const onStarted = useCallback((id: string) => {
    window.history.pushState(null, "", `?scan=${encodeURIComponent(id)}`);
    setDemo(false);
    setScanId(id);
  }, []);

  // Re-fetch the report without tearing down the WebSocket (the WS effect depends only on
  // `live` and `scanId`, never on `report`, so a refetch never closes/reopens the socket —
  // HIGH-14). `reqSeq` discards out-of-order responses from a previous ?scan= switch.
  const refetch = useCallback(() => {
    const seq = ++reqSeq.current;
    loadReport(scanId).then(({ report, live, error }) => {
      if (!mounted.current || seq !== reqSeq.current) return;
      setReport(report);
      setLive(live);
      setLoadErr(error ?? null);
    });
  }, [scanId]);
  const refetchRef = useRef(refetch);
  refetchRef.current = refetch;

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  // Load on mount AND whenever ?scan= changes: reset per-scan UI state so findings/events
  // from a previous scan never mix into the newly selected scan (LOW-03 #6).
  useEffect(() => {
    setSelectedId(null);
    setReplaying(false);
    pinned.current = false;
    seen.current = null;
    activeRuns.current = {};
    setLoadErr(null);
    setReport(null);
    setOpening(true);
    setEvents([]);
    setWsConnected(false);
    refetch();
  }, [scanId, refetch]);

  const web = useMemo(() => (report ? buildWeb(report) : EMPTY_WEB), [report]);
  const webRef = useRef(web);
  webRef.current = web;

  // Open the best proof first. Later, follow each new live finding unless the user chose one.
  useEffect(() => {
    if (!report) return;
    const fresh = seen.current ? report.findings.find((f) => !seen.current!.has(f.id)) : openingFinding(report);
    seen.current = new Set(report.findings.map((f) => f.id));
    if (fresh && !pinned.current) setSelectedId(fresh.id);
  }, [report]);

  // Live telemetry and refresh. Demo mode has no socket and shows the bundled log instead.
  useEffect(() => {
    if (!live) return;
    const scheduleRefresh = () => {
      if (debounceRef.current !== null) return;
      // Coalesce bursts without postponing refresh indefinitely while a run emits events.
      debounceRef.current = window.setTimeout(() => {
        debounceRef.current = null;
        refetchRef.current();
      }, 400);
    };
    const stop = subscribeEvents(
      scanId,
      (e) => {
        setEvents((xs) => [...xs.slice(-60), e]);
        const { active, signal } = attribute(activeRuns.current, e, webRef.current);
        activeRuns.current = active;
        if (signal) stage.current?.signal(signal);
        if (e.kind === "finding" || e.kind === "status" || e.kind === "error") scheduleRefresh();
      },
      (connected) => {
        setWsConnected(connected);
        if (connected) refetchRef.current(); // catch up state missed while disconnected
      },
    );
    return () => {
      if (debounceRef.current !== null) window.clearTimeout(debounceRef.current);
      debounceRef.current = null;
      setWsConnected(false);
      stop();
    };
  }, [live, scanId]);

  const selected = report?.findings.find((f) => f.id === selectedId) ?? null;
  const thread = web.threads.find((t) => t.id === selected?.type);

  const choose = (f: Finding) => {
    pinned.current = true;
    setSelectedId(f.id);
  };
  // On a narrow screen the proof sits below the whole list, so go to it.
  const chooseFromList = (f: Finding) => {
    choose(f);
    if (window.innerWidth <= 820) requestAnimationFrame(() => panel.current?.scrollIntoView());
  };
  const pickThread = (id: string) => {
    const first = web.threads.find((t) => t.id === id)?.findings[0];
    if (!first) return;
    if (replaying) return setSelectedId(first.id);
    choose(first);
    setFlight((n) => n + 1);
  };
  const changeReplay = (on: boolean) => {
    setReplaying(on);
    if (on) setSelectedId(null);
    else setSelectedId((id) => id ?? (report && openingFinding(report)?.id) ?? null);
  };

  // Live backend configured but no scan chosen (and not the explicit demo): collect a target
  // and authorization instead of silently showing the demo fixture.
  if (isLiveConfigured && !scanId && !demo) {
    return <StartScan onStarted={onStarted} />;
  }

  if (loadErr) {
    return (
      <main className="notice">
        <h1>Live backend unavailable</h1>
        <p>The control-plane did not answer for this scan. No demo data is shown in its place.</p>
        <pre>{loadErr}</pre>
        <p>
          Check that the control-plane is up and the scan id is correct, then reload. Or{" "}
          <a href="?demo">open the bundled demo</a>.
        </p>
      </main>
    );
  }
  const loading = (opening || !report) && (
    <Breach
      key={scanId ?? "demo"} ready={!!report} onDone={() => setOpening(false)}
      label={isLiveConfigured && scanId ? `Opening scan ${scanId.slice(0, 8)}` : "Opening the demo scan"}
    />
  );
  // Both returns keep the loader in the same place, so it runs on when the report arrives.
  if (!report) return <>{null}{loading}</>;

  const counts = report.scoreboard;
  // Chosen at render time so a demo line can never appear in a live scan, even while loading.
  const log = live ? events : DEMO_FEED;
  const last = log[log.length - 1];
  const noSurface = web.threads.filter((thread) => thread.status === "no_surface").length;
  const coverage = `${counts.total} modules, ${counts.not_fired} not run${noSurface ? `, ${noSurface} no surface` : ""}`;
  const status = live && last ? describeEvent(last) : coverage;
  const confirmedThreads = web.threads.filter((t) => t.status === "confirmed").length;
  const header = <ConsoleHeader report={report} threads={web.threads} live={live} connected={wsConnected} broken={view === "web" ? broken : confirmedThreads} />;

  return (<>
    <main className={`console ${view}`}>
      {view === "web" ? (
        <WebStage
          ref={stage} report={report} web={web} selected={selected} flight={flight} panel={panel} replaying={replaying}
          status={status} onPick={pickThread} onBroken={setBroken} onReplaying={changeReplay}
          onListView={() => { setReplaying(false); setView("list"); }}
        >
          {header}
        </WebStage>
      ) : (
        <ScanList web={web} events={log} live={live} selectedId={selected?.id} onSelect={chooseFromList} onWebView={() => setView("web")}>
          {header}
        </ScanList>
      )}
      <ProofPanel ref={panel} report={report} finding={selected} siblings={thread?.findings ?? []} hidden={replaying && !selected} onSelect={choose} />
    </main>
    {loading}
  </>);
}
