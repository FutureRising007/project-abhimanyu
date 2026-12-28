import { useEffect, useRef, useState } from "react";
import { HOLD_AT, REVEAL_MS, RING_COUNT, STRIKE_MS, breachedAt, strikeTime } from "./formation";
import { drawFormation } from "./drawFormation";
import { PRODUCT, TAGLINE } from "../brand";
import { soundEngine } from "../audio/engine";
import { SoundToggle } from "../components/SoundToggle";
import "./loading.css";

const SLOW_MS = 8000;

interface Props {
  ready: boolean; // the page behind can be shown
  label: string;
  onDone: () => void;
}

/** Full-screen loading: Abhimanyu breaks the Chakravyuha. The last ring only falls when the data is here. */
export function Breach({ ready, label, onDone }: Props) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const latest = useRef({ ready, onDone });
  latest.current = { ready, onDone };
  const [striking, setStriking] = useState(false);
  const [slow, setSlow] = useState(false);

  useEffect(() => {
    const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
    const g = canvas.current!.getContext("2d");
    const began = performance.now();
    let readyAt: number | null = null;
    let skippedAt: number | null = null;
    let lastRing = 0;
    let struck = false;
    let raf = 0;
    const timer = window.setTimeout(() => setSlow(true), SLOW_MS);
    const skip = () => { skippedAt ??= performance.now() - began; };
    const frame = (now: number) => {
      const t = Math.max(0, now - began);
      if (latest.current.ready) readyAt ??= t;
      const strike = strikeTime(readyAt, skippedAt);
      // Without motion, or without a canvas, show the page the moment it is ready.
      if (readyAt !== null && (still || !g || t >= strike + STRIKE_MS + REVEAL_MS)) return latest.current.onDone();
      if (!still) {
        const rings = breachedAt(t, strike);
        while (lastRing < rings && lastRing < RING_COUNT - 1) {
          soundEngine.playRingBreach(lastRing);
          lastRing++;
        }
        if (t >= strike && !struck) {
          struck = true;
          soundEngine.playStrike();
        }
      }
      if (t >= strike) setStriking(true);
      if (g) {
        const { clientWidth: width, clientHeight: height } = canvas.current!;
        const ratio = Math.min(2, devicePixelRatio || 1);
        if (canvas.current!.width !== Math.round(width * ratio) || canvas.current!.height !== Math.round(height * ratio)) {
          canvas.current!.width = Math.round(width * ratio);
          canvas.current!.height = Math.round(height * ratio);
        }
        g.setTransform(ratio, 0, 0, ratio, 0, 0);
        g.clearRect(0, 0, width, height);
        drawFormation({ g, width, height }, still ? HOLD_AT : t, still ? Infinity : strike);
      }
      raf = requestAnimationFrame(frame);
    };
    raf = requestAnimationFrame(frame);
    const inputs = ["pointerdown", "keydown", "wheel"] as const;
    inputs.forEach((e) => window.addEventListener(e, skip, { passive: true }));
    return () => {
      cancelAnimationFrame(raf);
      clearTimeout(timer);
      inputs.forEach((e) => window.removeEventListener(e, skip));
    };
  }, []);

  return (
    <div className={`breach${striking ? " striking" : ""}`}>
      <canvas ref={canvas} aria-hidden="true" />
      <div className="breach-text">
        <p className="slash" data-text={PRODUCT}><span>{PRODUCT}</span></p>
        <p className="tagline">{TAGLINE}</p>
        <p className="breach-status" role="status">{slow && !ready ? "Still waiting for an answer" : label}</p>
      </div>
      <div className="breach-sound">
        <SoundToggle compact />
      </div>
    </div>
  );
}
