// Procedural Web Audio API synthesizer for Abhimanyu.
// Zero external dependencies and zero network requests: every silk pluck, molten fuse,
// cross-thread tear, golden chime, and Chakravyuha ring breach is synthesized live.
import {
  COOLDOWNS_MS,
  type SoundKind,
  canFire,
  impulseSample,
  panForAngle,
  parseSoundPref,
  ringFreq,
  threadFreq,
} from "./profile";

const STORAGE_KEY = "abhimanyu-sound";
const MASTER_GAIN = 0.78;
const AMBIENT_GAIN = 0.028;

interface ActiveFuse {
  stop: (fadeMs?: number) => void;
}

type Listener = () => void;

class SoundEngine {
  private ctx: AudioContext | null = null;
  private master: GainNode | null = null;
  private dry: GainNode | null = null;
  private wet: GainNode | null = null;
  private noiseBuf: AudioBuffer | null = null;
  private ambientGain: GainNode | null = null;
  private ambientWanted = false;
  private enabled = true;
  private unlocked = false;
  private hidden = false;
  private last: Partial<Record<SoundKind, number>> = {};
  private fuses = new Map<string, ActiveFuse>();
  private listeners = new Set<Listener>();
  private gestureAttached = false;

  constructor() {
    this.enabled = this.readPref();
    if (typeof document !== "undefined") {
      this.hidden = document.hidden;
      document.addEventListener("visibilitychange", () => {
        this.hidden = document.hidden;
        this.syncMaster();
        this.syncAmbient();
      });
      this.attachUnlockListeners();
    }
  }

  private readPref(): boolean {
    try {
      return parseSoundPref(typeof localStorage !== "undefined" ? localStorage.getItem(STORAGE_KEY) : null);
    } catch {
      return true;
    }
  }

  private writePref(on: boolean) {
    try {
      localStorage.setItem(STORAGE_KEY, on ? "on" : "off");
    } catch {
      // Storage may be unavailable in private/sandboxed browsing.
    }
  }

  subscribe = (fn: Listener) => {
    this.listeners.add(fn);
    return () => {
      this.listeners.delete(fn);
    };
  };

  private emit() {
    this.listeners.forEach((fn) => fn());
  }

  isEnabled = () => this.enabled;
  isUnlocked = () => this.unlocked;

  /** Toggle audio on/off and persist the preference. Calling this IS a user gesture. */
  toggle = () => {
    this.setEnabled(!this.enabled);
  };

  setEnabled(on: boolean) {
    this.enabled = on;
    this.writePref(on);
    if (on) {
      this.unlock();
      this.syncMaster();
      this.syncAmbient();
      // Subtle tactile tick confirming audio is live.
      this.playConfirmTick();
    } else {
      this.stopFuses();
      this.syncMaster();
      this.syncAmbient();
    }
    this.emit();
  }

  /** Enables or disables the ultra-quiet obsidian room-tone drone while inside the app. */
  setAmbient(on: boolean) {
    this.ambientWanted = on;
    if (on && this.enabled && this.unlocked) this.ensureAmbient();
    this.syncAmbient();
  }

  private attachUnlockListeners() {
    if (this.gestureAttached || typeof window === "undefined") return;
    this.gestureAttached = true;
    const onGesture = () => {
      if (this.enabled) this.unlock();
    };
    window.addEventListener("pointerdown", onGesture, { passive: true });
    window.addEventListener("keydown", onGesture, { passive: true });
  }

  /** Creates/resumes AudioContext on a user gesture. Safe no-op if Web Audio is unavailable. */
  unlock() {
    if (typeof window === "undefined") return;
    const Ctor = window.AudioContext || (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
    if (!Ctor) return;
    if (!this.ctx) {
      try {
        this.ctx = new Ctor();
        this.buildGraph(this.ctx);
      } catch {
        return;
      }
    }
    if (this.ctx.state === "suspended") {
      this.ctx.resume().then(() => {
        if (!this.unlocked && this.ctx?.state === "running") {
          this.unlocked = true;
          this.syncMaster();
          if (this.ambientWanted) this.ensureAmbient();
          this.syncAmbient();
          this.emit();
        }
      }).catch(() => {
        // Blocked until a stronger gesture; listener stays attached.
      });
    } else if (this.ctx.state === "running" && !this.unlocked) {
      this.unlocked = true;
      this.syncMaster();
      if (this.ambientWanted) this.ensureAmbient();
      this.syncAmbient();
      this.emit();
    }
  }

  private buildGraph(ctx: AudioContext) {
    const comp = ctx.createDynamicsCompressor();
    comp.threshold.value = -16;
    comp.knee.value = 18;
    comp.ratio.value = 6;
    comp.attack.value = 0.004;
    comp.release.value = 0.18;

    const warmth = ctx.createBiquadFilter();
    warmth.type = "lowpass";
    warmth.frequency.value = 8800;
    warmth.Q.value = 0.65;

    const master = ctx.createGain();
    master.gain.value = this.enabled && !this.hidden ? MASTER_GAIN : 0;

    const dry = ctx.createGain();
    dry.gain.value = 0.88;

    const wet = ctx.createGain();
    wet.gain.value = 0.34;

    const reverb = ctx.createConvolver();
    reverb.buffer = this.buildImpulse(ctx, 1.55);

    dry.connect(warmth);
    wet.connect(reverb);
    reverb.connect(warmth);
    warmth.connect(comp);
    comp.connect(master);
    master.connect(ctx.destination);

    this.dry = dry;
    this.wet = wet;
    this.master = master;
    this.noiseBuf = this.buildNoiseBuffer(ctx, 1.6);
  }

  private buildImpulse(ctx: AudioContext, seconds: number): AudioBuffer {
    const len = Math.floor(ctx.sampleRate * seconds);
    const buf = ctx.createBuffer(2, len, ctx.sampleRate);
    for (let ch = 0; ch < 2; ch++) {
      const data = buf.getChannelData(ch);
      for (let i = 0; i < len; i++) data[i] = impulseSample(i, len, ch + 1) * 0.55;
    }
    return buf;
  }

  private buildNoiseBuffer(ctx: AudioContext, seconds: number): AudioBuffer {
    const len = Math.floor(ctx.sampleRate * seconds);
    const buf = ctx.createBuffer(1, len, ctx.sampleRate);
    const data = buf.getChannelData(0);
    for (let i = 0; i < len; i++) data[i] = Math.random() * 2 - 1;
    return buf;
  }

  private syncMaster() {
    if (!this.ctx || !this.master) return;
    const target = this.enabled && !this.hidden ? MASTER_GAIN : 0;
    this.master.gain.setTargetAtTime(target, this.ctx.currentTime, 0.035);
  }

  private ensureAmbient() {
    const ctx = this.ctx;
    if (!ctx || !this.dry || this.ambientGain) return;
    const out = ctx.createGain();
    out.gain.value = 0;

    const lp = ctx.createBiquadFilter();
    lp.type = "lowpass";
    lp.frequency.value = 140;
    lp.Q.value = 0.8;

    const root = ctx.createOscillator();
    root.type = "sine";
    root.frequency.value = 36.71; // D1

    const fifth = ctx.createOscillator();
    fifth.type = "triangle";
    fifth.frequency.value = 55.0; // A1
    const fifthGain = ctx.createGain();
    fifthGain.gain.value = 0.32;

    const lfo = ctx.createOscillator();
    lfo.type = "sine";
    lfo.frequency.value = 0.085; // ~11.8s slow obsidian breath
    const lfoDepth = ctx.createGain();
    lfoDepth.gain.value = 42;
    lfo.connect(lfoDepth);
    lfoDepth.connect(lp.frequency);

    root.connect(lp);
    fifth.connect(fifthGain);
    fifthGain.connect(lp);
    lp.connect(out);
    out.connect(this.dry);
    if (this.wet) {
      const send = ctx.createGain();
      send.gain.value = 0.4;
      lp.connect(send);
      send.connect(this.wet);
    }
    root.start();
    fifth.start();
    lfo.start();
    this.ambientGain = out;
  }

  private syncAmbient() {
    if (!this.ctx || !this.ambientGain) return;
    const target = this.enabled && this.ambientWanted && !this.hidden ? AMBIENT_GAIN : 0;
    this.ambientGain.gain.setTargetAtTime(target, this.ctx.currentTime, 0.45);
  }

  /** Gate shared by all triggered voices. Returns the live AudioContext or null. */
  private ready(kind: SoundKind): AudioContext | null {
    if (!this.enabled || this.hidden || !this.ctx || this.ctx.state !== "running" || !this.dry) return null;
    const now = performance.now();
    if (!canFire(this.last[kind] ?? 0, now, COOLDOWNS_MS[kind])) return null;
    this.last[kind] = now;
    return this.ctx;
  }

  private route(ctx: AudioContext, pan: number, wetSend = 0.5): GainNode {
    const input = ctx.createGain();
    if (ctx.createStereoPanner) {
      const panner = ctx.createStereoPanner();
      panner.pan.value = Math.max(-1, Math.min(1, pan));
      input.connect(panner);
      panner.connect(this.dry!);
      if (this.wet && wetSend > 0) {
        const ws = ctx.createGain();
        ws.gain.value = wetSend;
        panner.connect(ws);
        ws.connect(this.wet);
      }
    } else {
      input.connect(this.dry!);
      if (this.wet && wetSend > 0) {
        const ws = ctx.createGain();
        ws.gain.value = wetSend;
        input.connect(ws);
        ws.connect(this.wet);
      }
    }
    return input;
  }

  private noise(ctx: AudioContext, dest: AudioNode, at: number, dur: number, filterType: BiquadFilterType, f0: number, f1: number, q: number, peak: number) {
    if (!this.noiseBuf) return;
    const src = ctx.createBufferSource();
    src.buffer = this.noiseBuf;
    const filt = ctx.createBiquadFilter();
    filt.type = filterType;
    filt.Q.value = q;
    filt.frequency.setValueAtTime(f0, at);
    if (f1 !== f0) filt.frequency.exponentialRampToValueAtTime(Math.max(40, f1), at + dur);
    const g = ctx.createGain();
    g.gain.setValueAtTime(0.0001, at);
    g.gain.linearRampToValueAtTime(peak, at + Math.min(0.008, dur * 0.25));
    g.gain.exponentialRampToValueAtTime(0.0001, at + dur);
    src.connect(filt);
    filt.connect(g);
    g.connect(dest);
    src.start(at, Math.random() * 0.6, dur + 0.02);
  }

  private pluckVoice(ctx: AudioContext, dest: AudioNode, at: number, freq: number, dur: number, peak: number) {
    const body = ctx.createOscillator();
    body.type = "triangle";
    body.frequency.setValueAtTime(freq * 1.018, at);
    body.frequency.exponentialRampToValueAtTime(freq, at + 0.045);

    const over = ctx.createOscillator();
    over.type = "sine";
    over.frequency.setValueAtTime(freq * 2.005, at);

    const lp = ctx.createBiquadFilter();
    lp.type = "lowpass";
    lp.frequency.setValueAtTime(Math.min(4800, freq * 7), at);
    lp.frequency.exponentialRampToValueAtTime(Math.max(240, freq * 1.4), at + dur);
    lp.Q.value = 1.6;

    const g = ctx.createGain();
    g.gain.setValueAtTime(0.0001, at);
    g.gain.linearRampToValueAtTime(peak, at + 0.004);
    g.gain.exponentialRampToValueAtTime(0.0001, at + dur);

    const og = ctx.createGain();
    og.gain.value = 0.28;

    body.connect(lp);
    over.connect(og);
    og.connect(lp);
    lp.connect(g);
    g.connect(dest);

    body.start(at);
    over.start(at);
    body.stop(at + dur + 0.03);
    over.stop(at + dur + 0.03);
  }

  /** Crisp tiny tick when the user turns sound on via the toggle. */
  private playConfirmTick() {
    const ctx = this.ctx;
    if (!ctx || !this.dry || this.hidden) return;
    const t = ctx.currentTime + 0.005;
    const bus = this.route(ctx, 0, 0.28);
    this.pluckVoice(ctx, bus, t, 293.66, 0.16, 0.11);
    this.pluckVoice(ctx, bus, t + 0.05, 440, 0.22, 0.09);
  }

  /** Soft silk-thread pluck on an agent probe or gentle web vibration. */
  playProbe(index: number, count: number, angle = 0, yaw = 0, intensity = 1) {
    const ctx = this.ready("probe");
    if (!ctx) return;
    const t = ctx.currentTime;
    const pan = panForAngle(angle, yaw);
    const bus = this.route(ctx, pan, 0.42);
    const f = threadFreq(index, count);
    const gain = Math.min(0.22, 0.11 * Math.max(0.35, intensity));
    this.pluckVoice(ctx, bus, t, f, 0.34, gain);
    this.noise(ctx, bus, t, 0.022, "bandpass", f * 6, f * 3.5, 2.8, gain * 0.45);
  }

  /** Resonant double-pluck + camera-flight air rush when selecting a thread. */
  playSelect(index: number, count: number, angle = 0, yaw = 0) {
    const ctx = this.ready("select");
    if (!ctx) return;
    const t = ctx.currentTime;
    const pan = panForAngle(angle, yaw);
    const bus = this.route(ctx, pan, 0.52);
    const f = threadFreq(index, count);
    this.pluckVoice(ctx, bus, t, f, 0.52, 0.15);
    this.pluckVoice(ctx, bus, t + 0.045, f * 1.498, 0.58, 0.11);
    // Subtle air rush matching the camera swooping along the thread.
    this.noise(ctx, bus, t, 0.36, "bandpass", 260, 880, 1.4, 0.055);
  }

  /** Soft muted rustle when an entire squad stirs together. */
  playStir() {
    const ctx = this.ready("stir");
    if (!ctx) return;
    const t = ctx.currentTime;
    const bus = this.route(ctx, (Math.random() - 0.5) * 0.6, 0.36);
    this.noise(ctx, bus, t, 0.24, "bandpass", 260, 540, 1.2, 0.055);
    this.pluckVoice(ctx, bus, t + 0.01, 146.83, 0.22, 0.045);
  }

  /** Rising molten fuse sizzle racing from the target core out to the rim. */
  playFuse(key: string, index: number, count: number, durationMs: number, angle = 0, yaw = 0) {
    const ctx = this.ready("fuse");
    if (!ctx) return;
    this.stopFuse(key, 30);

    const dur = Math.max(0.2, Math.min(2.0, durationMs / 1000));
    const t = ctx.currentTime;
    const bus = this.route(ctx, panForAngle(angle, yaw), 0.38);
    const f = threadFreq(index, count);

    // Sizzling spark noise sweeping upward in pitch.
    const noiseSrc = this.noiseBuf ? ctx.createBufferSource() : null;
    const filt = ctx.createBiquadFilter();
    const nGain = ctx.createGain();
    filt.type = "bandpass";
    filt.Q.value = 3.2;
    filt.frequency.setValueAtTime(1050, t);
    filt.frequency.exponentialRampToValueAtTime(4600, t + dur);
    nGain.gain.setValueAtTime(0.0001, t);
    nGain.gain.linearRampToValueAtTime(0.085, t + dur * 0.2);
    nGain.gain.linearRampToValueAtTime(0.14, t + dur);

    // Flicker LFO for real crackling spark movement.
    const lfo = ctx.createOscillator();
    const lfoGain = ctx.createGain();
    lfo.frequency.value = 24;
    lfoGain.gain.value = 0.032;
    lfo.connect(lfoGain);
    lfoGain.connect(nGain.gain);

    // Tightening tension riser underneath the sizzle.
    const riser = ctx.createOscillator();
    const rGain = ctx.createGain();
    riser.type = "sawtooth";
    riser.frequency.setValueAtTime(f * 0.5, t);
    riser.frequency.exponentialRampToValueAtTime(f * 1.12, t + dur);
    const rFilt = ctx.createBiquadFilter();
    rFilt.type = "lowpass";
    rFilt.frequency.setValueAtTime(f * 1.3, t);
    rFilt.frequency.exponentialRampToValueAtTime(f * 4.5, t + dur);
    rGain.gain.setValueAtTime(0.0001, t);
    rGain.gain.linearRampToValueAtTime(0.075, t + dur * 0.85);
    rGain.gain.linearRampToValueAtTime(0.095, t + dur);

    if (noiseSrc) {
      noiseSrc.buffer = this.noiseBuf!;
      noiseSrc.loop = true;
      noiseSrc.connect(filt);
      filt.connect(nGain);
      nGain.connect(bus);
      noiseSrc.start(t);
    }
    riser.connect(rFilt);
    rFilt.connect(rGain);
    rGain.connect(bus);
    riser.start(t);
    lfo.start(t);

    let stopped = false;
    const stop = (fadeMs = 45) => {
      if (stopped) return;
      stopped = true;
      const now = ctx.currentTime;
      const fSec = Math.max(0.01, fadeMs / 1000);
      nGain.gain.cancelScheduledValues(now);
      nGain.gain.setValueAtTime(Math.max(0.0001, nGain.gain.value), now);
      nGain.gain.exponentialRampToValueAtTime(0.0001, now + fSec);
      rGain.gain.cancelScheduledValues(now);
      rGain.gain.setValueAtTime(Math.max(0.0001, rGain.gain.value), now);
      rGain.gain.exponentialRampToValueAtTime(0.0001, now + fSec);
      const end = now + fSec + 0.03;
      try { noiseSrc?.stop(end); } catch { /* already stopped */ }
      try { riser.stop(end); } catch { /* already stopped */ }
      try { lfo.stop(end); } catch { /* already stopped */ }
      this.fuses.delete(key);
    };

    const timer = window.setTimeout(() => stop(60), dur * 1000 + 80);
    this.fuses.set(key, {
      stop: (fadeMs) => {
        window.clearTimeout(timer);
        stop(fadeMs);
      },
    });
  }

  stopFuse(key: string, fadeMs = 45) {
    this.fuses.get(key)?.stop(fadeMs);
  }

  stopFuses() {
    [...this.fuses.values()].forEach((f) => f.stop(40));
    this.fuses.clear();
  }

  /**
   * Confirmed break = visceral sub-drop + silk whip-snap + staggered tearing cross-threads + ember tail.
   * Potential break = warm, suspenseful golden bell chime (the web holds).
   */
  playBreak(key: string, index: number, count: number, potential: boolean, angle = 0, yaw = 0) {
    this.stopFuse(key, 25);
    const kind: SoundKind = potential ? "pot" : "break";
    const ctx = this.ready(kind);
    if (!ctx) return;

    const t = ctx.currentTime;
    const pan = panForAngle(angle, yaw);
    const f = threadFreq(index, count);

    if (potential) {
      // Golden warning bell: warm, glassy, hovering — unmistakably NOT a tear.
      const bus = this.route(ctx, pan, 0.72);
      const ratios = [
        { r: 1.0, a: 0.16, d: 1.15 },
        { r: 2.002, a: 0.07, d: 0.85 },
        { r: 3.01, a: 0.032, d: 0.55 },
      ];
      for (const { r, a, d } of ratios) {
        const osc = ctx.createOscillator();
        osc.type = "sine";
        osc.frequency.setValueAtTime(f * r, t);
        const g = ctx.createGain();
        g.gain.setValueAtTime(0.0001, t);
        g.gain.linearRampToValueAtTime(a, t + 0.012);
        g.gain.exponentialRampToValueAtTime(0.0001, t + d);
        osc.connect(g);
        g.connect(bus);
        osc.start(t);
        osc.stop(t + d + 0.04);
      }
      // Faint shimmer dust.
      this.noise(ctx, bus, t, 0.18, "highpass", 3400, 5200, 0.8, 0.025);
      return;
    }

    // Confirmed breach detonation.
    const bus = this.route(ctx, pan, 0.58);

    // 1. Deep sub-bass impact thump.
    const sub = ctx.createOscillator();
    sub.type = "sine";
    sub.frequency.setValueAtTime(148, t);
    sub.frequency.exponentialRampToValueAtTime(34, t + 0.24);
    const subG = ctx.createGain();
    subG.gain.setValueAtTime(0.0001, t);
    subG.gain.linearRampToValueAtTime(0.56, t + 0.006);
    subG.gain.exponentialRampToValueAtTime(0.0001, t + 0.58);
    sub.connect(subG);
    subG.connect(bus);
    sub.start(t);
    sub.stop(t + 0.62);

    // 2. Crisp silk-snap whip crack at the rim.
    this.noise(ctx, bus, t, 0.045, "bandpass", 2500, 680, 2.2, 0.44);
    this.pluckVoice(ctx, bus, t, f * 1.5, 0.16, 0.24);

    // 3. Staggered tearing cross-threads panning across both sides of the gap.
    const tears = [
      { delay: 0.042, offset: -0.28, mult: 1.18 },
      { delay: 0.095, offset: 0.3, mult: 0.88 },
      { delay: 0.155, offset: -0.14, mult: 0.72 },
    ];
    for (const tear of tears) {
      const tb = this.route(ctx, Math.max(-0.9, Math.min(0.9, pan + tear.offset)), 0.55);
      const at = t + tear.delay;
      this.noise(ctx, tb, at, 0.032, "bandpass", 3200 * tear.mult, 950, 2.6, 0.2);
      this.pluckVoice(ctx, tb, at, f * tear.mult, 0.19, 0.11);
    }

    // 4. Molten ember / ash tail.
    this.noise(ctx, bus, t + 0.02, 0.72, "bandpass", 1800, 420, 0.9, 0.13);
  }

  /** Low bow swell pulling the web taut when replaying recorded findings. */
  playReplayStart() {
    const ctx = this.ready("replay");
    if (!ctx) return;
    const t = ctx.currentTime;
    const bus = this.route(ctx, 0, 0.65);
    const lp = ctx.createBiquadFilter();
    lp.type = "lowpass";
    lp.frequency.setValueAtTime(160, t);
    lp.frequency.exponentialRampToValueAtTime(680, t + 0.42);
    lp.frequency.exponentialRampToValueAtTime(220, t + 0.72);
    const g = ctx.createGain();
    g.gain.setValueAtTime(0.0001, t);
    g.gain.linearRampToValueAtTime(0.16, t + 0.36);
    g.gain.exponentialRampToValueAtTime(0.0001, t + 0.74);
    lp.connect(g);
    g.connect(bus);
    for (const freq of [73.42, 110.0]) {
      const o = ctx.createOscillator();
      o.type = "sawtooth";
      o.frequency.value = freq;
      o.connect(lp);
      o.start(t);
      o.stop(t + 0.78);
    }
  }

  /** Sharp ascending metallic spear-ring cut for Chakravyuha rings 1..6. */
  playRingBreach(ringIndex: number) {
    const ctx = this.ready("ring");
    if (!ctx) return;
    const t = ctx.currentTime;
    const pan = ((ringIndex % 2 === 0 ? -1 : 1) * (0.28 + ringIndex * 0.04));
    const bus = this.route(ctx, pan, 0.48);
    const f = ringFreq(ringIndex);

    // Non-harmonic metallic pair for spear-ring shimmer.
    const car = ctx.createOscillator();
    car.type = "triangle";
    car.frequency.setValueAtTime(f, t);
    const metal = ctx.createOscillator();
    metal.type = "sine";
    metal.frequency.setValueAtTime(f * 2.41, t);
    const mg = ctx.createGain();
    mg.gain.setValueAtTime(0.0001, t);
    mg.gain.linearRampToValueAtTime(0.09, t + 0.004);
    mg.gain.exponentialRampToValueAtTime(0.0001, t + 0.28);

    const g = ctx.createGain();
    g.gain.setValueAtTime(0.0001, t);
    g.gain.linearRampToValueAtTime(0.14, t + 0.004);
    g.gain.exponentialRampToValueAtTime(0.0001, t + 0.42);

    car.connect(g);
    metal.connect(mg);
    g.connect(bus);
    mg.connect(bus);
    car.start(t);
    metal.start(t);
    car.stop(t + 0.46);
    metal.stop(t + 0.32);

    // Crisp blade air slice.
    this.noise(ctx, bus, t, 0.075, "highpass", 3600, 1500, 1.4, 0.14);
  }

  /** Final Chakravyuha shatter: blade flash + deep war-drum/gong boom. */
  playStrike() {
    const ctx = this.ready("strike");
    if (!ctx) return;
    const t = ctx.currentTime;
    const bus = this.route(ctx, 0, 0.72);

    // War-drum body.
    const drum = ctx.createOscillator();
    drum.type = "sine";
    drum.frequency.setValueAtTime(106, t);
    drum.frequency.exponentialRampToValueAtTime(32, t + 0.34);
    const dg = ctx.createGain();
    dg.gain.setValueAtTime(0.0001, t);
    dg.gain.linearRampToValueAtTime(0.55, t + 0.008);
    dg.gain.exponentialRampToValueAtTime(0.0001, t + 1.15);
    drum.connect(dg);
    dg.connect(bus);
    drum.start(t);
    drum.stop(t + 1.2);

    // Dark gong / bronze bloom (D2 + A2 + F#3).
    for (const [freq, amp, dur] of [[73.42, 0.12, 1.7], [110.0, 0.075, 1.5], [185.0, 0.045, 1.25]] as const) {
      const o = ctx.createOscillator();
      o.type = "triangle";
      o.frequency.setValueAtTime(freq, t);
      const lp = ctx.createBiquadFilter();
      lp.type = "lowpass";
      lp.frequency.setValueAtTime(freq * 6, t);
      lp.frequency.exponentialRampToValueAtTime(freq * 1.4, t + dur);
      const g = ctx.createGain();
      g.gain.setValueAtTime(0.0001, t);
      g.gain.linearRampToValueAtTime(amp, t + 0.025);
      g.gain.exponentialRampToValueAtTime(0.0001, t + dur);
      o.connect(lp);
      lp.connect(g);
      g.connect(bus);
      o.start(t);
      o.stop(t + dur + 0.05);
    }

    // Blade slash burst.
    this.noise(ctx, bus, t, 0.16, "bandpass", 4200, 900, 1.6, 0.28);
  }
}

export const soundEngine = new SoundEngine();
