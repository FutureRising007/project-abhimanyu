import { useSyncExternalStore } from "react";
import { soundEngine } from "../audio/engine";

interface Props {
  compact?: boolean;
  className?: string;
}

/** Accessible sound toggle synchronized across Landing, Breach loader, and Console. */
export function SoundToggle({ compact = false, className = "" }: Props) {
  const on = useSyncExternalStore(soundEngine.subscribe, soundEngine.isEnabled, () => true);

  return (
    <button
      type="button"
      className={`sound-toggle${compact ? " compact" : ""}${className ? ` ${className}` : ""}`}
      aria-pressed={on}
      aria-label={on ? "Mute sound effects" : "Unmute sound effects"}
      title={on ? "Sound on (click to mute)" : "Sound muted (click to enable)"}
      onPointerDown={(e) => e.stopPropagation()}
      onClick={(e) => {
        e.stopPropagation();
        soundEngine.toggle();
      }}
    >
      <svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true">
        <path
          d="M11 5 6.5 9H3v6h3.5L11 19V5z"
          fill="currentColor"
        />
        {on ? (
          <>
            <path d="M15.2 8.8a4.5 4.5 0 0 1 0 6.4" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
            <path d="M18.3 5.7a9 9 0 0 1 0 12.6" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
          </>
        ) : (
          <path d="M16 9l5 6m0-6-5 6" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
        )}
      </svg>
      <span className="sound-label">{on ? "Sound" : "Muted"}</span>
    </button>
  );
}
