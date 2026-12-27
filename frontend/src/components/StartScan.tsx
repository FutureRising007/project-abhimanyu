import { useState, type FormEvent } from "react";
import { Mark } from "../loading/Mark";
import { createScan } from "../api";
import { normalizeTarget, scanCreatedNotice } from "../scanStart";

/** The scan-start view: the operator provides a target, explicitly confirms authorization, and
 *  starts the scan. On success the parent switches to the live console for the new scan id.
 *  This replaces the old flow of pasting a scan id for a scan created out of band. */
export function StartScan({ onStarted }: { onStarted: (scanId: string) => void }) {
  const [target, setTarget] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [attestation, setAttestation] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [created, setCreated] = useState<ReturnType<typeof scanCreatedNotice>>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    const norm = normalizeTarget(target);
    if (norm.error) {
      setError(norm.error);
      return;
    }
    const url = norm.url;
    if (!authorized) {
      setError("Confirm you own or are authorized to test this target.");
      return;
    }
    setBusy(true);
    try {
      const res = await createScan(url, true, attestation);
      const notice = scanCreatedNotice(res.scanId, res.reconQueued);
      if (notice) {
        setCreated(notice);
        setBusy(false);
      } else {
        onStarted(res.scanId);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  };

  if (created) {
    return (
      <main className="notice start">
        <h1>Scan record created</h1>
        <p role="status">{created.message}</p>
        <a href={created.reportHref}>Open scan record</a>
      </main>
    );
  }

  return (
    <main className="notice start">
      <h1>Create a scan</h1>
      <p>
        Enter a target you own or are authorized to test. The swarm reaches only this target —
        requests to anything else are dropped by the scope proxy.
      </p>
      <form onSubmit={submit}>
        <label htmlFor="target">Target URL</label>
        <input
          id="target"
          type="text"
          inputMode="url"
          autoComplete="off"
          placeholder="https://your-app.example.com"
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          disabled={busy}
        />

        <label htmlFor="attestation">Authorization note (optional)</label>
        <input
          id="attestation"
          type="text"
          autoComplete="off"
          placeholder="e.g. staging owned by my team; engagement #1234"
          value={attestation}
          onChange={(e) => setAttestation(e.target.value)}
          disabled={busy}
        />

        <label className="consent">
          <input
            type="checkbox"
            checked={authorized}
            onChange={(e) => setAuthorized(e.target.checked)}
            disabled={busy}
          />
          <span>I own this target or am authorized to security-test it.</span>
        </label>

        {error && <p className="err" role="alert">{error}</p>}

        <button type="submit" disabled={busy || !target.trim() || !authorized}>
          {busy && <Mark busy />} {busy ? "Creating the scan" : "Create scan"}
        </button>
      </form>
      <p className="muted">
        Looking for the sample run? <a href="?demo">Open the bundled demo.</a>
      </p>
    </main>
  );
}
