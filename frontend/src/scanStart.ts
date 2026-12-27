// Pure helpers for the scan-start flow (target validation + request building), kept out of the
// React component so they can be unit-tested without a DOM.

export interface ScanRequestInit {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string;
}

// A flat result (not a discriminated union) so callers work without type narrowing, which is
// unreliable under this project's non-strict tsconfig. `error` is "" on success; `url` is ""
// on failure.
export interface TargetResult {
  url: string;
  error: string;
}

export function scanCreatedNotice(scanId: string, reconQueued: boolean) {
  return reconQueued ? null : {
    message: "Scan record created. Recon was not queued.",
    reportHref: `?scan=${encodeURIComponent(scanId)}`,
  };
}

/** Normalize and validate an operator-typed target. Adds https:// when no scheme is given,
 *  rejects anything that is not an http(s) URL with a host. */
export function normalizeTarget(raw: string): TargetResult {
  const trimmed = (raw ?? "").trim();
  if (!trimmed) return { url: "", error: "Enter a target URL." };

  // Only prefix a scheme when none is present; a non-http scheme is rejected below.
  const candidate = trimmed.includes("://") ? trimmed : `https://${trimmed}`;

  let u: URL;
  try {
    u = new URL(candidate);
  } catch {
    return { url: "", error: "Enter a valid URL." };
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    return { url: "", error: "Only http and https targets are supported." };
  }
  if (!u.hostname) {
    return { url: "", error: "The URL has no host." };
  }
  return { url: u.toString(), error: "" };
}

/** Build the POST /scans request. The attestation field is included only when non-empty. */
export function buildScanRequest(
  base: string,
  target: string,
  authorized: boolean,
  attestation?: string,
): ScanRequestInit {
  const root = base.replace(/\/$/, "");
  const payload: Record<string, unknown> = { target, authorized };
  const note = (attestation ?? "").trim();
  if (note) payload.attestation = note;
  return {
    url: `${root}/scans`,
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(payload),
  };
}
