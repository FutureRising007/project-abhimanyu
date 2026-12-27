import test from "node:test";
import assert from "node:assert/strict";
import { normalizeTarget, buildScanRequest, scanCreatedNotice } from "./scanStart.ts";

test("normalizeTarget adds https:// when no scheme is given", () => {
  const r = normalizeTarget("app.example.com");
  assert.equal(r.error, "");
  assert.equal(r.url, "https://app.example.com/");
});

test("normalizeTarget keeps an explicit http scheme and path", () => {
  const r = normalizeTarget("  http://localhost:3000/app?x=1  ");
  assert.equal(r.error, "");
  assert.equal(r.url, "http://localhost:3000/app?x=1");
});

test("normalizeTarget rejects an empty target", () => {
  const r = normalizeTarget("   ");
  assert.equal(r.url, "");
  assert.match(r.error, /Enter a target/);
});

test("normalizeTarget rejects a non-http scheme", () => {
  const r = normalizeTarget("ftp://example.com");
  assert.equal(r.url, "");
  assert.match(r.error, /http and https/);
});

test("normalizeTarget rejects a hostless URL", () => {
  const r = normalizeTarget("https://");
  assert.notEqual(r.error, "");
  assert.equal(r.url, "");
});

test("buildScanRequest posts target + authorized to /scans and trims the base slash", () => {
  const req = buildScanRequest("https://cp.example.com/", "https://t.example.com/", true);
  assert.equal(req.url, "https://cp.example.com/scans");
  assert.equal(req.method, "POST");
  assert.equal(req.headers["Content-Type"], "application/json");
  const body = JSON.parse(req.body);
  assert.deepEqual(body, { target: "https://t.example.com/", authorized: true });
});

test("buildScanRequest includes attestation only when non-empty", () => {
  const withNote = JSON.parse(buildScanRequest("https://cp", "https://t", true, "  engagement #1 ").body);
  assert.equal(withNote.attestation, "engagement #1");
  const noNote = JSON.parse(buildScanRequest("https://cp", "https://t", true, "   ").body);
  assert.equal("attestation" in noNote, false);
});

test("distinguishes a recorded scan from queued recon", () => {
  assert.deepEqual(scanCreatedNotice("saved/id", false), {
    message: "Scan record created. Recon was not queued.",
    reportHref: "?scan=saved%2Fid",
  });
  assert.equal(scanCreatedNotice("saved", true), null);
});
