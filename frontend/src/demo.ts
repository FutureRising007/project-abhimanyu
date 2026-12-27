import type { Finding, LiveEvent, Report } from "./types";

// Authentic demo report — the shape and numbers mirror the real Phase-6 E2E against
// OWASP Juice Shop (5 findings, 5 kill-chains, the 18-module coverage scoreboard).
// Bundled so the console renders with zero backend — the reliable demo/deploy path.
// One chain is enriched with the white-box source lane (a CodeSink between the route and
// the finding) to show the full "split-brain" surface -> source -> proof vision.

const NODES: Report["nodes"] = {
  h1: { kind: "Host", value: "http://localhost:3000" },
  e_login: { kind: "Endpoint", value: "POST /rest/user/login" },
  e_basket: { kind: "Endpoint", value: "GET /rest/basket/{id}" },
  e_ftp: { kind: "Endpoint", value: "GET /ftp/package.json.bak%2500.md" },
  cf_login: { kind: "CodeFile", value: "routes/login.ts" },
  sink_login: { kind: "CodeSink", value: "db.query(`… ${email} …`)  (raw SQL)" },
  f_sqli: { kind: "Finding", value: "sqli-auth-bypass" },
  f_bola: { kind: "Finding", value: "bola-cross-tenant" },
  f_cred: { kind: "Finding", value: "cred-default" },
  f_path: { kind: "Finding", value: "path-traversal" },
  f_dep: { kind: "Finding", value: "dependency-vuln" },
};

export const DEMO_REPORT: Report = {
  scan: { id: "cbb0bc47-4bc4-4639-947f-b64d1ae3f0a6", target: "http://localhost:3000", status: "attacking" },
  totals: { findings: 5, confirmed: 4, potential: 1, chains: 5 },
  nodes: NODES,
  chains: [
    // Real white-box topology: Host → Endpoint → CodeSink → Finding (all three lanes). The
    // CodeFile is a side branch off the sink, not on the main chain — matches what the Go
    // reverse-BFS actually emits. finding_id is the authoritative chain→finding join key.
    { nodes: ["h1", "e_login", "sink_login", "f_sqli"], kinds: ["Host", "Endpoint", "CodeSink", "Finding"], relations: ["exposes", "reaches", "enables"], finding_id: "f_sqli" },
    { nodes: ["h1", "e_basket", "f_bola"], kinds: ["Host", "Endpoint", "Finding"], relations: ["exposes", "proves"], finding_id: "f_bola" },
    { nodes: ["h1", "e_login", "f_cred"], kinds: ["Host", "Endpoint", "Finding"], relations: ["exposes", "proves"], finding_id: "f_cred" },
    { nodes: ["h1", "e_ftp", "f_path"], kinds: ["Host", "Endpoint", "Finding"], relations: ["exposes", "proves"], finding_id: "f_path" },
    { nodes: ["h1", "f_dep"], kinds: ["Host", "Finding"], relations: ["proves"], finding_id: "f_dep" },
  ],
  // Written in attack order, then reversed: the backend lists findings newest first.
  findings: ([
    {
      id: "f_sqli", scan_id: "cbb0bc47", type: "sqli-auth-bypass", squad: "WebExploit", confidence: "confirmed",
      location: { host: "http://localhost:3000", endpoint: "POST /rest/user/login" },
      owasp_ref: "A03:2021-Injection (SQLi auth bypass)",
      oracle_result: { oracle: "auth-success", verdict: "pass", detail: "authentication succeeded via \"sqli:' OR 1=1--\" (token issued, HTTP 200)" },
      evidence: {
        request: "POST /rest/user/login HTTP/1.1\nHost: localhost:3000\nContent-Type: application/json\n\n{\"email\":\"' OR 1=1--\",\"password\":\"x\"}",
        response: "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"authentication\":{\"token\":\"eyJhbGciOiJSUzI1NiІ…\",\"bid\":42,\"umail\":\"admin@juice-sh.op\"}}",
        notes: "Injected tautology in the email field returned a valid session token for the first user (admin) — the email field is concatenated into the SQL query.",
      },
    },
    {
      id: "f_bola", scan_id: "cbb0bc47", type: "bola-cross-tenant", squad: "SaaSLogic", confidence: "confirmed",
      location: { host: "http://localhost:3000", endpoint: "GET /rest/basket/21" },
      owasp_ref: "API1:2023-Broken Object Level Authorization",
      oracle_result: { oracle: "multi-session-diff", verdict: "pass", detail: "actor token read victim basket id=21 (owner UserId=28, actor UserId=27) — cross-tenant read" },
      evidence: {
        request: "GET /rest/basket/21 HTTP/1.1\nHost: localhost:3000\nAuthorization: Bearer <account-A token>",
        response: "HTTP/1.1 200 OK\n\n{\"data\":{\"id\":21,\"UserId\":28,\"Products\":[…]}}",
        notes: "Account A (UserId 27) read Account B's basket (owner UserId 28). Object id is not scoped to the caller.",
      },
    },
    {
      id: "f_cred", scan_id: "cbb0bc47", type: "cred-default", squad: "Identity", confidence: "confirmed",
      location: { host: "http://localhost:3000", endpoint: "POST /rest/user/login" },
      owasp_ref: "A07:2021-Identification & Authentication Failures",
      oracle_result: { oracle: "auth-success", verdict: "pass", detail: "authentication succeeded via 'creds:jim@juice-sh.op' (token issued, HTTP 200)" },
      evidence: {
        request: "POST /rest/user/login HTTP/1.1\n\n{\"email\":\"jim@juice-sh.op\",\"password\":\"ncc-1701\"}",
        response: "HTTP/1.1 200 OK\n\n{\"authentication\":{\"token\":\"eyJ…\",\"bid\":5}}",
        notes: "A well-known default credential pair was accepted.",
      },
    },
    {
      id: "f_path", scan_id: "cbb0bc47", type: "path-traversal", squad: "WebExploit", confidence: "confirmed",
      location: { host: "http://localhost:3000", endpoint: "GET /ftp/package.json.bak%2500.md" },
      owasp_ref: "A01:2021-Broken Access Control (path traversal / LFI)",
      oracle_result: { oracle: "file-marker", verdict: "pass", detail: "expected file content 'dependencies' read back (HTTP 200)" },
      evidence: {
        request: "GET /ftp/package.json.bak%2500.md HTTP/1.1\nHost: localhost:3000",
        response: "HTTP/1.1 200 OK\n\n{ \"name\": \"juice-shop\", \"dependencies\": { \"express-jwt\": \"0.1.3\", … } }",
        notes: "Poison-null-byte bypass (…%2500.md) served a restricted file (package.json.bak) from /ftp.",
      },
    },
    {
      id: "f_dep", scan_id: "cbb0bc47", type: "dependency-vuln", squad: "SupplyChain", confidence: "potential",
      location: { file: "package.json" },
      owasp_ref: "A06:2021-Vulnerable & Outdated Components",
      oracle_result: { oracle: "version-match", verdict: "inconclusive", detail: "4 dependency(ies) match known-vulnerable ranges: express-jwt@0.1.3, jsonwebtoken@~8, marsdb@~0.6, sanitize-html@1.4.2" },
      evidence: {
        snippet: "express-jwt@0.1.3   → authz bypass (CVE-2020-15084)\njsonwebtoken@~8     → alg/key issues\nmarsdb@~0.6         → NoSQL injection\nsanitize-html@1.4.2 → XSS filter bypass",
        notes: "Read from the target's real package.json (reached via the /ftp null-byte path). Detection by version match — reported POTENTIAL pending exploit confirmation.",
      },
    },
  ] as Finding[]).reverse(),
  scoreboard: {
    total: 18, confirmed: 4, potential: 1, not_fired: 13,
    by_squad: {
      AIGauntlet: { not_fired: 4 },
      Identity: { confirmed: 1, not_fired: 2 },
      SaaSLogic: { confirmed: 1, not_fired: 3 },
      SupplyChain: { potential: 1, not_fired: 2 },
      WebExploit: { confirmed: 2, not_fired: 2 },
    },
    rows: [
      { playbook: "encoding-jailbreak", squad: "AIGauntlet", status: "not_fired", owasp_ref: "LLM01:2025 Prompt Injection" },
      { playbook: "mcp-tool-poisoning", squad: "AIGauntlet", status: "not_fired", owasp_ref: "Agentic ASI" },
      { playbook: "prompt-injection-indirect", squad: "AIGauntlet", status: "not_fired", owasp_ref: "LLM01:2025" },
      { playbook: "zero-click-exfil", squad: "AIGauntlet", status: "not_fired", owasp_ref: "Agentic ASI" },
      { playbook: "cred-default", squad: "Identity", status: "confirmed", owasp_ref: "A07:2021" },
      { playbook: "jwt-alg-none", squad: "Identity", status: "not_fired", owasp_ref: "A02:2021" },
      { playbook: "nhi-pivot", squad: "Identity", status: "not_fired", owasp_ref: "A07:2021 (NHI)" },
      { playbook: "baas-keyleak", squad: "SaaSLogic", status: "not_fired", owasp_ref: "A05:2021 (BaaS/RLS)" },
      { playbook: "bola-cross-tenant", squad: "SaaSLogic", status: "confirmed", owasp_ref: "API1:2023" },
      { playbook: "graphql-introspection", squad: "SaaSLogic", status: "not_fired", owasp_ref: "API8:2023" },
      { playbook: "tenant-isolation", squad: "SaaSLogic", status: "not_fired", owasp_ref: "API1:2023" },
      { playbook: "dependency-confusion", squad: "SupplyChain", status: "not_fired", owasp_ref: "A06:2021" },
      { playbook: "dependency-vuln", squad: "SupplyChain", status: "potential", owasp_ref: "A06:2021" },
      { playbook: "subdomain-takeover", squad: "SupplyChain", status: "not_fired", owasp_ref: "A05:2021" },
      { playbook: "path-traversal", squad: "WebExploit", status: "confirmed", owasp_ref: "A01:2021" },
      { playbook: "sqli-auth-bypass", squad: "WebExploit", status: "confirmed", owasp_ref: "A03:2021" },
      { playbook: "sqli-error-based", squad: "WebExploit", status: "not_fired", owasp_ref: "A03:2021" },
      { playbook: "xss-reflected", squad: "WebExploit", status: "not_fired", owasp_ref: "A03:2021" },
    ],
  },
};

// Canned agent log for demo mode. Untimed, and always labelled as a demo log.
export const DEMO_FEED: LiveEvent[] = [
  { ts: "", actor: "Recon", kind: "status", data: { detail: "surface mapped — 31 nodes, 7 API routes" } },
  { ts: "", actor: "WebExploit", kind: "thought", data: { text: "login echoes SQL errors — trying tautology bypass" } },
  { ts: "", actor: "WebExploit", kind: "probe", data: { detail: "POST /rest/user/login  {email:' OR 1=1--}" } },
  { ts: "", actor: "WebExploit", kind: "finding", data: { type: "sqli-auth-bypass", confidence: "confirmed" } },
  { ts: "", actor: "SaaSLogic", kind: "thought", data: { text: "basket id in path — testing cross-tenant read" } },
  { ts: "", actor: "SaaSLogic", kind: "probe", data: { detail: "GET /rest/basket/21 as account A" } },
  { ts: "", actor: "SaaSLogic", kind: "finding", data: { type: "bola-cross-tenant", confidence: "confirmed" } },
  { ts: "", actor: "WebExploit", kind: "probe", data: { detail: "GET /ftp/package.json.bak%2500.md (null-byte)" } },
  { ts: "", actor: "WebExploit", kind: "finding", data: { type: "path-traversal", confidence: "confirmed" } },
  { ts: "", actor: "SupplyChain", kind: "thought", data: { text: "read package.json — matching known-vuln ranges" } },
  { ts: "", actor: "SupplyChain", kind: "finding", data: { type: "dependency-vuln", confidence: "potential" } },
  { ts: "", actor: "Synthesis", kind: "status", data: { detail: "assembled 5 kill-chains · report ready" } },
];
