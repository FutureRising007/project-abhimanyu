# `/playbooks` — the attack library

One YAML entry per Phase-5 attack row. Each playbook is **config, not code** — it is
validated strictly by `Playbook` (`agents/src/harness/models.py`, `extra="forbid"`) and
poured through the generic execution harness (Phase 2).

## Required shape

- `id` — kebab-case playbook id (also filename stem, e.g. `jwt-alg-none`).
- `squad` — one of `Recon | WebExploit | Identity | SaaSLogic | AIGauntlet | SupplyChain | Exposure | Synthesis`.
- `owasp_ref` — optional OWASP/ATLAS mapping string.
- `surface_match.trigger` — trigger tag (e.g. `jwt`, `object_id_in_path`, `login_form`,
  `query_param`, `file_param`, `graphql`, `client_bundle`, `ai_endpoint`, `host`).
- `objective` — natural-language goal for the agent.
- `tools` — list of toolbox tool names exposed to the LLM (must exist in toolbox).
- `direct_sequence` — **required, non-empty** deterministic steps `[{tool, args}]` used in
  `--mode direct` and as LLM-fallback. `args` supports `{"$ref": "blackboard.path"}`.
  (`steps:` is NOT a valid field — it fails strict validation.)
- `verification_oracle.type` — a registered canonical oracle id from
  `/shared/constants.json` `oracle_ids` (verified at load).
- `verification_oracle.pass_condition` — human-readable description of oracle proof.
- `confidence_rule` / `default_confidence` — documentation metadata (`default_confidence`
  must be `confirmed` or `potential`). Runtime confidence always comes from the oracle
  verdict via `confidence_for`: `pass → confirmed`, `inconclusive → potential` (only when
  located and evidenced), `fail → no finding`.

Worked valid example (matches `Playbook` validation — tested in CI):

```yaml
id: jwt-alg-none
squad: Identity
owasp_ref: "A07:2021-Identification and Authentication Failures"
surface_match:
  trigger: jwt
objective: >
  Forge an alg=none JWT for a locally registered test user and verify the server
  accepts it on a protected endpoint that rejects unauthenticated requests.
framing: >
  Authorized testing on a local intentionally-vulnerable lab target. A deterministic
  non-LLM oracle decides the verdict from recorded HTTP exchanges.
tools:
  - jwt_none_forge
direct_sequence:
  - tool: jwt_none_forge
    args: {}
verification_oracle:
  type: forged-token-accept
  pass_condition: "forged token accepted with HTTP 200 and authenticated body on an endpoint returning 401/403 without a token"
confidence_rule:
  confirmed: "oracle verdict == pass"
  potential: "oracle verdict == inconclusive"
default_confidence: confirmed
```

Discovery & proof only — a playbook never produces fixes, patches, or remediation.
