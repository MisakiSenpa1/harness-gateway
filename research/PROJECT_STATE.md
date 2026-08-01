# Harness Gateway Project State

Last updated: 2026-08-01

## Mission

Build an MCP-native ChatGPT Harness with a Pi-inspired narrow waist,
Hermes-inspired persistent capability systems, and Coding Tools MCP as the sole
coding execution backend.

## Frozen architecture

- ChatGPT Web / Mobile is the only primary reasoning Agent.
- Harness Gateway is model-free and deterministic.
- Coding Tools MCP owns all workspace coding execution and sandboxing.
- Hermes Agent and Pi Agent loops are excluded from the primary path.
- Optional worker delegation is disabled until V4.
- Gateway is an independent repository and process.

## Current phase

V1.0 persistent core skeleton completed, reviewed, accepted, and frozen at
`76ce55a65522a8adf75304de76404394ae784bca`.

Completed:

- V0 Coding Tools MCP comparison baseline verified and frozen separately
- architecture and repository boundary frozen
- narrow-waist contract approach accepted
- local Codex / VPS verification workflow defined
- V1 core-skeleton execution plan prepared
- independent central bare repository created at
  `/srv/chatgpt-mcp-workspace/harness-gateway-infra/repo.git`
- permanent clean worktrees created for `stable`, `bootstrap/codex`,
  `research/chatgpt`, and `rescue/main`
- non-fast-forward pushes and branch deletion disabled in the central bare repo
- frozen V1 contracts for task status, task records, harness events, health,
  validation, lifecycle conflicts, and storage/migration failures
- standard-library SQLite connection and immutable migration layer with foreign
  keys, busy timeout, WAL/DELETE fallback, applied-checksum verification, and
  explicit transactions
- optimistic Task Store lifecycle with atomic `task.created` and
  `task.status_changed` audit events
- append-only Event Log with canonical bounded JSON, ordered filtering, and
  database mutation-prevention triggers
- offline health entrypoint and restart recovery coverage
- all 19 deterministic offline unit tests passing locally, plus successful
  bytecode compilation of `src` and `tests`
- canonical lowercase UUID input enforced for task IDs, parent task IDs, and
  parent event IDs
- stable Git receive workflow using a dedicated desktop Ed25519 key and
  `harnessgit` SSH identity
- `harnessgit` and `coding-mcp` sharing GID `992`, with setgid and
  group-writable bare-repository permissions
- system `safe.directory` limited to the single Harness Gateway bare repository
- ChatGPT code review accepted the V1.0 implementation
- authoritative Tokyo VPS verification passed with all 19 offline tests
- `main`, `stable`, `bootstrap/codex`, and `task/v1-core-skeleton` pointing to
  the accepted commit
- `experiment/v1` frozen at the accepted commit
- V1.0 execution plan closed with `review_status: accepted` and
  `experiment_eligible: true`

## Current V1.0 boundaries

- V1.0 is not deployed as a production service.
- There is no MCP transport, Tool Broker, Context Service, Memory Service,
  Skill Registry, delegation, or second model loop.
- Coding Tools MCP remains the sole coding execution backend.

## Next action

Define any post-V1 work through a separate reviewed execution plan. Do not infer
deployment or additional runtime services from V1.0 acceptance.
