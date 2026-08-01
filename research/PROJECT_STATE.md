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

V1.0 persistent core skeleton final-review fixes on `task/v1-core-skeleton`;
pending ChatGPT acceptance and authoritative Tokyo VPS verification.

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

Pending:

- ChatGPT final review of the candidate task branch
- authoritative Tokyo VPS verification

## Next action

After the final-review commit is pushed, ChatGPT performs code review and
authoritative Tokyo VPS verification without deployment.
