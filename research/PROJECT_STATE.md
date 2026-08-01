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

V1.0 persistent core skeleton preparation.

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

Pending:

- SQLite migration layer
- Task Store
- append-only Event Log
- restart recovery
- offline health entrypoint
- authoritative Tokyo VPS verification
- dedicated non-root Git receive identity; bootstrap currently requires an
  ownership check after each root SSH push

## Next action

Desktop Codex implements `docs/exec-plans/active/v1-core-skeleton.md` on
`task/v1-core-skeleton` and pushes only that task branch.
