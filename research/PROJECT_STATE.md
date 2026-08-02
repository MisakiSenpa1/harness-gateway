# Harness Gateway Project State

Last updated: 2026-08-02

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

## Accepted V1.0 baseline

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
- `task/v1-core-skeleton` retained at the accepted implementation commit
- `main`, `stable`, and `bootstrap/codex` carrying the accepted implementation
  plus reviewed documentation through
  `51baa86eeae4056835e0053cda34bcaae5d28ff8`
- `experiment/v1` frozen at the accepted commit
- V1.0 execution plan closed with `review_status: accepted` and
  `experiment_eligible: true`

## Current V1.0 boundaries

- V1.0 is not deployed as a production service.
- There is no MCP transport, Tool Broker, Context Service, Memory Service,
  Skill Registry, delegation, or second model loop.
- Coding Tools MCP remains the sole coding execution backend.

## Current V2.0 candidate phase

ChatGPT reviewed and accepted the substantive V2 durable capability-layer plan
on `task/v2-capability-plan`, prepared from
`51ebd38485d28a98ac00973b7ff96ebc30554c36`. The accepted plan defines:

1. V2.0 deterministic bounded `ContextPacket` assembly over task/event inputs;
2. V2.1 project/task Memory Service with versioned SQLite persistence and
   deterministic FTS5/CJK-compatible lexical search;
3. V2.2 deterministic validation and snapshotting of configured local or
   administrator-installed `SKILL.md` resources; and
4. V2.3 exact-reference cross-session context recovery after process restart.

The user explicitly authorized V2.0 implementation only. The
`task/v2-context-foundation` branch now contains a candidate with immutable
context contracts, canonical task/event serialization, a consistent read-only
SQLite snapshot, deterministic item/byte/candidate omissions, canonical packet
digests, and V2.0 tests/documentation. The public packet constructor also
enforces exact task/event content schemas and identities, unique event and
omission references, complete watermark coverage, and nonoverlapping
examined/candidate omission ranges. Omission counts and partial repository
snapshots also enforce the necessary sequence-space lower bounds while allowing
legitimate gaps from other tasks' global events. A single-event final omission
must identify the task-specific watermark exactly.

The candidate is pending ChatGPT review. No V2 runtime capability is accepted,
merged into a permanent branch, frozen as an experiment, or deployed. V2.1
Memory, V2.2 Skills, and V2.3 recovery remain unauthorized. The database schema
remains version 1 with only `0001_core.sql`, and the candidate adds no dependency,
MCP transport, Coding Tools MCP client, Tool Broker, model call, code/symbol
indexing, embedding/vector search, automatic context compression, delegation,
Pi/Hermes Agent loop, network skill installation, or plugin execution.

## Next action

Review the V2.0 candidate, its 49 focused tests, and the complete 68-test offline
suite. Do not merge a permanent branch or begin V2.1 without separate user
decisions after ChatGPT review.
