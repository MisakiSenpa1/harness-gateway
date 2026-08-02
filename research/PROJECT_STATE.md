# Harness Gateway Project State

Last updated: 2026-08-03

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
- `main`, `stable`, and `bootstrap/codex` carrying the accepted V1 runtime and
  accepted V2.0 Context Foundation through
  `1b5a089b4395dee4d04f9dbe50f89f2e8dcdf732`
- `experiment/v1` frozen at the accepted commit
- V1.0 execution plan closed with `review_status: accepted` and
  `experiment_eligible: true`

## Current V1.0 boundaries

- V1.0 is not deployed as a production service.
- There is no MCP transport, Tool Broker, Context Service, Memory Service,
  Skill Registry, delegation, or second model loop.
- Coding Tools MCP remains the sole coding execution backend.

## Accepted V2.0, accepted V2.1 plan, and pending V2.1 candidate

ChatGPT reviewed and accepted the substantive V2 durable capability-layer plan
on `task/v2-capability-plan`, prepared from
`51ebd38485d28a98ac00973b7ff96ebc30554c36`. The accepted plan defines:

1. V2.0 deterministic bounded `ContextPacket` assembly over task/event inputs;
2. V2.1 project/task Memory Service with versioned SQLite persistence and
   deterministic FTS5/CJK-compatible lexical search;
3. V2.2 deterministic validation and snapshotting of configured local or
   administrator-installed `SKILL.md` resources; and
4. V2.3 exact-reference cross-session context recovery after process restart.

The user explicitly authorized V2.0 implementation, and ChatGPT accepted the
completed Context Foundation at
`1b5a089b4395dee4d04f9dbe50f89f2e8dcdf732`. `main`, `stable`, and
`bootstrap/codex` point to that accepted baseline. The historical implementation
branch `task/v2-context-foundation` was deleted after the accepted fast-forward;
the commit remains reachable from those permanent refs. It contains immutable
context contracts, canonical task/event serialization, one consistent
read-only SQLite snapshot, deterministic item/byte/candidate omissions,
canonical packet digests, and exact public constructor invariants. Its 49
focused tests and the complete 68-test deterministic offline suite passed.

Accepted V2.0 remains model-free and read-only. The database schema is version
`1`, `0001_core.sql` is the only migration, and there is no new dependency,
MCP transport/client, Tool Broker, model call, memory, FTS, skills, recovery,
code/symbol index, embedding/vector search, automatic context compression,
delegation, Pi/Hermes Agent loop, network installation, plugin execution, or
production deployment.

ChatGPT accepted the documentation-only V2.1 Memory Service plan on
`task/v2-memory-plan`; the accepted substantive candidate is
`9bae07eb4dc91a7722b0d17ce50a26484b4b4dd4`. The plan in
`docs/exec-plans/active/v2-memory-service.md` freezes explicit
project/task scope, immutable creator provenance, optimistic append-only
revisions, additive `0002_memory.sql`, fail-closed FTS5 with a standard-library
CJK unigram/bigram projection, stable lexical ordering, a mandatory external-
content rank-1 integrity gate before search readiness, identity-first atomic
creation with deferred/precommit integrity enforcement, and explicit schema-2
memory context selection from a raw snapshot. Supported projection/FTS writes
use the owned storage path; external mutation is detected on initialization/
reopen without background repair or fallback. The accepted schema-1 constant,
factory, service operation, canonical bytes, and digests remain unchanged; the
complete schema-2 fitting loop selects the lexicographically maximal event/
memory prefix pair, retries memory from the new maximum after required event
backoff, and derives exact omission reasons from the returned pair. The plan
uses Hermes revision
`0a62610f10cc34d696b2239b2c69fa1ba0f1ca63` only as an evidence-based
architectural reference.

The user separately authorized V2.1-only implementation. The pending-review
candidate is implemented on `task/v2-memory-service` from exact base
`176fb0df34d743370b39af41bca9e4bed99c4b19`. It adds the five-operation Memory
Service, immutable identities and append-only revisions, additive
`0002_memory.sql`, external-content FTS5 with deterministic CJK/general token
projection, bounded fail-closed search, atomic audit events, and explicit
schema-2 memory context from one SQLite snapshot. Existing schema-1 context
APIs and canonical bytes remain unchanged, and no dependency was added.

This V2.1 implementation remains a candidate pending ChatGPT review. Permanent
refs remain at the accepted V2.0 baseline; no merge, deployment, experiment,
V2.2, or V2.3 work is authorized or has occurred. Candidate state is
`plan_review_status: accepted`,
`accepted_plan_candidate: 9bae07eb4dc91a7722b0d17ce50a26484b4b4dd4`,
`implementation_authorized: v2.1-only`,
`implementation_review_status: pending-chatgpt-review`,
`implementation_scope: v2.1-only`, and `experiment_eligible: false`.

## Next action

Await ChatGPT review of the V2.1-only implementation candidate. Do not merge,
deploy, create an experiment reference, or begin V2.2/V2.3.
