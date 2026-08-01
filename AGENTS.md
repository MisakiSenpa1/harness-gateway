# Harness Gateway Agent Instructions

Read this file first. Then read `research/PROJECT_STATE.md`,
`research/DEVLOG.md`, the architecture decision records, and the active
execution plan before changing code.

## Mission

Build a durable, recoverable, auditable MCP Harness that lets ChatGPT Web remain
the sole primary reasoning and decision-making agent.

The frozen architecture is:

- Pi-inspired narrow-waist Harness Core.
- Hermes-inspired SQLite state, memory, skills, context, and capability
  patterns.
- Coding Tools MCP as the only coding execution backend.
- ChatGPT Web / Mobile as the only primary Agent loop.

## Accepted V1.0 baseline

The V1.0 persistent core skeleton was reviewed and accepted by ChatGPT at
commit `76ce55a65522a8adf75304de76404394ae784bca` on 2026-08-01.

- `task/v1-core-skeleton` remains at the accepted implementation commit.
- `experiment/v1` is frozen at the accepted implementation commit and must not
  be moved.
- `main`, `stable`, and `bootstrap/codex` carry the accepted V1 runtime plus
  reviewed documentation through
  `51baa86eeae4056835e0053cda34bcaae5d28ff8`.
- All 19 deterministic offline tests and the authoritative Tokyo VPS
  verification passed.
- The dedicated `harnessgit` Ed25519 workflow is the stable Git receive path.
- V1.0 was not deployed as a production service.
- V1.0 has no MCP transport, Tool Broker, Context Service, Memory Service,
  Skill Registry, delegation, or second model loop.

These accepted-baseline facts do not change the pending-review audit defaults
for new `task/*` branch handoffs below.

## Authorized V2.0 candidate

ChatGPT accepted the V2 capability-layer plan at the reviewed documentation
baseline `51baa86eeae4056835e0053cda34bcaae5d28ff8`. The user then explicitly
authorized only the V2.0 deterministic Context Foundation implementation.

- `task/v2-context-foundation` is a candidate implementation branch pending
  ChatGPT review.
- V2.0 may add immutable context contracts, deterministic task/event assembly,
  a read-only consistent SQLite snapshot interface, tests, and documentation.
- V2.1 Memory, V2.2 Skills, and V2.3 recovery remain unauthorized.
- No V2 runtime capability is accepted, merged, frozen as an experiment, or
  deployed by candidate implementation alone.
- `implementation_scope: v2.0-only` and `experiment_eligible: false` remain
  mandatory handoff facts.

## Non-negotiable boundaries

- The Harness Core is model-free and deterministic.
- Do not add an LLM provider, model adapter, prompt loop, autonomous planner, or
  tool-call continuation loop.
- Do not copy Pi's Agent loop, model layer, unrestricted Bash/file tools, TUI,
  or Web UI into this repository.
- Do not add Hermes Agent runtime or its autonomous loop.
- Do not reimplement `read_file`, `apply_patch`, `exec_command`, Git, PTY, or
  command sandboxing. Those remain owned by Coding Tools MCP.
- Delegation remains disabled until V4 and must never become an implicit
  fallback.
- Do not modify, restart, redeploy, or reconfigure the production Coding Tools
  MCP service.
- Do not use root, modify systemd/firewall/SSH, or deploy a service as part of a
  coding task.
- Do not read, print, copy, or commit secrets, tokens, keys, `.env` files,
  browser credentials, or production configuration.

## Narrow-waist rule

Modules communicate through stable contracts defined under
`core/contracts.py`. Business modules must not depend directly on another
module's SQLite tables, private classes, or transport implementation.

The intended stable concepts include:

- Task and TaskStatus
- HarnessEvent
- ContextPacket
- ToolInvocation and ToolResult
- ArtifactReference
- CheckpointReference

Create only the contracts required by the current execution plan. Do not invent
future APIs speculatively.

## Repository roles

- `main`: reviewed integration history; not a scratch branch.
- `stable`: verified stable baseline.
- `bootstrap/codex`: reviewed base for desktop Codex task branches.
- `research/chatgpt`: ChatGPT-led research and experiment preparation.
- `rescue/main`: Harness repair only.
- `task/*`: short-lived candidate implementation branches.
- `experiment/*`: frozen measured versions created only after review.

Desktop Codex must create a `task/*` branch from `bootstrap/codex`, push only
that task branch, and never merge or force-push.

## Engineering requirements

- Python 3.11+.
- Accepted V1.0 uses only the standard library; any later dependency requires
  explicit permission in its accepted execution plan.
- SQLite state must use explicit migrations, foreign keys, bounded data,
  transactions, busy timeout, and WAL when supported.
- Applied migrations are immutable. Fixes use a new migration.
- Event history is append-only.
- State transitions are explicit and tested.
- Paths are normalized and validated.
- Persisted JSON and text fields have documented size limits.
- Tests must be deterministic, offline, and fast.
- Separate environment limitations from source regressions.
- Avoid dependencies unless the active execution plan explicitly permits one.

## Required task workflow

1. Confirm branch and working-tree state.
2. Read required project files and relevant implementation/tests.
3. Implement only the active plan.
4. Run focused tests, then the documented broader tests.
5. Update `research/DEVLOG.md` and `research/PROJECT_STATE.md` factually.
6. Review `git diff --check`, complete diff, and status.
7. Create one scoped commit and push only the task branch.

Every new task-branch handoff reports:

- branch, base commit, and candidate commit
- files changed and purpose
- exact tests and results
- known failures and untested paths
- storage and security impact
- remaining work
- `change_origin: codex-bootstrap`
- `review_status: pending-chatgpt-review`
- `experiment_eligible: false`
