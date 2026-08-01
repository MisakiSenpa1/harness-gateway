# Codex Task: V1 Core Skeleton

Status: completed

Change origin: `codex-bootstrap`

Review status: `accepted`

Accepted commit: `76ce55a65522a8adf75304de76404394ae784bca`

Experiment ref: `experiment/v1`

Tests passed: `19`

Location: retained under `active/` because this repository has no established
completed/archive execution-plan directory convention.

## Completion record

ChatGPT accepted V1.0 after code review and authoritative Tokyo VPS
verification. `main`, `stable`, and `bootstrap/codex` were fast-forwarded to the
accepted commit, and `experiment/v1` was frozen at that commit. V1.0 was not
deployed as a production service.

## Original implementation branch

The implementation was completed on:

```text
task/v1-core-skeleton
```

The branch must be created from `bootstrap/codex`. Do not merge it and do not
push to a permanent branch.

## Required reading

1. `AGENTS.md`
2. `research/PROJECT_STATE.md`
3. `research/DEVLOG.md`
4. `docs/architecture/ARCHITECTURE.md`
5. `docs/decisions/ADR-0001-frozen-architecture.md`
6. `docs/decisions/ADR-0002-narrow-waist.md`
7. this execution plan

## Objective

Implement the smallest persistent Harness Core vertical slice:

```text
contracts -> SQLite migrations -> Task Store -> Event Log -> health entrypoint
```

The result must prove that a task can be created, transitioned, audited,
processes can stop, and the same state can be recovered after reopening the
database.

## Required package structure

Create only what this task needs:

```text
src/harness_gateway/
├── __init__.py
├── server.py
├── core/
│   ├── __init__.py
│   ├── contracts.py
│   ├── tasks.py
│   └── events.py
└── storage/
    ├── __init__.py
    ├── sqlite.py
    └── migrations/
        ├── __init__.py
        └── 0001_core.sql
```

Do not create memory, skills, tools, context, extension, artifact, checkpoint,
or delegation implementations in this task.

## Contracts

Define a narrow public contract for the implemented slice. At minimum:

- `TaskStatus` enum
- immutable `TaskRecord`
- immutable `HarnessEvent`
- immutable `HealthReport`
- explicit domain exceptions such as not-found, invalid-transition, and
  optimistic-conflict errors

Avoid exposing SQLite rows or connections. Avoid speculative future fields.

## Task lifecycle

Support these explicit states:

```text
created -> active -> blocked -> active -> completed
created -> cancelled
active -> failed
blocked -> failed
```

Terminal states are:

```text
completed, failed, cancelled
```

Transitions not listed above must fail without changing the row.

Every successful state transition increments an integer version. State update
must accept an expected version and raise an optimistic-conflict exception when
it does not match.

Task creation must record:

- generated stable task ID
- normalized absolute workspace root
- bounded title
- bounded objective
- optional parent task ID
- status
- version
- UTC created and updated timestamps

Recommended limits:

- title: 512 UTF-8 bytes
- objective: 16 KiB UTF-8 bytes

Reject NUL characters and invalid parent references.

## Event log

The event log is append-only. Provide append and query methods, but no update or
delete API.

At minimum each event stores:

- generated event UUID
- monotonically increasing database sequence
- task ID
- event type
- actor
- trace ID
- optional parent event UUID
- bounded canonical JSON payload
- UTC timestamp
- schema version

Recommended payload limit: 64 KiB serialized UTF-8 JSON.

Task creation and successful state transitions must append corresponding events
inside the same database transaction as the task mutation.

## SQLite storage

Implement a small connection and migration layer using only the standard
library.

Requirements:

- `sqlite3`
- `PRAGMA foreign_keys = ON`
- busy timeout
- WAL when supported, with a documented deterministic fallback
- explicit transaction context
- `schema_migrations` table
- ordered migration discovery
- checksum or equivalent detection of a modified applied migration
- idempotent initialization
- no raw connection exposed through public Task/Event APIs
- connection cleanup

Applied migration files are immutable after merge.

## Thin health entrypoint

`server.py` is not an MCP transport in this task. It must remain thin and expose
an offline health command such as:

```bash
python -m harness_gateway.server --db runtime/harness.db health
```

The command should initialize storage and print deterministic JSON containing
at least:

- application version
- database schema version
- database reachable status
- active journal mode

Do not start a network listener or Coding Tools MCP client.

## Tests

Use standard-library `unittest`. Add deterministic tests covering at least:

- first initialization and migration
- repeated initialization
- applied-migration modification detection
- task creation and lookup
- path/text validation
- valid transitions
- invalid transitions
- optimistic version conflict
- parent task validation
- automatic task-created event
- transition event in the same transaction
- event ordering and filtering
- event payload bounds/canonicalization
- database close and reopen recovery
- health command JSON and nonzero failure behavior

Use temporary directories. Tests must not use the network, Docker, Node, or an
external database.

## Documentation

Document:

- public contracts
- task transition table
- database schema and migration rules
- exact local test command
- exact Tokyo VPS verification command
- persisted data and size limits
- known limitations

Update `research/DEVLOG.md` and `research/PROJECT_STATE.md` factually after the
implementation and tests are complete.

## Hard exclusions

Do not:

- implement MCP transport
- connect to Coding Tools MCP
- add tool broker code
- add context, memory, skills, artifacts, checkpoints, or delegation
- add a model provider or Agent loop
- install dependencies
- use an ORM
- use Docker
- deploy or restart services
- edit outside this repository
- read or record environment-variable values
- store secrets or arbitrary unbounded metadata

## Required verification

At minimum run from the repository root:

```bash
python -m unittest discover -s tests -p 'test_*.py' -v
python -m compileall -q src tests
git diff --check
git status --short --branch
```

Use `python3` instead of `python` on systems where appropriate.

## Original commit and push requirement

Create one scoped commit:

```text
feat: add v1 persistent core skeleton
```

Push only:

```text
task/v1-core-skeleton
```

## Original required final handoff

Report:

### Branch and commit

- branch
- base commit
- candidate commit

### Files changed

- each file and purpose

### Implementation

- contracts
- migrations
- task lifecycle
- event log
- health entrypoint

### Tests

- exact command
- exit code
- pass/fail count
- any limitation

### Security and storage

- persisted paths/data
- validation and size limits
- transaction/concurrency behavior
- network/telemetry behavior

### Remaining work

Only factual next steps.

### Audit metadata

```text
change_origin: codex-bootstrap
review_status: accepted
experiment_eligible: true
accepted_commit: 76ce55a65522a8adf75304de76404394ae784bca
experiment_ref: experiment/v1
tests_passed: 19
```
