# V1 Persistent Core

Status: accepted

Accepted commit: `76ce55a65522a8adf75304de76404394ae784bca`

Experiment ref: `experiment/v1`

Verification: 19 deterministic offline tests and authoritative Tokyo VPS
verification passed. V1.0 was not deployed as a production service.

## Scope

V1 implements one model-free, offline vertical slice:

```text
contracts -> SQLite migrations -> Task Store -> Event Log -> health command
```

It does not contain an MCP transport, Coding Tools MCP client, tool broker,
context service, memory, skills, artifacts, checkpoints, delegation, model
provider, planner, or Agent loop.

## Public contracts and services

`harness_gateway.core.contracts` defines frozen, slot-based contracts:

- `TaskStatus`: `created`, `active`, `blocked`, `completed`, `failed`, and
  `cancelled`.
- `TaskRecord`: stable UUID, normalized workspace root, title, objective,
  optional parent UUID, status, optimistic version, and UTC timestamps.
- `HarnessEvent`: stable UUID, database sequence, task UUID, event metadata,
  canonical JSON text, UTC timestamp, and event schema version. Its `payload`
  property returns a newly decoded object, so mutable payload state is not held
  by the frozen contract.
- `HealthReport`: application version, applied database schema version,
  reachability, and active journal mode.

Expected failures use domain exceptions rather than SQLite rows or errors at
the Task Store and Event Log boundaries. These include `ValidationError`,
`TaskNotFoundError`, `InvalidParentTaskError`,
`InvalidTaskTransitionError`, `OptimisticConflictError`, and
`InvalidParentEventError`. Migration and storage failures have their own
`MigrationError`, `MigrationChecksumError`, and `StorageError` hierarchy.

`TaskStore` exposes task creation, lookup, and explicit transition methods.
`EventLog` exposes append and ordered query methods. Neither service exposes a
raw SQLite connection. `EventLog` has no update or delete operation.

## Task lifecycle

Every task starts at version `0` in `created`. Each successful transition
increments the version exactly once. The caller supplies `expected_version`;
a mismatch raises `OptimisticConflictError` before a mutation.

| Current | Allowed next states |
| --- | --- |
| `created` | `active`, `cancelled` |
| `active` | `blocked`, `completed`, `failed` |
| `blocked` | `active`, `failed` |
| `completed` | none (terminal) |
| `failed` | none (terminal) |
| `cancelled` | none (terminal) |

An invalid edge leaves both the task row and event history unchanged. Task
creation writes `task.created`; a successful transition writes
`task.status_changed`. Each task mutation and its event insert run in the same
`BEGIN IMMEDIATE` transaction.

## Database schema and migrations

`storage/migrations/0001_core.sql` creates:

- `tasks`, including a restrictive self-reference for `parent_task_id`;
- `harness_events`, with an `AUTOINCREMENT` database sequence and restrictive
  task/event foreign keys;
- task, event-type, trace, and sequence indexes; and
- database triggers that reject event updates and deletes.

The storage bootstrap creates `schema_migrations`, discovers files matching
`NNNN_name.sql` in numeric order, normalizes line endings to LF, and records a
SHA-256 checksum. Initialization is idempotent. A changed, renamed, missing, or
out-of-order applied migration stops initialization. Applied migration files
are immutable; corrections require a later ordered migration.

Each connection enables foreign keys and a 5,000 ms busy timeout. File-backed
databases request WAL. If SQLite reports that WAL is unsupported, initialization
explicitly selects `DELETE`; any other result fails rather than silently using
an unknown mode. One `SQLiteStorage` owns one thread-affine connection and must
be closed. Separate initialized instances provide separate connections.

## Persisted data and limits

All limits are measured after UTF-8 encoding.

| Field | Limit and validation |
| --- | --- |
| database path | normalized absolute text, 4,096 bytes, no NUL |
| workspace root | normalized absolute text, 4,096 bytes, no NUL; existence is not required |
| title | nonblank text, 512 bytes, no NUL |
| objective | nonblank text, 16 KiB, no NUL |
| task/event/parent UUID | 36-byte canonical lowercase UUID text |
| task status | one of the six documented enum values |
| created, updated, occurred, and migration timestamps | generated RFC 3339 UTC text, at most 32 bytes |
| event type | nonblank text, 128 bytes, no NUL |
| actor | nonblank text, 256 bytes, no NUL |
| trace ID | nonblank text, 256 bytes, no NUL |
| event JSON key | nonblank text, 512 bytes, no NUL |
| event payload | top-level JSON object, canonical UTF-8 JSON, 64 KiB |
| JSON structure | at most 32 nesting levels and 4,096 values; finite numbers only; no cycles or NUL strings |
| event schema version | integer from 1 through 2,147,483,647 |
| event query | ascending sequence, limit from 1 through 1,000 |
| migration filename | ordered UTF-8 source name, at most 255 bytes when persisted |
| migration checksum | 64 lowercase hexadecimal SHA-256 characters |

The database persists normalized workspace paths, task titles/objectives,
parent links, statuses, versions, timestamps, actors, trace IDs, canonical event
payloads, and migration metadata. Callers must not put secrets in any field.
Database and directory permissions inherit the invoking operating-system
identity and umask/ACL defaults.

## Local verification

From the repository root on the desktop:

```powershell
python -m unittest discover -s tests -p 'test_*.py' -v
python -m compileall -q src tests
git diff --check
git status --short --branch
Push-Location src
python -m harness_gateway.server --db ../runtime/harness.db health
Pop-Location
```

The health command creates the database parent directory when needed, applies
migrations, prints one canonical JSON object to standard output, and starts no
listener. An initialization failure prints a stable JSON error to standard
error and exits with status `1`.

## Tokyo VPS verification

The authoritative Tokyo VPS verification passed for the accepted commit. To
reproduce it, run the following exact commands from a short-lived verification
worktree, never from a permanent worktree:

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
python3 -m compileall -q src tests
git diff --check
git status --short --branch
(
  cd src
  python3 -m harness_gateway.server --db ../runtime/harness.db health
)
```

This verification is offline and does not deploy, restart, or reconfigure a
service.

## Known limitations

- There is no task list, task deletion, event mutation, migration downgrade,
  or automatic busy retry beyond SQLite's configured timeout.
- Workspace roots are normalized but are not checked for existence or access.
- JSON canonicalization sorts object keys but does not implement an external
  signing or cross-language canonical-JSON standard.
- SQLite journal behavior still depends on filesystem support; the active mode
  is reported by health.
- The health entrypoint is intentionally offline-only. It has no transport,
  network, telemetry, or environment-variable configuration.
