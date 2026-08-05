# Codex Plan: V2.3 Exact-reference Cross-session Recovery

Status: implementation and closeout accepted; permanent refs merged

Change origin: `codex-bootstrap`

Plan review status: `accepted`

Historical predecessor plan review: `changes_requested` at
`9808357be2007ddb2144f739acc392fd7a5ce19e`

Historical follow-up review: `changes_requested` at
`511c7b3a92f874718fae231bcae001833f9ce9d0`; at that superseded checkpoint the
linear correction froze one event-horizon error classification and was pending
re-review

Historical latest follow-up review: `changes_requested` at
`c050aa4450d57e64d631c0b084796a39104ee639`; at that superseded checkpoint the
linear correction froze event content-digest precedence and compound-corruption
tests and was pending re-review

Substantive plan acceptance: `accepted` at
`650c4906fad66efd2bfd9dab457f475a684e31d9` with no P0/P1/P2 findings;
documentation closeout `23653056b053c76496fbff68824c13fdb0d48300` is accepted

Implementation authorized: `v2.3-only` by the user after the accepted
documentation closeout on 2026-08-04

Implementation present: `true`

Implementation review status: `accepted`

Accepted implementation commit: `b4166d30e9190f98c9210266c007f0f0e37e045b`

Closeout review status: `accepted`

Merge status: `merged`

Documentation-only closeout: `aa78b7104adc117a4e2852aab3509093daa0c07f`

Permanent-ref state: `main`, `stable`, and `bootstrap/codex` now point to the
post-closeout synchronization `9e55d3ba9503e4e2531c0e3514191632dcb5fc62`.
The closeout SHA above remains the original accepted documentation checkpoint.

Implementation scope: `v2.3-only`

Experiment eligible: `false`

Deployed: `false`

Accepted baseline tests executed: `232`

Planning branch: `task/v2-cross-session-recovery-plan`

Implementation branch: `task/v2-cross-session-recovery`

Required planning base: `6b2c0e97e2acb1352542551ebfde02a1fdaa5ab3`

Accepted V2.2 implementation: `79c832388e0cc13bf71db0828d980eaf8a529993`

Accepted V2.2 closeout: `6b2c0e97e2acb1352542551ebfde02a1fdaa5ab3`

Accepted substantive V2.3 plan candidate:
`650c4906fad66efd2bfd9dab457f475a684e31d9`

## Purpose and authorization boundary

Define and freeze V2.3 exact-reference cross-session recovery on top of the
accepted V2.2 closeout. V2.3 persists a bounded, append-only recovery manifest
for an already built schema-1, schema-2, or schema-3 `ContextPacket`, then
reconstructs byte-identical packet content after process close/reopen from
exact durable references.

The user explicitly requested both planning and V2.3-only implementation on
2026-08-04. That authorization does not bypass the accepted recovery
checkpoint: this documentation-only design must first receive substantive
ChatGPT Web review. Only an accepted, closed-out plan may become the exact base
of `task/v2-cross-session-recovery`.

The authorization covers only the contracts, pure recovery service, additive
`0004_recovery.sql`, storage operations, deterministic tests, and factual
documentation frozen here. It does not authorize permanent-ref movement, an
experiment reference, MCP transport, a Coding Tools MCP client, Tool Broker,
deployment, production MCP/sandbox/system changes, a model call, an Agent loop,
or delegation.

## Required reading

Before editing this plan or implementing an accepted candidate, read:

1. `AGENTS.md`
2. `README.md`
3. `research/PROJECT_STATE.md`
4. `research/DEVLOG.md`
5. `docs/architecture/ARCHITECTURE.md`
6. `docs/architecture/V1_CORE.md`
7. `docs/architecture/V2_CONTEXT.md`
8. `docs/decisions/ADR-0001-frozen-architecture.md`
9. `docs/decisions/ADR-0002-narrow-waist.md`
10. `docs/exec-plans/active/v2-capability-layer.md`
11. `docs/exec-plans/active/v2-memory-service.md`
12. `docs/exec-plans/active/v2-skill-registry.md`
13. the accepted schema-1/2/3 contracts, context, task/event, Memory, Skill,
    SQLite, migration, and deterministic tests at the required base

## Frozen constraints

1. ChatGPT Web / Mobile remains the sole primary reasoning and decision Agent.
2. Harness Gateway remains deterministic and model-free.
3. Coding Tools MCP remains the sole coding execution backend.
4. Harness Gateway does not reimplement read, edit, shell, Git, PTY,
   sandboxing, or workspace-security tools.
5. Pi and Hermes Agent loops remain outside the runtime path.
6. There is no second Agent/model loop, recovery Agent, automatic planner, or
   automatic continuation.
7. Delegation remains disabled until V4.
8. V2.3 adds no MCP server/client, Tool Broker, network listener, model
   adapter, prompt builder, or deployment behavior.
9. V2.3 uses only Python 3.11+ standard-library facilities and SQLite exposed
   by `sqlite3`; no package dependency is authorized.
10. Every capture, list, manifest selection, reference resolution, result, and
    write is explicit, project-scoped, auditable, and fail closed. Materialized
    inputs/results/writes are bounded; only the documented indexed task-scoped
    event horizon aggregates may scale with one task's event history.
11. Existing V1 task/event guarantees and schema-1/schema-2/schema-3 context
    APIs, canonical bytes, digests, and behavior remain authoritative.
12. Existing migrations `0001_core.sql`, `0002_memory.sql`, and
    `0003_skill_snapshots.sql` remain byte-identical and immutable.
13. Recovery reads only durable SQLite state. It never consults live Skill
    roots, runs FTS, chooses current Memory, or reads the workspace.
14. Recovery never substitutes a newer source, drops a missing reference,
    constructs a new context selection, summarizes content, or chooses an
    implicit latest manifest.
15. Plan acceptance and implementation acceptance do not imply merge,
    experiment creation, deployment, or production readiness.

## V2.3 scope

V2.3 implements only:

- explicit capture of one already validated ContextPacket;
- an immutable task-item snapshot for each captured `(task_id, task_version)`;
- an append-only recovery manifest with exact packet schema and digest;
- ordered exact references for every included ContextItem;
- the complete original ordered `ContextOmission` tuple;
- deterministic keyset-paginated recoverable-task and manifest discovery;
- explicit recovery by manifest UUID only;
- one bounded `recovery.manifest_created` audit event per manifest;
- additive SQLite schema version 4 through `0004_recovery.sql`;
- one-transaction source revalidation before capture;
- one-transaction exact source resolution during recovery;
- byte-identical reconstruction of accepted packet schemas 1, 2, and 3;
- structured missing, scope, version, digest, corruption, and drift failures;
- close/reopen and concurrent append coverage; and
- factual architecture, storage, limits, and operations documentation.

V2.3 does not implement prompt/model-message persistence, model summaries,
reflection, extraction, automatic ContextService capture, automatic resume,
implicit newest/latest selection, task rollback, event/Memory/Skill content
duplication, live Skill refresh, FTS recovery, artifacts/checkpoints, V3 code
indexing/compression, retention/deletion, MCP/network/deployment, telemetry,
system changes, an experiment ref, or permanent-ref movement.

## Compatibility and independent version domains

V2.3 does not create ContextPacket schema 4. These accepted constants remain:

```text
CONTEXT_PACKET_SCHEMA_VERSION = 1
MEMORY_CONTEXT_PACKET_SCHEMA_VERSION = 2
SKILL_CONTEXT_PACKET_SCHEMA_VERSION = 3
SUPPORTED_CONTEXT_PACKET_SCHEMA_VERSIONS = (1, 2, 3)
LATEST_CONTEXT_PACKET_SCHEMA_VERSION = 3
```

The accepted operations remain fixed:

```text
ContextPacket.create(...)                         -> schema 1
ContextService.build_context(...)                -> schema 1
ContextPacket.create_memory_context(...)          -> schema 2
ContextService.build_context_with_memory(...)     -> schema 2
ContextPacket.create_skill_context(...)           -> schema 3
ContextService.build_context_with_skills(...)     -> schema 3
```

V2.3 adds an independent manifest domain:

```text
RECOVERY_MANIFEST_SCHEMA_VERSION = 1
SUPPORTED_RECOVERY_MANIFEST_SCHEMA_VERSIONS = (1,)
```

The database schema advances from 3 to 4. Database, manifest, packet, event,
Memory revision, and Skill metadata versions remain separate. Recovery routes
only on the manifest's exact packet schema and never redirects to a latest
version.

## Module boundaries

| Module | Planned responsibility | Prohibited responsibility |
| --- | --- | --- |
| `core/contracts.py` | Frozen recovery values, requests/results, cursors, summaries, snapshot, failures, limits, and manifest digest | SQLite rows, transport/model payloads, live filesystem state, or speculative APIs |
| `core/context_sources.py` | Pure shared task/event/Memory/Skill ContextItem materialization used byte-for-byte by Context and Recovery | Selection, fitting, persistence, filesystem reads, or service policy |
| `core/context.py` | Preserve schema-1/2/3 selection/fitting while consuming shared materializers | Manifest persistence, recovery selection, models, or schema 4 |
| `core/recovery.py` | Prepare manifests, list, route exact reconstruction, and verify digests | Raw SQLite, latest substitution, source discovery, prompts, or continuation |
| `storage/sqlite.py` | Own schema-4 readiness, capture, keyset queries, exact source/anchor resolution, task snapshots, audit joins, and recovery snapshots | Public connections/rows, live Skill roots, FTS selection, models, or fallback |
| `storage/migrations/0004_recovery.sql` | Add immutable task snapshots, manifests, references, omissions, indexes, checks, FKs, and guards | Modification of 0001-0003, mutable rows, copied immutable source content, or unrelated schema |

`server.py`, Memory/Skill business facades, Skill loader, and Coding Tools MCP
remain behaviorally unchanged. `core/context_sources.py` is an internal pure
module, not a new public waist. Existing source materializers move there
mechanically so ContextService and RecoveryService cannot diverge; schema-1/2/3
goldens prove exact byte identity.

## Limits

| Value | Limit |
| --- | ---: |
| manifest schema versions | exactly 1 |
| supported packet schemas | exactly 1, 2, or 3 |
| references per manifest | 1 through 256 |
| omissions per manifest | 0 through 4 |
| task-event prefix rows per capture/recovery proof | at most 1,001 |
| one canonical task snapshot | 65,536 UTF-8 bytes |
| task/manifest list page | 1 through 100 results |
| task candidates examined per list page | 1,000 |
| recovery error message | 2,048 UTF-8 bytes |
| UUID text | 36 canonical lowercase bytes |
| SHA-256 text | 64 lowercase hexadecimal bytes |
| new Recovery timestamp | exactly 27-byte fixed-microsecond RFC 3339 UTC |
| workspace-root input | 4,096 normalized UTF-8 bytes |

References equal the included packet items; omissions preserve exact original
metadata. V2.3 never persists all candidates or reruns the original selection/
fitting algorithm during recovery.

## Public contracts

All public values are `dataclass(frozen=True, slots=True)` or finite string
enums. Collections are tuples. Direct construction and storage rehydration use
the same validation.

### `RecoveryFailureCode`

```text
invalid_contract
unsupported_manifest_version
operation_task_not_found
task_not_recoverable
manifest_not_found
cursor_anchor_not_found
cursor_scope_mismatch
cursor_anchor_mismatch
snapshot_drift
workspace_boundary_mismatch
reference_not_found
reference_version_mismatch
reference_digest_mismatch
omission_anchor_missing
omission_anchor_mismatch
event_horizon_mismatch
task_snapshot_corruption
manifest_corruption
audit_corruption
packet_digest_mismatch
identity_collision
```

`RecoveryError` has exact retained fields `code: RecoveryFailureCode` and
`message: str`; `str(error)` is `"<code>: <message>"`. It retains no arbitrary
metadata. The message is bounded and may contain only safe task/manifest/
reference/cursor IDs or digests needed at the call site. It never contains workspace text, task
content, event payload, Memory content, Skill Markdown, SQL, tokens, rows, or
credentials. Original exceptions may be chained without changing these fields.

### `RecoveryOperationContext`

| Field | Type and rule |
| --- | --- |
| `operation_task_id` | `str`; canonical lowercase task UUID |
| `project_root` | `str`; normalized absolute path and exact persisted task-root match |
| `actor` | `str`; nonblank accepted event-actor bound |
| `trace_id` | `str`; nonblank accepted event-trace bound |

Capture uses actor/trace for its audit event. Read operations append no event.

### `RecoveryReference`

| Field | Type and rule |
| --- | --- |
| `ordinal` | `int`; zero-based and enclosing manifest requires contiguous ordinals |
| `source_kind` | `ContextSourceKind`; exact item kind |
| `source_id` | `str`; exact ContextItem provenance ID |
| `source_version` | `int`; exact provenance version/sequence |
| `content_sha256` | `str`; exact ContextItem content digest |

One reference corresponds to one included item. The tuple is nonempty, at most
256, starts with exactly one task, uses `task,event,memory,skill` category
order, and has unique source identities. The task reference equals manifest
task ID/version. References do not persist source content or locators.

### `RecoveryManifest`

| Field | Type and rule |
| --- | --- |
| `manifest_id` | `str`; canonical lowercase UUID |
| `manifest_schema_version` | `int`; exactly 1 |
| `task_id` | `str`; canonical lowercase task UUID |
| `task_version` | `int`; nonnegative captured version |
| `workspace_root_sha256` | `str`; SHA-256 of exact normalized root UTF-8 bytes |
| `event_count` | `int`; exact nonnegative captured task-event count |
| `event_watermark` | `int`; captured task-specific maximum sequence, or zero |
| `packet_schema_version` | `int`; exactly 1, 2, or 3 |
| `references` | `tuple[RecoveryReference, ...]`; contiguous 1 through 256 values |
| `omissions` | `tuple[ContextOmission, ...]`; exact original at-most-four tuple |
| `expected_packet_sha256` | `str`; exact captured packet digest |
| `created_at` | `str`; canonical UTC timestamp |
| `created_event_id` | `str`; exact atomic audit-event UUID |
| `created_event_sequence` | `int`; exact positive audit-event sequence |
| `manifest_sha256` | `str`; canonical manifest digest |

The contract validates category ordering, task identity, ordinals, unique
sources, packet-schema/omission-position compatibility, event-count/watermark
bounds, and all omission relationships decidable without content. The final
existing ContextPacket factory validates the complete packet relationships.

### Task snapshots

`recovery_task_snapshots` stores exact canonical task-item JSON, its digest,
and first capture time for each `(task_id, task_version)`. The task is the only
mutable ContextPacket source; events, Memory revisions, Skill observations/
snapshots, and recovery rows are append-only. No other source content is
duplicated.

A later nonterminal transition does not mutate the historical snapshot.
Explicit recovery may return that historical packet while the current task is
`created`, `active`, or `blocked`; a current terminal task is not recoverable.
Current task ID, workspace, title, objective, parent, and creation timestamp
must remain equal to the snapshot's immutable facts.

### `RecoverySnapshot`

The storage-facing contract has exactly these fields, in order:

| Field | Type |
| --- | --- |
| `manifest` | `RecoveryManifest` |
| `current_task` | `TaskRecord` |
| `items` | `tuple[ContextItem, ...]` |

It exposes no connection, row, SQL, live path, mutation, or latest-selection
operation. `items` length and order must equal `manifest.references`; every
item provenance kind/ID/version/content digest must equal its reference, item 0
must equal the immutable task snapshot, and `current_task.task_id` plus
workspace digest must equal the manifest.

### Requests, cursors, summaries, and results

The exact frozen dataclass fields and order are:

| Contract | Fields in order |
| --- | --- |
| `RecoveryCaptureRequest` | `operation: RecoveryOperationContext`, `packet: ContextPacket` |
| `RecoverContextRequest` | `operation: RecoveryOperationContext`, `manifest_id: str` |
| `RecoveryTaskCursor` | `workspace_root_sha256: str`, `created_at: str`, `task_id: str` |
| `RecoveryManifestCursor` | `task_id: str`, `created_event_sequence: int` |
| `RecoverableTaskListRequest` | `project_root: str`, `after: RecoveryTaskCursor | None`, `result_limit: int` |
| `RecoveryManifestListRequest` | `operation: RecoveryOperationContext`, `after: RecoveryManifestCursor | None`, `result_limit: int` |
| `RecoverableTaskSummary` | `task_id: str`, `current_task_version: int`, `status: TaskStatus`, `created_at: str`, `updated_at: str` |
| `RecoveryManifestSummary` | `manifest_id: str`, `task_id: str`, `task_version: int`, `packet_schema_version: int`, `expected_packet_sha256: str`, `reference_count: int`, `omission_count: int`, `created_at: str`, `created_event_sequence: int`, `manifest_sha256: str` |
| `RecoverableTaskListResult` | `tasks: tuple[RecoverableTaskSummary, ...]`, `next_cursor: RecoveryTaskCursor | None` |
| `RecoveryManifestListResult` | `manifests: tuple[RecoveryManifestSummary, ...]`, `next_cursor: RecoveryManifestCursor | None` |

Capture requires `request.operation.operation_task_id == request.packet.task_id`
and exact operation project equality with the packet task item. Recover/list-
manifest requests require operation task/project equality with the selected
manifest. List tuples contain at most `result_limit` values in exact key order.
Manifest-list `next_cursor` is `None` for an empty/final page. Task-list pages
may be empty with a non-`None` scan cursor when the bounded candidate window
contains no manifest-bearing task. Results expose no content or workspace text.

Cursors are scoped continuation capabilities, not free key tuples. Before a
page query, one deferred transaction validates the cursor anchor:

- a task cursor's root digest must equal SHA-256 of the request's exact
  normalized project-root bytes; its task ID must still exist in that project
  with exactly the recorded immutable `created_at`;
- a manifest cursor's task ID must equal the operation task, and its event
  sequence must resolve to an existing manifest for that exact task; and
- malformed fields fail as `invalid_contract`, a missing anchor fails as
  `cursor_anchor_not_found`, project/task reuse fails as
  `cursor_scope_mismatch`, and an existing anchor with a changed immutable key
  fails as `cursor_anchor_mismatch`. None becomes an empty/final page.

A task cursor remains valid if its anchor legally becomes terminal after the
previous page: task ID/project/creation time are unchanged, the anchor is not
returned again, and enumeration continues strictly after its key. Cursor
validation does not promise a cross-page snapshot; restart-from-zero remains
necessary for a newly manifest-bearing task before an earlier cursor.

## Canonical manifest identity

`manifest_sha256` is SHA-256 of canonical UTF-8 JSON containing every manifest
field except itself. References and omissions are complete ordered arrays.
The object includes manifest ID/schema, task ID/version, workspace digest,
event count/watermark, packet schema, references, omissions, expected packet
digest, creation time, audit-event ID, and audit-event sequence.

This creates independent integrity layers:

```text
durable sources -> reconstructed ContextItems -> ContextPacket digest
manifest header + references + omissions + audit identity -> manifest digest
```

Neither digest is a signature or a substitute for database/file permissions.

## Service surface

`RecoveryService` exposes exactly:

```text
capture_context(RecoveryCaptureRequest) -> RecoveryManifest
list_recoverable_tasks(RecoverableTaskListRequest) -> RecoverableTaskListResult
list_manifests(RecoveryManifestListRequest) -> RecoveryManifestListResult
recover_context(RecoverContextRequest) -> ContextPacket
```

Capture is the only write and is always explicit after a packet build. The
service derives included references, exact omissions, captured event count,
manifest/audit UUIDs, timestamp, and root digest, then delegates those proposed
values plus the complete packet for transactional revalidation. The repository
recomputes every derivable value, inserts the audit event, binds its returned
sequence, computes the final manifest digest, and returns the completed
RecoveryManifest. No caller predicts or supplies an audit sequence or final
manifest digest.

Captured `event_count` is exactly the number of included event references plus
the sum of `omitted_item_count` for every event omission. That arithmetic is
necessary but not sufficient because event sequence is repository-global and
other tasks create gaps. Storage therefore proves task-scoped ranks against the
durable event prefix; it never trusts packet validation alone. Memory/Skill
omissions never contribute to event count.

### Task-scoped event rank and boundary proof

Capture, targeted recovery, current-manifest precommit, and full readiness use
`idx_harness_events_task_sequence` to read at most the first
`MAX_CONTEXT_EVENT_CANDIDATES + 1` (1,001) events for the exact task and
`sequence <= event_watermark`, ordered by sequence. Let `E` be captured
`event_count`, `I` the included event-reference count, `C = min(E, 1000)`, and
`prefix` that bounded result. The following all must hold:

1. `prefix` length is `min(E, 1001)` and every included event reference equals
   `prefix[0:I]` by event ID and sequence, proving the included events are the
   task-scoped prefix rather than an arbitrary ascending subsequence.
2. An event `item_limit` or `byte_limit` omission exists exactly when `I < C`;
   it has count `C - I`, and its first identity/version is `prefix[I]`. For
   packet schemas 2/3 its position is exactly `I`; schema 1 stores `NULL` but
   validates the same internal rank.
3. An event `candidate_limit` omission exists exactly when `E > 1000`; it has
   count `E - 1000`, and its first identity/version is `prefix[1000]`. For
   schemas 2/3 its position is exactly 1000; schema 1 stores `NULL` while
   validating that boundary.
4. No other event omission exists, `I` plus both applicable counts equals `E`,
   and `event_watermark` is zero iff `E` is zero, otherwise the task-scoped MAX
   sequence inside the captured horizon.

Capture maps any supplied-packet disagreement with this transaction snapshot to
`snapshot_drift`. Explicit recovery maps every event-row or event-omission
identity/rank/boundary disagreement inside the captured horizon, including a
missing recorded event first-anchor row, to `event_horizon_mismatch`. The
`omission_anchor_missing` and `omission_anchor_mismatch` codes are reserved for
Memory/Skill omission anchors after the event-horizon proof succeeds. Non-anchor
omitted content remains outside integrity claims.

Task listing examines at most 1,000 exact-project nonterminal task candidates
in `(created_at ASC, task_id BINARY ASC)` order, applies one indexed manifest
`EXISTS` probe per candidate, and returns at most `result_limit` tasks. Its
cursor carries the request root digest plus the last examined task key, which
can differ from the last returned key; this permits bounded progress through
candidates without manifests.

Task-list pages are individually deterministic but are not one cross-call
snapshot. A task created before the cursor that receives its first manifest
concurrently can be observed only by restarting enumeration from `after=None`.
This limitation is explicit and no concurrent-insert no-loss claim is made.

Manifest listing names one task/project and orders by the strictly increasing
`created_event_sequence ASC`. It reads `result_limit + 1`, returns at most 100,
and uses the operation task ID plus last returned event sequence as its next
cursor only when an extra row exists. Each task or manifest page uses exactly
one deferred transaction; neither operation chooses a manifest.

Task listing validates every returned TaskRecord and performs no total-history
count. Manifest listing
fully reconstructs and validates the header, references, omissions, canonical
manifest digest, and audit event for every at-most-100 returned summary inside
the same transaction. One malformed returned row fails the whole page with
`manifest_corruption`; no partial page or skipped row is returned. External
mutation while storage is open remains unsupported, while initialization/
reopen readiness validates all history.

Recovery requires an explicit manifest UUID. It receives one RecoverySnapshot,
routes on exact packet schema, calls the corresponding existing factory with
recorded task version/watermark/items/omissions, and returns only when the
canonical packet digest equals `expected_packet_sha256`. There is no default,
latest, fallback, new build, or write.

## Atomic capture transaction

`SQLiteStorage.persist_recovery_manifest(...)` uses one `BEGIN IMMEDIATE`:

1. re-read the operation task and require exact project scope;
2. require current status `created`, `active`, or `blocked`;
3. require current task version and complete task item to equal packet item 0;
4. count task events, calculate the current task-specific watermark, and read
   the bounded first-at-most-1,001 task-event prefix before adding the audit
   event;
5. require those values to equal manifest event count/watermark;
6. prove included event references are the exact task prefix and prove every
   event omission's task-scoped rank/count/candidate boundary as frozen above;
7. resolve included Memory by exact immutable `(memory_id, version)` and
   validate project/task scope, provenance, and content;
8. resolve included Skill by exact observation/binding/snapshot and validate
   repository project scope or administrator visibility;
9. materialize every source through the same pure code as ContextService and
   require the complete item tuple to equal the supplied packet;
10. resolve every Memory/Skill omission's first source identity/version/scope;
    event omission anchors were already resolved at their exact prefix ranks,
    and no step loads live files or selects latest state;
11. reconstruct the packet using its recorded schema/omissions and verify its
    digest;
12. insert-or-exactly-validate the task snapshot;
13. insert the bounded `recovery.manifest_created` audit event;
14. bind its returned positive sequence into the final manifest digest and
    insert manifest, contiguous reference rows, and contiguous omission rows;
15. reconstruct only the current manifest/audit join and verify manifest and
    packet digests, counts, ordinals, event ranks/boundaries, and source
    reachability; and
16. commit everything or roll everything back.

The audit event is intentionally the first task event after the captured
horizon. Its canonical payload contains exactly these keys and no others:

```text
event_count
event_watermark
manifest_id
manifest_schema_version
omission_count
packet_schema_version
packet_sha256
reference_count
task_version
```

It is bounded to 4,096 UTF-8 bytes and contains no manifest digest, source
content, or workspace path. Omitting `manifest_sha256` is deliberate: the
audit sequence does not exist until the event insert completes. The final
manifest digest then binds the immutable audit event ID and returned sequence,
so identity flows in one direction without predicting AUTOINCREMENT state.

Every precommit check, targeted recovery, list-manifest validation, and full
readiness check requires the bound audit row to satisfy all of these exact
invariants:

- `event_id == created_event_id`, `sequence == created_event_sequence`, and
  `task_id == manifest.task_id`;
- `event_type == "recovery.manifest_created"` and `schema_version == 1`;
- `sequence > event_watermark`, and no event for the same task has a sequence
  strictly between the watermark and this sequence;
- `occurred_at == manifest.created_at` and `parent_event_id is None`; and
- `payload_json` is byte-for-byte equal to the canonical JSON object formed
  from the nine fields above and the corresponding manifest values.

The normal write path validates at most 256 included references, four omission
anchors, one bounded 1,001-row task-event prefix, one task snapshot, one
manifest, and one audit event. The indexed, task-scoped event `COUNT`/`MAX` used
to prove the captured horizon are the only history-length-related aggregates
permitted in capture; recovery permits the corresponding indexed task-scoped
prefix `COUNT`. No other normal operation may run repository-wide readiness,
integrity/FK pragmas, FTS integrity, or an unscoped historical scan while
holding its transaction.

A successfully captured packet cannot be captured again unchanged: its own
audit event advances the task event horizon, so a repeat request for the stale
packet returns `snapshot_drift`. There is no hidden idempotency key or existing-
manifest substitution. UUID/digest collisions also fail atomically.

## Exact recovery read transaction

`SQLiteStorage.read_recovery_snapshot(...)` uses one deferred `BEGIN`:

1. load the explicit manifest and exact task snapshot;
2. require operation task/project identity and workspace-digest parity;
3. validate the task snapshot JSON/digest and current TaskRecord before applying
   the terminal-state business rule: a lower current version is corruption; an
   equal version requires all nine fields to equal the snapshot; a greater
   version requires immutable fields equal, `updated_at >= snapshot.updated_at`,
   and a status reachable from the snapshotted status in exactly the version
   delta under the accepted Task transition graph;
4. only after that integrity check, require current status `created`, `active`,
   or `blocked`;
5. rehydrate contiguous references/omissions into a validated manifest and
   verify `manifest_sha256`;
6. load and validate the bound `recovery.manifest_created` audit event;
7. require the count of task events with `sequence <= event_watermark` to equal
   captured `event_count`, read at most the first 1,001 such task events, and
   re-prove every included-event rank and event-omission boundary. Any missing
   or identity-mismatched event row or event omission anchor inside this
   horizon is classified here as `event_horizon_mismatch`;
8. reconstruct the task item from the immutable task snapshot;
9. resolve every exact event, historical Memory revision, and Skill
   observation/snapshot in reference order. Event identity and sequence have
   already passed the horizon proof; an included event whose reconstructed
   content digest differs from its persisted reference is classified here as
   `reference_digest_mismatch`;
10. resolve every remaining Memory/Skill omission anchor by identity/version/
    boundary;
11. verify each item digest against its reference;
12. construct one RecoverySnapshot; and
13. commit the read transaction.

Events appended after the watermark, including the manifest audit event, do
not invalidate recovery. A later Memory update leaves the historical revision.
A changed/deleted live Skill source does not affect its SQLite snapshot. A
later nonterminal task transition does not rewrite the historical task item. A
legally reached higher-version terminal task passes snapshot-integrity checks
and then produces `task_not_recoverable`; an illegally changed same-version
terminal status produces `task_snapshot_corruption`.

The event-prefix count plus bounded rank proof detects missing rows, skipped
prefix events, wrong first anchors, count drift, and candidate-boundary drift
inside the captured horizon even when events are represented only by omissions.
It does not detect a validly shaped content change to a nonincluded omitted
event, because no content digest for that item is persisted and its bytes are
absent from the packet. Global event sequences need not be contiguous because
other tasks may occupy gaps; all ranks are task-scoped.

## Omission anchor validation

Omissions are authenticated packet metadata, not included content references.
V2.3 persists their exact fields and resolves each first omitted source to prove
identity, version, scope, and the applicable bounded boundary rule:

- event: exact UUID/sequence/task at the frozen task-scoped prefix rank, with
  exact examined-range or candidate-boundary count;
- memory: exact immutable revision and compatible project/task scope; and
- skill: exact immutable observation/snapshot and compatible repository or
  administrator scope.

Task omissions are invalid. Candidate-limit is event-only. Schema-1 positions
are `NULL`; schema-2/3 positions are required nonnegative integers. Existing
packet factories validate count, position, reason, category order, candidate
ranges, endpoints, and watermark relationships.

Unreferenced omitted event/Memory/Skill content is not copied or authenticated.
A valid content change to an omitted item cannot change recovered packet bytes
and is outside V2.3 packet-integrity claims. First anchors authenticate recorded
identity/version/scope fields and, for events, rank/count/boundary semantics,
but not omitted content. Missing anchors or identity/version/scope/rank
mismatches fail because those fields are packet semantics.

## SQLite schema 4

`0004_recovery.sql` adds exactly four tables.

### `recovery_task_snapshots`

| Column | Rule |
| --- | --- |
| `task_id TEXT NOT NULL` | task FK and primary-key component |
| `task_version INTEGER NOT NULL` | nonnegative primary-key component |
| `canonical_task_json TEXT NOT NULL` | exact canonical task content, 1 through 65,536 UTF-8 bytes |
| `content_sha256 TEXT NOT NULL` | lowercase SHA-256 of content bytes |
| `first_captured_at TEXT NOT NULL` | canonical bounded UTC timestamp |

Primary key is `(task_id, task_version)`. Insert-or-validate permits reuse only
when canonical task JSON and its digest match. An existing row retains its
original `first_captured_at`; a later manifest timestamp need only be at or
after that stored timestamp. UPDATE and DELETE are rejected.

### `recovery_manifests`

| Column | Rule |
| --- | --- |
| `manifest_id TEXT PRIMARY KEY` | canonical lowercase UUID |
| `manifest_schema_version INTEGER NOT NULL` | exactly 1 |
| `task_id TEXT NOT NULL` | task and task-snapshot FK component |
| `task_version INTEGER NOT NULL` | task-snapshot FK component |
| `workspace_root_sha256 TEXT NOT NULL` | lowercase SHA-256 |
| `event_count INTEGER NOT NULL` | nonnegative |
| `event_watermark INTEGER NOT NULL` | nonnegative; zero iff count is zero |
| `packet_schema_version INTEGER NOT NULL` | exactly 1, 2, or 3 |
| `reference_count INTEGER NOT NULL` | 1 through 256 |
| `omission_count INTEGER NOT NULL` | 0 through 4 |
| `expected_packet_sha256 TEXT NOT NULL` | lowercase SHA-256 |
| `created_at TEXT NOT NULL` | canonical bounded UTC timestamp |
| `created_event_id TEXT NOT NULL UNIQUE` | composite audit-event FK |
| `created_event_sequence INTEGER NOT NULL UNIQUE` | exact audit sequence FK and manifest-list order |
| `manifest_sha256 TEXT NOT NULL UNIQUE` | canonical manifest digest |

The table has restrictive FKs to the task, composite task snapshot, and exact
`(created_event_sequence, created_event_id, task_id)` audit-event identity.
Manifest digest includes unique manifest/event IDs and the sequence, so
separate captures remain distinct.

### `recovery_manifest_references`

| Column | Rule |
| --- | --- |
| `manifest_id TEXT NOT NULL` | restrictive FK and primary-key component |
| `ordinal INTEGER NOT NULL` | 0 through 255 primary-key component |
| `source_kind TEXT NOT NULL` | task/event/memory/skill |
| `source_id TEXT NOT NULL` | bounded accepted source ID |
| `source_version INTEGER NOT NULL` | accepted kind-specific lower bound |
| `content_sha256 TEXT NOT NULL` | lowercase SHA-256 |

Primary key is `(manifest_id, ordinal)`. A unique key on
`(manifest_id, source_kind, source_id)` rejects duplicates. Insert guards
require ordinal below the parent count. UPDATE/DELETE are rejected.

### `recovery_manifest_omissions`

| Column | Rule |
| --- | --- |
| `manifest_id TEXT NOT NULL` | restrictive FK and primary-key component |
| `ordinal INTEGER NOT NULL` | 0 through 3 primary-key component |
| `source_kind TEXT NOT NULL` | event/memory/skill only |
| `reason TEXT NOT NULL` | item_limit/byte_limit/candidate_limit |
| `omitted_item_count INTEGER NOT NULL` | positive |
| `first_omitted_source_id TEXT NOT NULL` | bounded accepted source ID |
| `first_omitted_source_version INTEGER NOT NULL` | kind-specific lower bound |
| `first_omitted_position INTEGER` | NULL for schema 1; nonnegative otherwise |

Primary key is `(manifest_id, ordinal)`. Insert guards require ordinal below
parent count and enforce candidate/event plus position/schema compatibility.
UPDATE/DELETE are rejected.

### Indexes, triggers, and exact inventory

The migration adds exactly these six named secondary indexes; column order,
uniqueness, and partial predicates are frozen:

| Name | Exact definition |
| --- | --- |
| `idx_tasks_recovery_order` | nonunique on `tasks(workspace_root, created_at, task_id)` with `WHERE status IN ('created', 'active', 'blocked')` |
| `ux_harness_events_recovery_identity` | unique, nonpartial on `harness_events(sequence, event_id, task_id)` |
| `idx_recovery_manifests_task_sequence` | nonunique, nonpartial on `recovery_manifests(task_id, created_event_sequence, manifest_id)` |
| `idx_recovery_manifests_snapshot` | nonunique, nonpartial on `recovery_manifests(task_id, task_version, manifest_id)` |
| `idx_recovery_manifest_references_source` | nonunique, nonpartial on `recovery_manifest_references(source_kind, source_id, source_version, manifest_id, ordinal)` |
| `idx_recovery_manifest_omissions_anchor` | nonunique, nonpartial on `recovery_manifest_omissions(source_kind, first_omitted_source_id, first_omitted_source_version, manifest_id, ordinal)` |

Table primary keys and declared UNIQUE constraints still create SQLite-owned
autoindexes; they are verified separately and are not additional named
secondary indexes. References declare UNIQUE
`(manifest_id, source_kind, source_id)`. Omissions declare UNIQUE
`(manifest_id, source_kind, first_omitted_source_id)`.

The migration creates exactly these twelve triggers:

| Table | Validate insert | Reject update | Reject delete |
| --- | --- | --- | --- |
| `recovery_task_snapshots` | `recovery_task_snapshots_validate_insert` | `recovery_task_snapshots_prevent_update` | `recovery_task_snapshots_prevent_delete` |
| `recovery_manifests` | `recovery_manifests_validate_insert` | `recovery_manifests_prevent_update` | `recovery_manifests_prevent_delete` |
| `recovery_manifest_references` | `recovery_manifest_references_validate_insert` | `recovery_manifest_references_prevent_update` | `recovery_manifest_references_prevent_delete` |
| `recovery_manifest_omissions` | `recovery_manifest_omissions_validate_insert` | `recovery_manifest_omissions_prevent_update` | `recovery_manifest_omissions_prevent_delete` |

Snapshot insert validation requires the exact current task/version and a
capture timestamp not before task creation. Manifest insert validation requires
the exact snapshot, `created_at >= first_captured_at`, and the locally provable
audit identity/type/schema/task/sequence/horizon/time/parent shape. Reference
insert validation enforces parent count, task-only ordinal zero, exact parent
task identity/version at ordinal zero, no later task kind, and kind-specific
ID/version bounds. Omission insert validation enforces parent count, no task
kind, event-only candidate-limit, and packet-schema/position compatibility.
Complete canonical JSON/SHA/category-order/payload equality and immutable-source
validation remain precommit/readiness responsibilities.

The exact foreign keys are all immediate (not DEFERRABLE), use `ON UPDATE
RESTRICT ON DELETE RESTRICT`, and have these child-to-parent column sequences:

| Child columns | Parent columns |
| --- | --- |
| `recovery_task_snapshots(task_id)` | `tasks(task_id)` |
| `recovery_manifests(task_id)` | `tasks(task_id)` |
| `recovery_manifests(task_id, task_version)` | `recovery_task_snapshots(task_id, task_version)` |
| `recovery_manifests(created_event_sequence, created_event_id, task_id)` | `harness_events(sequence, event_id, task_id)` |
| `recovery_manifest_references(manifest_id)` | `recovery_manifests(manifest_id)` |
| `recovery_manifest_omissions(manifest_id)` | `recovery_manifests(manifest_id)` |

Every new persisted INTEGER uses `typeof(column) = 'integer'` and a lower bound
plus the SQLite signed-64 maximum `9223372036854775807`; the smaller version,
count, ordinal, schema, and page limits above continue to apply. Every Recovery-
owned persisted timestamp is exactly the 27-byte fixed-microsecond UTC form.

## Migration and readiness

Migration discovery requires exact contiguous `0004_recovery.sql`. Before
applying it, the same `BEGIN IMMEDIATE` verifies accepted Memory and Skill
readiness. Failure in prerequisite readiness, any DDL, migration-record insert,
or recovery readiness leaves exact schema 3 with no recovery object.

Initialization/reopen verifies exact table columns/order, primary/unique keys,
indexes and column order, triggers and normalized definitions, FKs/actions,
`foreign_key_check`, and absence of missing/extra planned recovery objects.

Full recovery readiness may scan recovery history only at initialize/reopen.
It validates task snapshot JSON/digests, manifest/reference/omission contracts,
contiguous ordinals/counts, manifest digest, every exact audit invariant,
included event/Memory/Skill reachability/scope/content digests, the bounded
task-event prefix/rank/boundary proof (including event-row and event-anchor
classification), and Memory/Skill omission-anchor identity/version/scope
reachability without claiming omitted-content authentication.

A task may legitimately advance beyond a snapshot. For every snapshot,
readiness requires a current version no lower than the captured version; equal
versions require all nine TaskRecord fields equal, while higher versions require
immutable identity, monotonic `updated_at`, and exact-version-delta reachability
under the accepted transition graph. A legally reached terminal current task is
integrity-valid but explicit recovery rejects it. There is no repair, deletion,
regeneration, FTS rebuild, live filesystem fallback, or migration rewrite.

## Failure precedence

When multiple states are invalid in one transaction, precedence is:

1. invalid contract or unsupported version;
2. operation task missing;
3. explicit manifest missing;
4. cursor anchor missing;
5. operation-task/project mismatch;
6. cursor scope or immutable-anchor mismatch;
7. malformed task snapshot or illegal current/snapshot relationship;
8. current terminal/nonrecoverable task;
9. capture drift;
10. persisted manifest/reference/omission contract, row, or canonical
     manifest-digest corruption not classified by the event-horizon proof;
11. audit corruption;
12. event-horizon count/rank/boundary failure;
13. included event content-digest mismatch after successful event-horizon
    validation;
14. included Memory/Skill reference missing/version/scope/digest failure;
15. Memory/Skill omission-anchor missing/scope/version failure; and
16. final packet digest mismatch.

Operations skip inapplicable entries but never reorder the entries they use.
Capture, list-manifests, and recover-context all map a missing
`operation_task_id` to `operation_task_not_found` before revealing manifest or
cursor existence. List-recoverable-tasks has no operation task.

Expected Recovery failures never become empty results, new builds, newest
versions, or generic success. SQLite operational failures map to StorageError;
persisted malformed facts map to finite Recovery codes with bounded messages.

Scenario-to-code mapping is fixed:

| Scenario | Code |
| --- | --- |
| invalid request/cursor/field or unsupported packet at capture | `invalid_contract` |
| unknown manifest schema | `unsupported_manifest_version` |
| operation task absent in capture, list-manifests, or recover-context | `operation_task_not_found` |
| legally reached higher-version terminal task | `task_not_recoverable` |
| explicit manifest absent | `manifest_not_found` |
| otherwise-valid cursor anchor row absent | `cursor_anchor_not_found` |
| task cursor root or manifest cursor task differs from request scope | `cursor_scope_mismatch` |
| existing cursor anchor has a different immutable time/key identity | `cursor_anchor_mismatch` |
| capture task/version/event count/watermark/source changed | `snapshot_drift` |
| operation/root/repository-skill project mismatch | `workspace_boundary_mismatch` |
| included event row/identity/sequence, or event omission first-anchor identity/rank/boundary, differs inside the captured horizon | `event_horizon_mismatch` |
| included Memory/Skill source row absent after the event-horizon proof | `reference_not_found` |
| included Memory/Skill identity exists but version/scope differs | `reference_version_mismatch` |
| included reconstructed event/Memory/Skill content differs from its persisted reference after the applicable identity checks | `reference_digest_mismatch` |
| Memory/Skill omission first-source row absent | `omission_anchor_missing` |
| Memory/Skill omission first-source identity/version/scope differs | `omission_anchor_mismatch` |
| malformed task snapshot, current version regression, same-version full-task mismatch, or unreachable higher-version state | `task_snapshot_corruption` |
| malformed manifest/reference/omission/list row or canonical manifest mismatch | `manifest_corruption` |
| audit event missing/type/task/payload/time mismatch | `audit_corruption` |
| final factory bytes/digest differ | `packet_digest_mismatch` |
| generated manifest/event UUID or canonical manifest digest collision | `identity_collision` |

## Concurrency

- Capture builds outside the lock and revalidates the complete snapshot under
  `BEGIN IMMEDIATE`; intervening task/event/source changes yield complete
  success on one state or `snapshot_drift`.
- Recovery uses one deferred read transaction and sees complete before/after
  state, never a mixture.
- Later events are allowed because consistency is scoped to the watermark.
- Later Memory revisions and Skill builds do not mutate exact old sources.
- Two captures from the same pre-write packet serialize: exactly one may commit
  and the other observes the new audit event and returns `snapshot_drift`.

## Storage and security impact

The first capture of a task version persists one at-most-65,536-byte task
snapshot, one manifest, 1-256 references, 0-4 omissions, and one bounded event.
Later manifests for that task version reuse the snapshot. Recovery history has
no automatic retention; operators own backup, permissions, and disk capacity.
A restorable database backup is required before applying schema 4 to durable
data; no down migration exists.

Recovery rows contain IDs, digests, timestamps, versions, kinds, and omission
counts. The task snapshot duplicates the already-persisted task item for an
exact historical version. Callers must not place secrets in tasks, events,
Memory, Skills, packets, manifests, traces, or fixtures.

Project isolation uses exact normalized persisted workspace bytes. Public
manifests expose only the root digest and failures expose no root/content. A
repository Skill must match the task project; administrator Skill retains its
accepted cross-project read-only snapshot semantics. Recovery opens no file,
follows no path, imports/executes no skill, grants no permission, invokes no
command, and uses no network.

## Compatibility and rollback

- migrations 0001-0003 remain byte-identical;
- all V1, Memory, Skill, and schema-1/2/3 context behavior remains compatible;
- `LATEST_CONTEXT_PACKET_SCHEMA_VERSION` remains 3;
- older code without migration 0004 fails closed on a schema-4 database;
- rollback requires matching sources or restoration of the pre-upgrade backup;
- rejection of an unmerged candidate discards only its task branch/test DBs;
- no task performs destructive cleanup or downgrade.

## Deterministic test strategy

Tests use standard-library `unittest`, offline temporary databases, and bounded
fixtures. They invoke no model, network, MCP client/transport, live Skill root
during recovery, Docker, root, host administration, or production service.

### Contract and canonical tests

- exact dataclass fields, frozen/slots behavior, enums, constants, exports;
- UUID/timestamp/root-digest/packet-schema/count/SHA bounds;
- kind-specific IDs/versions, task-first/category order, uniqueness, and
  contiguous 1/256 accepted versus 0/257 rejected references;
- 0/4 accepted versus 5 rejected omissions, ordering, candidate restriction,
  schema-1 NULL versus schema-2/3 required positions;
- event count/watermark contradictions and endpoint bounds;
- manifest canonical JSON/digest goldens for schemas 1/2/3;
- direct-construction digest contradictions;
- task root-digest/timestamp/UUID cursor and manifest task/positive audit-
  sequence cursor validation;
- exact finite missing-task, cursor-anchor, cursor-scope, cursor-key, and event-
  horizon failures with bounded content-safe messages; and
- bounded content-safe errors and chained causes.

### Migration and storage tests

- fresh schema 0->4 and exact schema 3->4 upgrade;
- repeated initialize, close/reopen, checksum, exact contiguous names;
- byte identity of migrations 0001/0002/0003;
- exact four-table/index/trigger/FK inventory;
- rollback on prerequisite Memory/Skill readiness, each DDL group, migration
  record, and recovery readiness failure;
- schema remains 3 and no recovery object remains after failed upgrade;
- task snapshot reuse and immutable update/delete rejection;
- atomic event/manifest/reference/omission write with every injected failure;
- current-manifest-only precommit SQL under large unrelated history;
- bounded at-most-1,001-row task-event prefix reads with no unscoped event scan;
- task/project and administrator/repository Skill isolation;
- task keyset pages across timestamp ties, bounded empty scan pages, restart-
  from-zero discovery, and manifest event-sequence pages across concurrent later
  inserts;
- cross-project/task cursor reuse, fabricated missing anchors, immutable-key
  mismatch, and legally terminalized task-cursor continuation;
- row/count/ordinal/schema/timestamp/digest/source corruption matrices;
- audit corruption for identity/sequence cross-pairing, type, schema, task,
  first-after-watermark, time, parent, and exact canonical payload;
- reopen detects corruption without repair; and
- no plaintext workspace in manifest/reference/omission/audit rows.

### Capture and recovery tests

- schema-1/2/3 packets with and without omissions capture, close, reopen, and
  recover with identical canonical JSON and packet digest;
- all accepted item/byte/candidate omission combinations and positions;
- interleaved global sequences and a contract-valid malicious packet that skips
  an earlier task event before a later included event are rejected at capture;
- included-event prefix ranks, examined-range anchor/count, and 1,000-candidate
  boundary are re-proved after reopen for schemas 1/2/3;
- capture rejects a valid stale packet after intervening task/event change and
  commits no fragment;
- manifest event appears after captured watermark;
- later events do not alter old recovery;
- missing row/count drift or event omitted-anchor identity/rank mismatch inside
  the captured horizon returns `event_horizon_mismatch`, while missing/corrupt
  Memory/Skill omission anchors use the omission-anchor codes and valid content
  changes to nonincluded omitted events remain outside packet-integrity claims;
- after event-horizon identity/rank validation succeeds, changing an included
  event payload without changing its persisted reference digest returns
  `reference_digest_mismatch`;
- when audit corruption coexists with included-event content drift,
  `audit_corruption` wins; when event-horizon corruption coexists with that
  content drift, `event_horizon_mismatch` wins;
- nonterminal task transitions preserve explicit historical task bytes while a
  terminal current task is excluded/rejected;
- equal-version full TaskRecord mismatch, newer-version timestamp regression,
  version regression, immutable task-field drift, and root corruption fail;
- Memory update still resolves the historical revision; missing/corrupt
  revision fails without newest fallback;
- live Skill deletion/change is irrelevant and loader sentinels are untouched;
- missing/corrupt Skill observation/snapshot or project mismatch fails;
- Memory/Skill omission-anchor failures differ from included-reference failures;
- absent operation tasks fail distinctly for capture, list-manifests, and
  recover-context before manifest/cursor disclosure;
- manifest ID is mandatory, multiple manifests imply no latest, and recapturing
  the same stale packet after its audit event returns `snapshot_drift`;
- concurrent recovery sees one complete read snapshot;
- repeated recovery is byte-identical and writes nothing; and
- packet/manifest digest mismatch returns nothing.

### Compatibility and negative-capability proof

- accepted schema-1/2/3 packet goldens stay byte-identical;
- all existing 232 tests pass before recovery tests are counted;
- shared materializers produce identical task/event/Memory/Skill items;
- offline health reports schema 4 and starts no listener;
- static scans and injected sentinels prove no model, prompt, summary, MCP,
  Tool Broker, subprocess/shell, Git, network, FTS recovery, live Skill loader,
  automatic capture/resume, delegation, or dependency; and
- full suite, compileall, diff, migration/dependency identity, and fsck pass.

Minimum implementation verification:

```text
python -m unittest tests.test_recovery_contracts -v
python -m unittest tests.test_recovery_storage -v
python -m unittest tests.test_recovery_service -v
python -m unittest tests.test_recovery_context -v
python -m unittest discover -s tests -p "test_*.py" -v
python -m compileall -q src tests
git diff --check
git status --short --branch
git fsck --full
```

Local Python 3.11+ and authoritative trusted-mode Linux results are reported
separately. Environment limitations never replace a source test.

## Implementation checkpoints

After exact plan acceptance and documentation closeout:

1. **Contracts/shared materialization** - values, failures, limits, digest,
   cursors, snapshot, mechanical shared source functions, goldens, pure tests.
2. **Migration/readiness** - only 0004, exact inventory, atomic upgrade, task
   snapshots, manifests/references/omissions, corruption and migration tests.
3. **Bounded capture repository** - exact source/anchor revalidation, snapshot
   reuse, audit, current-manifest precommit, injection, no global write scans.
4. **Read/discovery repository** - keyset lists and one-transaction exact
   RecoverySnapshot without live source access.
5. **Recovery service** - four operations, schema routing, exact factory
   reconstruction, digest equality, no fallback.
6. **Candidate closeout** - focused/full verification, platform report,
   factual docs, complete diff/security/storage review, one scoped commit, push
   only the implementation branch.

No checkpoint may respond to failure by adding a dependency, weakening an
integrity gate, using a live/latest fallback, changing architecture, deploying,
moving refs, invoking a model, or beginning V3/V4.

## Planned implementation files

Expected additions:

```text
docs/architecture/V2_RECOVERY.md
src/harness_gateway/core/context_sources.py
src/harness_gateway/core/recovery.py
src/harness_gateway/storage/migrations/0004_recovery.sql
tests/test_recovery_contracts.py
tests/test_recovery_storage.py
tests/test_recovery_service.py
tests/test_recovery_context.py
```

Expected bounded modifications include `core/contracts.py`, `core/context.py`,
`core/__init__.py`, `storage/sqlite.py`, `tests/test_storage.py`, README,
AGENTS, architecture, PROJECT_STATE, and DEVLOG. `server.py`, dependencies,
migrations 0001-0003, Memory/Skill business services, production configuration,
and system state remain unchanged unless an accepted V2.3-only correction
demonstrates a necessary compatibility edit.

## Planning-candidate workflow

This documentation-only branch descends from exact accepted V2.2 closeout
`6b2c0e97e2acb1352542551ebfde02a1fdaa5ab3`. The initial candidate changes
only:

```text
docs/exec-plans/active/v2-cross-session-recovery.md
docs/exec-plans/active/v2-capability-layer.md
AGENTS.md
README.md
docs/architecture/ARCHITECTURE.md
docs/architecture/V2_CONTEXT.md
research/PROJECT_STATE.md
research/DEVLOG.md
```

Planning checks:

```text
python -m unittest discover -s tests -p "test_*.py"
python -m compileall -q src tests
git diff --check
git status --short --branch
git diff --name-status
git diff --stat
git diff --exit-code -- src tests pyproject.toml src/harness_gateway/storage/migrations
git diff --cached --name-status
git fsck --full
```

Planning commit message:

```text
docs: plan v2.3 cross-session recovery
```

Push only `task/v2-cross-session-recovery-plan`. Submit its exact SHA to the
fixed ChatGPT Web control conversation for substantive review of contracts,
task snapshots, schema, transaction bounds, omissions, corruption, pagination,
and no-fallback behavior.

Review corrections remain documentation-only, append linearly, rerun checks,
and receive a new SHA-bound review. After acceptance, a documentation-only
closeout records the accepted candidate. The implementation branch starts only
from that exact closeout.

The substantive plan review accepted exact candidate
`650c4906fad66efd2bfd9dab457f475a684e31d9` with no P0, P1, or P2 findings.
The documentation-only closeout was accepted by the fixed conversation at
`23653056b053c76496fbff68824c13fdb0d48300`; implementation now descends from
that exact SHA.

The following planning handoff is a historical checkpoint and does not
describe the current accepted implementation state.

Historical planning handoff:

```text
change_origin: codex-bootstrap
required_base: 6b2c0e97e2acb1352542551ebfde02a1fdaa5ab3
predecessor_candidate: 650c4906fad66efd2bfd9dab457f475a684e31d9
predecessor_decision: accepted
branch: task/v2-cross-session-recovery-plan
plan_scope: v2.3-cross-session-recovery-only
review_status: pending-chatgpt-review
plan_review_status: accepted
accepted_plan_candidate: 650c4906fad66efd2bfd9dab457f475a684e31d9
implementation_authorized: v2.3-only
implementation_present: true
implementation_review_status: pending-chatgpt-review
implementation_scope: v2.3-only
experiment_eligible: false
deployed: false
runtime_impact: additive deterministic recovery candidate
storage_impact: additive schema 4 through 0004_recovery.sql
security_impact: exact project scope, immutable sources, fail-closed recovery
dependency_impact: none
migration_impact: none
production_impact: none
```

## Planning closeout

The fixed ChatGPT Web review accepted substantive candidate
`650c4906fad66efd2bfd9dab457f475a684e31d9` with synchronized ancestry and no
P0/P1/P2 findings. The accepted decisions cover the bounded task-event horizon
proof, scope-bound cursors, finite operation-task failure, event-horizon-only
classification for event rows and anchors, and the explicit event
content-digest precedence. This closeout changes documentation only and does
not add runtime code, tests, dependencies, migrations, deployment, an
experiment reference, or permanent-ref movement.

The documentation-only plan closeout commit message is:

```text
docs: close v2.3 recovery plan review
```

It is pushed only to `task/v2-cross-session-recovery-plan` and was accepted by
the fixed ChatGPT Web conversation. The implementation branch was then created
from that exact closeout.

## Future implementation handoff

The implementation branch `task/v2-cross-session-recovery` was created from
exact closeout `23653056b053c76496fbff68824c13fdb0d48300`, never a stale local
ref. The first implementation candidate and two linear fix candidates were
reviewed by ChatGPT Web; the final candidate
`b4166d30e9190f98c9210266c007f0f0e37e045b` was accepted with no P0, P1, or P2
findings. It preserves the exact V2.3 boundary, makes schema-4
migration/readiness atomic, strengthens recovery object readiness and insert
guards, fixes task cursor and snapshot-time invariants, enforces
workspace/watermark parity and orphan detection, and covers 23 focused recovery
cases alongside 255 total offline tests.

The accepted closeout records exact branch/base/candidate, files/purpose,
commands/results, failures/skips, untested paths, storage/security/
compatibility impact, remaining work, and:

The following handoff metadata is a superseded historical checkpoint; the
current accepted state is recorded at the top of this plan.

```text
change_origin: codex-bootstrap
review_status: pending-chatgpt-review
implementation_review_status: accepted
implementation_scope: v2.3-only
experiment_eligible: false
deployed: false
```

After exact documentation closeout acceptance, `main`, `stable`, and
`bootstrap/codex` were atomically fast-forwarded through the original closeout
`aa78b7104adc117a4e2852aab3509093daa0c07f`; the current permanent-ref state
is the later synchronization `9e55d3ba9503e4e2531c0e3514191632dcb5fc62`.
The review branch remains because the central repository prohibits branch
deletion. No experiment reference, deployment, MCP transport, V3, or V4 work
follows from this closeout.
