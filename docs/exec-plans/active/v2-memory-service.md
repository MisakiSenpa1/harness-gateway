# Codex Plan: V2.1 Memory Service

Status: completed

Change origin: `codex-bootstrap`

Plan review status: `accepted`

Accepted plan candidate: `9bae07eb4dc91a7722b0d17ce50a26484b4b4dd4`

Implementation authorized: `v2.1-only`

Implementation review status: `accepted`

Accepted implementation commit: `3684f5176fa48fed7bc3a4b91db6f1e6cd120887`

Merge status: `merged`

Implementation scope: `v2.1-only`

Experiment eligible: `false`

Deployed: `false`

Tests passed: `150`

Historical implementation branch: `task/v2-memory-service`

Branch status: `deleted after accepted fast-forward`

Required implementation base: `176fb0df34d743370b39af41bca9e4bed99c4b19`

## Purpose and authorization boundary

Define and freeze the implementation design for the deterministic V2.1 Memory
Service on top of the accepted V2.0 Context Foundation. This plan was the only
deliverable of `task/v2-memory-plan`; the user subsequently authorized its
V2.1-only implementation on `task/v2-memory-service`.

The required base contains the accepted V1 Persistent Core and accepted V2.0
task/event Context Foundation, schema version `1`, only `0001_core.sql`, and 68
accepted deterministic offline tests. ChatGPT accepted the substantive V2.1
plan at `9bae07eb4dc91a7722b0d17ce50a26484b4b4dd4`. The accepted implementation
at `3684f5176fa48fed7bc3a4b91db6f1e6cd120887` adds only the contracts,
migration, service, search, schema-2 context, tests, and documentation frozen
here. Permanent refs were fast-forwarded to the accepted implementation
commit. No experiment reference or deployment was created.
Permanent-branch merge, experiment creation, and deployment remain separate,
unauthorized decisions. V2.2 Skills and V2.3 Recovery remain unauthorized.

## Required reading

Before implementation began, the required reading was:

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
11. this plan and the accepted contracts, repositories, migration, and tests
    at the required base

## Frozen constraints

1. ChatGPT Web / Mobile remains the sole primary reasoning and decision Agent.
2. Harness Gateway remains deterministic and model-free.
3. Coding Tools MCP remains the sole coding execution backend.
4. Harness Gateway does not reimplement read, edit, shell, Git, PTY,
   sandboxing, or workspace-security tools.
5. Pi and Hermes Agent loops remain outside the runtime path.
6. There is no second Agent/model loop, reflection Agent, or Memory Agent.
7. Delegation remains disabled until V4.
8. V2.1 adds no MCP transport, Coding Tools MCP client, or Tool Broker.
9. V2.1 uses only Python 3.11 standard-library facilities and SQLite exposed by
   `sqlite3`; no package dependency is authorized.
10. Every read and write is explicit, bounded, scope-checked, and fail closed.
11. V1 task/event behavior and V2.0 task/event-only packets remain compatible.
12. This plan does not imply production deployment.

## V2.1 scope

V2.1 covers only:

- explicit memory creation;
- scope-checked current and exact-revision lookup;
- optimistic content updates;
- immutable historical revisions;
- project and task scopes;
- deterministic bounded lexical search through SQLite FTS5;
- deterministic CJK tokenization using the Python standard library;
- `memory.created` and `memory.updated` Harness Events;
- persistence across close/reopen; and
- explicit additive integration with accepted V2.0 context assembly.

It does not implement memory deletion, retention, compaction, summarization,
automatic extraction, automatic writes, background workers, embeddings,
semantic/vector search, skills, recovery manifests, transport, tools, models,
or deployment.

## Module boundaries

| Module | Planned responsibility | Prohibited responsibility |
| --- | --- | --- |
| `core/contracts.py` | Immutable Memory and packet-schema-2 value contracts, enums, limits, and finite failures | SQLite rows, model messages, transport shapes, or speculative V2.2/V2.3 APIs |
| `memory/store.py` | Host `MemoryService`, validate operations, enforce scope, create/update/get/search through repository interfaces, and construct audit payloads | Raw SQLite access, implicit writes, model calls, reflection, or tool execution |
| `memory/search.py` | Shared normalization, tokenization, safe MATCH construction, exact tag filters, and stable result shaping | Raw caller MATCH syntax, fallback scans, ranking models, or network search |
| `core/context.py` | Preserve schema-1 task/event builds and add an explicit memory-aware schema-2 build | Hidden search, automatic selection, prompt construction, or summarization |
| `storage/sqlite.py` | Own `0002` transactions, snapshots, FTS projection, integrity checks, and row-to-contract conversion | Public connections/rows or cross-module policy decisions |
| `storage/migrations/0002_memory.sql` | Add memory identity, immutable revision/tag, current search projection, FTS, indexes, and triggers | Modification of `0001_core.sql` or unrelated schema |

The authorized candidate implements the named `memory/` modules. The public
narrow waist is the contract family below. No SQLite connection, cursor, row,
FTS expression, or filesystem path-discovery mechanism crosses it.

## Public contracts

All contracts are frozen `dataclass(frozen=True, slots=True)` values or string
enums. Collections are tuples. Construction and storage rehydration perform the
same validation. UUIDs are accepted only as exact canonical lowercase UUID
text. Timestamps are UTC RFC 3339 text with exactly six fractional digits and
the `Z` suffix, matching the accepted V1 timestamp form.

### `MemoryScope`

The complete finite set is:

```text
project
task
```

### `MemoryOperationContext`

Every create, read, update, search, and memory-aware context build carries:

| Field | Type | Rule |
| --- | --- | --- |
| `operation_task_id` | `str` | existing canonical lowercase task UUID |
| `project_root` | `str` | normalized absolute path, at most 4,096 UTF-8 bytes, exact match to the operation task's stored workspace root |
| `actor` | `str` | nonempty, NUL-free, at most 256 UTF-8 bytes |
| `trace_id` | `str` | nonempty, NUL-free, at most 256 UTF-8 bytes |

The root is explicit so a caller cannot rely on a hidden current directory. It
is validated with the accepted task path normalizer, then compared by exact
code-point equality. It is not case-folded, resolved through a filesystem scan,
or replaced by a parent/child task root.

The actor and trace identify the current operation. They are not creator
fields. Read/search operations do not append an event in V2.1; their operation
context remains explicit in the request and result boundary. Mutating operations
persist actor and trace through the Harness Event Log.

### `MemoryProvenance`

| Field | Type | Rule |
| --- | --- | --- |
| `origin_task_id` | `str` | canonical lowercase UUID; on creation, exactly `operation_task_id` |
| `origin_event_id` | `str | None` | canonical lowercase UUID or `None`; if set, the event must exist and belong to `origin_task_id` |
| `actor` | `str` | single canonical creator identity; same value as the create operation actor; at most 256 UTF-8 bytes |
| `source_label` | `str` | nonempty, NUL-free, at most 128 UTF-8 bytes |
| `created_at` | `str` | fixed-microsecond RFC 3339 UTC timestamp |

`MemoryProvenance.actor` is the only creator representation. There is no
`creator`, `created_by`, or second creator column. Later operation actors do not
mutate provenance. Provenance is identity metadata and does not participate in
the mutable content digest.

### `MemoryRevision`

| Field | Type | Rule |
| --- | --- | --- |
| `memory_id` | `str` | canonical lowercase UUID |
| `version` | `int` | positive integer; the initial revision is exactly `1` |
| `title` | `str` | exact validated caller text, 1 through 512 UTF-8 bytes |
| `body` | `str` | exact validated caller text, 1 through 32,768 UTF-8 bytes |
| `tags` | `tuple[str, ...]` | canonical normalized tuple, zero through 32 values |
| `content_sha256` | `str` | lowercase SHA-256 of canonical mutable content |
| `revision_sha256` | `str` | lowercase SHA-256 binding memory identity, version, and content digest |
| `revision_created_at` | `str` | fixed-microsecond RFC 3339 UTC timestamp |

`(memory_id, version)` is the exact historical identity. A revision is
append-only. Its title, body, tags, digests, timestamp, identity, and version
cannot be updated or deleted. Equal content may recur in a later revision to
support an explicit revert; versions and revision digests still differ.

### `MemoryRecord`

`MemoryRecord` is an immutable joined view of identity plus the exact revision
named by `current_version`:

| Field | Type | Rule |
| --- | --- | --- |
| `memory_id` | `str` | canonical lowercase UUID |
| `project_root` | `str` | normalized absolute root |
| `scope` | `MemoryScope` | `project` or `task` |
| `scope_task_id` | `str | None` | `None` for project scope; exact task UUID for task scope |
| `provenance` | `MemoryProvenance` | immutable creation identity |
| `current_version` | `int` | positive optimistic token and exact revision pointer |
| `current_title` | `str` | current revision title |
| `current_body` | `str` | current revision body |
| `current_tags` | `tuple[str, ...]` | current revision tags |
| `current_content_sha256` | `str` | current revision content digest |
| `current_revision_sha256` | `str` | current revision identity digest |
| `created_at` | read-only property | exactly `provenance.created_at`, not separately stored |
| `updated_at` | read-only property | current revision's `revision_created_at` |

The immutable creation identity is `memory_id`, `project_root`, `scope`,
`scope_task_id`, `provenance`, and `created_at`. Only title, body, and tags can
change, by appending a revision and moving `current_version`. Scope changes,
root changes, provenance changes, and identity changes have no public operation.

### Request and result contracts

The exact public service surface is:

```text
MemoryService.create_memory(CreateMemoryRequest) -> MemoryRecord
MemoryService.get_memory(MemoryLookupRequest) -> MemoryRecord
MemoryService.get_memory_revision(MemoryRevisionLookupRequest) -> MemoryRevision
MemoryService.update_memory(UpdateMemoryRequest) -> MemoryRecord
MemoryService.search_memory(MemorySearchRequest) -> MemorySearchResult
```

The request fields are fixed as follows:

| Contract | Fields |
| --- | --- |
| `CreateMemoryRequest` | `operation`, `scope`, `scope_task_id`, `origin_event_id`, `source_label`, `title`, `body`, `tags` |
| `MemoryLookupRequest` | `operation`, `memory_id` |
| `MemoryRevisionLookupRequest` | `operation`, `memory_id`, `version` |
| `UpdateMemoryRequest` | `operation`, `memory_id`, `expected_version`, complete replacement `title`, `body`, and `tags` |
| `MemorySearchRequest` | `operation`, `query`, canonical `enabled_scopes`, `task_scope_id`, `required_tags`, `result_limit` |

The service generates the memory UUID and timestamps through injectable UUID
and clock factories, as V1 does for task/event creation. A task-scoped create
requires `scope_task_id == operation.operation_task_id`; a project-scoped create
requires `scope_task_id is None`. `origin_task_id` is derived from the operation
and is not a duplicate caller field.

`enabled_scopes` is a nonempty tuple in canonical order `task`, then `project`,
with no duplicates. When task scope is enabled, `task_scope_id` must equal the
operation task. Otherwise it must be `None`. Required tags use the same tag
normalization as stored tags.

`MemorySearchHit` contains memory ID, scope, scope task ID, immutable
provenance, current version, title, tags, content digest, revision digest, and
updated timestamp. It deliberately excludes the body and any generated
snippet. A caller uses exact lookup to obtain body text. `MemorySearchResult`
contains the normalized query, enabled scopes, exact bounded candidate count,
and an immutable ordered tuple of hits.

### Exact revision reference

`MemoryRevisionReference` contains `memory_id`, positive `version`, and expected
`revision_sha256`. Exact context selection requires this reference rather than
an unversioned ID. A digest mismatch is corruption, not an instruction to use
the current revision.

## Validation limits

| Value | Frozen maximum |
| --- | ---: |
| title | 512 UTF-8 bytes |
| body | 32,768 UTF-8 bytes |
| tags per revision | 32 |
| one normalized tag | 128 UTF-8 bytes |
| normalized tags plus 31 separators | 4,127 UTF-8 bytes |
| actor | 256 UTF-8 bytes |
| trace ID | 256 UTF-8 bytes |
| source label | 128 UTF-8 bytes |
| project root | 4,096 UTF-8 bytes |
| lexical query, before and after normalization | 1,024 UTF-8 bytes |
| search result limit | 1 through 100 |
| eligible FTS candidates per search | 1,000 |
| canonical mutable-content JSON | 49,152 UTF-8 bytes |
| canonical complete revision/context JSON | 65,536 UTF-8 bytes |
| derived normalized search-token text | 262,144 UTF-8 bytes |
| derived general plus CJK tokens | 32,768 |
| one memory audit payload | 4,096 UTF-8 bytes |

Strings must be valid UTF-8 text and contain no NUL. Title, body, actor, trace,
and source label must be nonempty after `str.strip()` validation, but the exact
title/body bytes are retained. A violation raises a structured validation or
size error before mutation. The derived canonical and token limits are
additional limits: a set of individually valid fields can still be rejected if
its serialization or search projection exceeds its bound. No field is silently
truncated.

## Tag model

Tags are accepted only as a tuple/list of strings. For each input tag:

1. reject non-text, invalid UTF-8, and NUL;
2. apply Unicode NFKC;
3. apply `str.casefold()`;
4. replace every maximal `str.isspace()` run with one ASCII space;
5. strip leading/trailing space;
6. reject an empty result or a result over 128 UTF-8 bytes;
7. remove duplicates after normalization; and
8. sort the remaining values by unsigned UTF-8 byte order.

Duplicate inputs are accepted and collapse to one canonical tag. The first
occurrence has no semantic priority because the final tuple is sorted. Tags are
stored one per immutable revision row with a zero-based canonical ordinal, not
as an unvalidated JSON blob. They participate in content digest order exactly
as stored. FTS searches the joined normalized tag text, while
`required_tags` uses parameterized exact equality and requires every requested
tag. Prefix, glob, substring, and case-sensitive tag filters do not exist.

## Canonical digests

The mutable content representation is canonical UTF-8 JSON with
`ensure_ascii=False`, `allow_nan=False`, sorted keys, and separators `,` and
`:` over exactly:

```json
{"body":"...","tags":["..."],"title":"..."}
```

`content_sha256` is lowercase SHA-256 of those exact bytes. It excludes memory
identity, scope, provenance, timestamps, and version.

The revision identity representation uses exactly:

```json
{"content_sha256":"...","memory_id":"...","version":1}
```

`revision_sha256` is lowercase SHA-256 of those bytes. It excludes scope,
provenance, and timestamps. There is no V2.1 record digest. A schema-2 context
item has a third, distinct `ContextProvenance.content_sha256`: the digest of the
complete canonical memory item bytes included in that packet. The three fields
must never be substituted for one another.

## Scope isolation

Every repository operation first loads `operation_task_id` and requires its
stored workspace root to equal the request's already-normalized `project_root`.
Missing tasks fail as an operation-task error. A mismatched root fails before a
memory row or FTS table is read.

Project-scoped memory is visible and mutable only when:

```text
memory.project_root == operation.project_root
operation task.workspace_root == operation.project_root
memory.scope == project
```

Task-scoped memory is visible and mutable only when all of these hold:

```text
memory.project_root == operation.project_root
memory.scope == task
memory.scope_task_id == operation.operation_task_id
memory.scope_task_id == requested task_scope_id
```

Parent and child tasks do not inherit task-scoped memory in either direction.
They may independently see the same project-scoped memory only if their stored
workspace roots are exactly equal. No ancestor walk, descendant walk, basename
match, filesystem identity check, case-insensitive comparison, or cross-project
fallback is permitted.

Create fixes scope forever. Update/get/search cannot supply a replacement root,
scope, or scope task. A task memory cannot be promoted to project scope, and a
project memory cannot be narrowed to a task. Exact historical lookup applies
the current immutable identity's access rules before reading the requested
revision.

If `origin_event_id` is present, create verifies in the same transaction that
the event exists and `event.task_id == operation_task_id`. An event from a
parent, child, or same-project sibling task is rejected.

## Optimistic revision model

Initial version is exactly `1`; version `0` is the audit sentinel meaning "no
prior revision" and is never persisted as a revision. `memory_records.current_version`
is both the optimistic-lock token and the only current-revision pointer. There
is no separate `current_revision_id` or duplicated current content in the
identity row.

An update must supply the complete replacement title/body/tags and an
`expected_version >= 1`. Under one write transaction, the repository compares
that value with the identity row. A mismatch raises
`MemoryOptimisticConflictError(memory_id, expected_version, actual_version)`
and commits nothing. A match creates revision `expected_version + 1` and moves
the pointer exactly once. If the replacement content digest equals the current
digest, the operation raises `MemoryNoChangeError`; it does not create a
revision or event. Reverting to content from an older, non-current revision is
valid and creates a new version.

Revision timestamps are generated once per attempted successful write. They
must be greater than or equal to the preceding revision timestamp; clock
regression raises a structured transaction error rather than fabricating time.
Equal timestamps remain deterministic because version is exact and search has
a memory-ID tie breaker.

## Additive migration `0002_memory.sql`

The authorized candidate adds exactly one additive migration named
`0002_memory.sql` and leaves applied `0001_core.sql` byte-for-byte unchanged.

### Identity table: `memory_records`

| Column | SQLite form | Constraint and ownership |
| --- | --- | --- |
| `memory_id` | `TEXT PRIMARY KEY` | canonical lowercase UUID checks |
| `project_root` | `TEXT NOT NULL` | 1..4,096 UTF-8 bytes, no NUL |
| `scope` | `TEXT NOT NULL` | `CHECK IN ('project','task')` |
| `scope_task_id` | `TEXT` | FK to `tasks.task_id`; NULL iff project scope |
| `origin_task_id` | `TEXT NOT NULL` | FK to `tasks.task_id` |
| `origin_event_id` | `TEXT` | optional composite FK with origin task |
| `provenance_actor` | `TEXT NOT NULL` | 1..256 UTF-8 bytes, no NUL |
| `source_label` | `TEXT NOT NULL` | 1..128 UTF-8 bytes, no NUL |
| `created_at` | `TEXT NOT NULL` | bounded canonical UTC timestamp |
| `current_version` | `INTEGER NOT NULL` | `CHECK >= 1`; deferred composite FK to exact revision |

The UUID check fixes length 36, lowercase form, hexadecimal characters, and
hyphens at positions 9, 14, 19, and 24. Application validation remains
authoritative for full UUID parsing. Scope checks require `scope_task_id IS
NULL` for project scope and non-NULL for task scope. Task-scoped creation also
requires `scope_task_id == origin_task_id`.

`(origin_event_id, origin_task_id)` references
`harness_events(event_id, task_id)`. Migration `0002` adds a unique composite
index over those existing event columns so SQLite can enforce that relation;
it does not alter the V1 table. `(memory_id, current_version)` references the
revision primary key `DEFERRABLE INITIALLY DEFERRED`, permitting atomic initial
identity/revision creation.

Indexes are:

```text
memory_records(project_root, scope, scope_task_id, memory_id)
memory_records(origin_task_id, memory_id)
memory_records(origin_event_id) WHERE origin_event_id IS NOT NULL
```

The identity row never stores title, body, tags, current digest, or a second
pointer. Public current fields are read by an exact join to `current_version`.

### Immutable content table: `memory_revisions`

| Column | SQLite form | Constraint |
| --- | --- | --- |
| `memory_id` | `TEXT NOT NULL` | FK to `memory_records.memory_id` |
| `version` | `INTEGER NOT NULL` | positive |
| `title` | `TEXT NOT NULL` | 1..512 UTF-8 bytes, no NUL |
| `body` | `TEXT NOT NULL` | 1..32,768 UTF-8 bytes, no NUL |
| `content_sha256` | `TEXT NOT NULL` | 64 lowercase hexadecimal characters |
| `revision_sha256` | `TEXT NOT NULL` | 64 lowercase hexadecimal characters |
| `revision_created_at` | `TEXT NOT NULL` | bounded canonical UTC timestamp |

Primary key is `(memory_id, version)`. A unique constraint on
`(memory_id, version, revision_sha256)` supports exact integrity joins without
making equal content across different versions illegal. An index on
`revision_created_at DESC, memory_id ASC` supports stable current-result
ordering after scope filtering.

### Immutable tags: `memory_revision_tags`

| Column | SQLite form | Constraint |
| --- | --- | --- |
| `memory_id` | `TEXT NOT NULL` | part of FK to revision |
| `version` | `INTEGER NOT NULL` | part of FK to revision |
| `ordinal` | `INTEGER NOT NULL` | 0..31 |
| `normalized_tag` | `TEXT NOT NULL` | 1..128 UTF-8 bytes, no NUL |

Primary key is `(memory_id, version, ordinal)`, with
`UNIQUE(memory_id, version, normalized_tag)` and a composite FK to
`memory_revisions`. An index on
`(normalized_tag, memory_id, version)` supports exact required-tag filters.
The service verifies contiguous ordinals and UTF-8-byte ordering on every read;
a gap or noncanonical order is corruption.

### Current search projection: `memory_search_documents`

This ordinary table is a derived, current-only projection, not memory truth:

| Column | SQLite form | Constraint |
| --- | --- | --- |
| `search_document_id` | `INTEGER PRIMARY KEY` | stable FTS rowid |
| `memory_id` | `TEXT NOT NULL UNIQUE` | FK to identity |
| `current_version` | `INTEGER NOT NULL` | composite FK to exact revision |
| `title_tokens` | `TEXT NOT NULL` | normalized general tokens for title |
| `body_tokens` | `TEXT NOT NULL` | normalized general tokens for body |
| `tag_tokens` | `TEXT NOT NULL` | normalized general tokens for tags |
| `cjk_tokens` | `TEXT NOT NULL` | shared deterministic CJK token stream |
| `content_sha256` | `TEXT NOT NULL` | projected current content digest |
| `revision_sha256` | `TEXT NOT NULL` | projected exact revision digest |

All token columns are NUL-free. Their combined UTF-8 size is at most 262,144
bytes and combined token count at most 32,768. The two digests make projection
drift detectable before a hit is returned. The table contains exactly one row
per identity and only the current revision.

### FTS table: `memory_search_fts`

The selected design is an external-content FTS5 table:

```sql
CREATE VIRTUAL TABLE memory_search_fts USING fts5(
    title_tokens,
    body_tokens,
    tag_tokens,
    cjk_tokens,
    content='memory_search_documents',
    content_rowid='search_document_id',
    tokenize='unicode61 remove_diacritics 0'
);
```

`memory_search_documents` is the reconstructible external content source.
Three migration-owned triggers synchronize FTS after INSERT, UPDATE, and
DELETE using the documented external-content delete/insert protocol. Service
transactions update the document and its FTS row before moving the current
pointer; if the later compare-and-swap fails, SQLite rolls the projection and
FTS changes back with the transaction. Historical revisions remain in the
revision/tag tables and are never searchable unless explicitly requested by
exact version.

This design is selected over a contentless table because a bounded exact
projection is available for integrity comparison and authorized future rebuild
planning. It is selected over direct external content on immutable revisions
because that would index historical revisions or require a mutable view whose
current-pointer transitions are harder to verify. V2.1 exposes no rebuild
operation; corruption fails closed.

The official external-content integrity command is mandatory for this table:

```sql
INSERT INTO memory_search_fts(
    memory_search_fts,
    rank
) VALUES (
    'integrity-check',
    1
);
```

`rank = 1` is required because `memory_search_fts` is an external-content FTS5
table. This command compares the index against `memory_search_documents`, so it
can detect missing index entries, stale indexed tokens, orphan index rows, and
internal index corruption that a MATCH query returning zero rows cannot expose.
A bounded no-result MATCH remains a separate capability smoke test only; it is
never treated as an index/content integrity proof.

### Mutation-prevention and integrity triggers

Migration `0002` defines:

- `memory_records_prevent_delete`;
- `memory_records_protect_identity`, rejecting changes to every field except
  `current_version`;
- `memory_revisions_prevent_update` and
  `memory_revisions_prevent_delete`;
- `memory_revision_tags_prevent_update` and
  `memory_revision_tags_prevent_delete`;
- a revision-insert guard permitting version `1` only for a new identity and
  otherwise requiring `records.current_version + 1`;
- identity INSERT guards that validate only immutable task/root/scope/
  provenance fields: origin and scope tasks have exactly the stored project
  root, the optional origin event belongs to origin task, and all bounded
  identity fields are canonical;
- one `BEFORE UPDATE OF current_version` guard requiring
  `NEW.current_version == OLD.current_version + 1`, the exact new revision to
  exist, exactly one matching search projection to exist, and the projection's
  version/content/revision digests to match that revision; and
- the three FTS synchronization triggers.

Identity INSERT triggers do not query `memory_revisions`,
`memory_revision_tags`, or `memory_search_documents`. SQLite triggers are
immediate, so requiring child rows during the identity-first INSERT would make
initial creation impossible. Child existence on create is instead guaranteed
by the deferred composite foreign key plus the explicit bounded precommit query
below. Pointer-update triggers are valid because update inserts the new
revision/tags and replaces the search projection before moving the pointer.

There is no hard-delete API. Foreign keys use `ON UPDATE RESTRICT ON DELETE
RESTRICT`. Constraints and triggers supplement, rather than replace, contract
validation and corruption checks.

## Atomic create transaction

Pure request validation and derivation of canonical tags/digests/tokens occur
before acquiring the write lock. Persisted facts are revalidated by this exact
identity-first transaction:

1. execute `BEGIN IMMEDIATE`;
2. reload the operation task, then insert immutable `memory_records` with
   `current_version = 1`; identity INSERT checks cover only immutable
   task/root/scope/provenance facts and optional origin-event ownership;
3. rely on the declared `(memory_id, current_version)` composite FK to
   `(memory_id, version)` being `DEFERRABLE INITIALLY DEFERRED`; no INSERT
   trigger requires the not-yet-created revision;
4. insert immutable revision `1`;
5. insert all normalized tag rows in canonical ordinal order;
6. insert exactly one current search document for revision `1`;
7. allow the projection INSERT trigger to populate the synchronized FTS row;
8. append one bounded `memory.created` Harness Event using the operation task;
9. execute one explicit bounded precommit integrity query;
10. require that query to prove the current revision exists, exactly the
    canonical tag count and ordered values exist, exactly one search projection
    exists, and projected version/content/revision digests match revision `1`;
    and
11. commit, at which point SQLite also checks the deferred foreign key.

The integrity query is bounded by one identity, one revision, at most 32 tags,
and one projection; it never scans unrelated memories. A zero/multiple row,
missing tag, tag-order mismatch, version mismatch, or digest mismatch raises a
structured transaction/corruption failure and rolls back. Failure at any point
leaves no identity, revision, tags, search document, FTS row, pointer, or event.

## Atomic update transaction

Update uses one `BEGIN IMMEDIATE` repository transaction:

1. validate replacement content and derive canonical tags/digests/tokens;
2. load operation task and identity and enforce project/task access;
3. compare `expected_version` with `current_version`;
4. load and verify the exact current revision and projection;
5. reject a no-change digest;
6. append revision `expected_version + 1`;
7. insert that revision's immutable tags;
8. replace the current search document, atomically updating its FTS row;
9. compare-and-swap `memory_records.current_version` from expected to new; the
   `BEFORE UPDATE OF current_version` trigger verifies increment, exact new
   revision, exactly one projection, and matching projected version/digests;
10. append one bounded `memory.updated` Harness Event; and
11. re-read pointer/projection digests before commit.

The compare-and-swap must affect exactly one row. Any conflict, clock
regression, invalid field, FTS error, trigger failure, injected test failure, or
event failure rolls back all steps. Identity, provenance, creation time, scope,
root, old revisions, and old tags never change.

### Enforcement responsibility

| Layer | Frozen responsibility |
| --- | --- |
| public service validation | types, canonical UUIDs/timestamps/paths, operation scope, text/collection limits, tag normalization, digests/tokens, expected version, no-change rejection, and bounded audit payload |
| SQLite CHECK/FK/UNIQUE | column bounds/enums, identity/revision/tag uniqueness, task/event ownership references, immutable relation shape, and deferred initial current-revision FK at commit |
| SQLite triggers | append-only revision/tag/event rows, immutable record identity, identity INSERT task/root/scope/provenance checks only, FTS synchronization, and later pointer-update increment/child/projection/digest checks |
| explicit create precommit query | current revision existence, exact canonical tag set/order/count, exactly one current projection, and projected version/content/revision digest equality after all child inserts |
| initialization and close/reopen verification | rehydrate public contracts, recompute tags/digests/tokens, verify pointer/revision/projection relations, run the external-content rank-1 integrity check, and fail closed before readiness on persisted corruption |

No layer claims that an immediate identity INSERT trigger validates child rows
that are intentionally inserted later in the same transaction.

## Audit events

V2.1 reuses the accepted append-only Harness Event Log; no parallel audit table
is added. `event.task_id` is exactly `operation_task_id`; the event's existing
`actor` and `trace_id` columns carry the operation actor and trace. There is no
duplicate `operation_task_id` in payload.

`memory.created` payload is exactly:

```json
{"content_sha256":"...","memory_id":"...","new_version":1,"old_version":0,"revision_sha256":"...","scope":"project","scope_task_id":null}
```

`memory.updated` uses the same keys with actual positive old/new versions. For
every update, `new_version == old_version + 1`. Payload is canonical JSON and
must be at most 4,096 UTF-8 bytes even though the general V1 event limit is
larger.

Title, body, tags, source label, project root, provenance, token fields, and SQL
details are deliberately excluded. The event ID and timestamp use the same
transactional repository path as V1 task changes. Event schema remains version
`1`; these are new event types, not a new event wire schema.

## FTS5 capability and integrity behavior

FTS5 is mandatory for an operational V2.1 store. Initialization performs a
temporary-table FTS5 probe before applying `0002_memory.sql`. Fresh creation and
schema-1 upgrade then execute the migration DDL, migration-record insert, and
rank-1 external-content integrity verification in one rollback-capable
transaction. Schema version becomes `2` only after all tables, indexes,
triggers, FTS objects, checksum state, and the integrity check succeed and
commit.

The rank-1 integrity command runs before V2.1 search capability becomes ready
on every:

1. fresh or upgraded schema-2 initialization;
2. repeated initialization of an existing schema-2 database;
3. close/reopen verification; and
4. migration verification checkpoint.

Each path also verifies migration version/name/checksum, required ordinary and
virtual tables, exact trigger/index names, and pointer/revision/projection
digests. A bounded no-result MATCH against `memory_search_fts` remains a
separate query-capability smoke test. Per-hit validation still verifies every
returned search document against its current identity/revision and both
projected digests, but neither MATCH execution nor per-hit validation replaces
the rank-1 proof: a missing index entry can otherwise masquerade as an empty
result.

An SQLite build without FTS5 raises
`MemoryCapabilityError(fts5_unavailable)`. Missing FTS objects detected before
the command raise `MemorySearchStateError(fts_state_missing)`. A normal read
that finds a document/current-pointer or digest mismatch raises
`MemorySearchStateError(fts_state_inconsistent)`. Any SQLite failure raised by
the rank-1 external-content command maps deterministically by call site to
`MemorySearchStateError(fts_integrity_failed)`, including index/content
inconsistency or internal virtual-table corruption. Ordinary MATCH/trigger
operations that encounter malformed/corrupt FTS state continue to raise
`MemorySearchStateError(fts_corrupt)`.

The rank-1 error mapping never parses SQLite error text. Public errors contain
only the finite reason and safe operation identity; raw SQLite text, SQL,
memory text, and token text are excluded. The original SQLite exception may be
chained for diagnostics. A failed check fails initialization/reopen, leaves the
storage/search capability not ready, and returns no search result. For a fresh
or upgraded database the surrounding transaction rolls back; for an existing
schema-2 database verification performs no application-state mutation and does
not rewrite schema or migration records.

There is no fallback to `LIKE`, a full-table scan, in-memory search, a network
service, embeddings, vectors, a different tokenizer, empty results, automatic
rebuild, or silent search disablement. Search never catches a syntax/corruption
error and pretends that no memory matched. A later reviewed maintenance plan may
define rebuild behavior from `memory_search_documents`; V2.1 does not.

### Runtime ownership and corruption-detection boundary

While a V2.1 storage instance is open, every supported memory identity,
revision, tag, current projection, FTS, pointer, and audit-event write occurs
through the owned `SQLiteStorage` transaction path. Migration-owned projection
triggers and the create/update transactions preserve projection/index
consistency for those supported writes.

Direct external modification of the database is unsupported. Persisted external
damage is checked by the full integrity verification, including the mandatory
rank-1 command, at the next initialization or close/reopen. V2.1 does not run a
background worker, repair daemon, watcher, or continuous integrity scan while
the instance is open, and ordinary per-hit validation is not claimed to prove
that an absent MATCH hit is valid after unsupported live external mutation.

## Query normalization

Indexing and querying share one pure standard-library pipeline:

1. require a Python `str`, valid UTF-8, and no NUL;
2. enforce 1,024 UTF-8 bytes on the original query;
3. apply `unicodedata.normalize("NFKC", value)`;
4. apply `str.casefold()`;
5. collapse each maximal `str.isspace()` run to one ASCII space and strip;
6. enforce nonempty normalized text and the same 1,024-byte bound;
7. split into deterministic general and CJK token streams below;
8. reject zero tokens, more than 32,768 tokens, or an oversized derived field;
9. quote every generated token as an FTS literal and join all clauses with
   explicit `AND`; and
10. bind the generated MATCH text and every scope/tag filter as SQL parameters.

No caller substring is treated as raw MATCH syntax. There are no phrases,
prefix wildcards, NEAR, OR, NOT, column selectors, or ranking directives in the
public query language. Text that spells an FTS operator is an ordinary required
token.

Representative behavior is:

| Input | Normalized token requirement | Result |
| --- | --- | --- |
| `Deploy API` | general `deploy`, `api` | both required |
| `ChAtGpT` | general `chatgpt` | case-folded exact token |
| `error: timeout!` | general `error`, `timeout` | punctuation is a delimiter; both required |
| `ChatGPT记忆` | general `chatgpt`; CJK `记`, `记忆`, `忆` | every token required |
| `alpha OR "beta"*` | general `alpha`, `or`, `beta` | operators/quotes/star have no syntax role |
| spaces or `---` | no tokens | structured invalid-query error |
| more than 1,024 UTF-8 bytes | not evaluated | structured query-size error |

## Deterministic standard-library CJK tokenization

The CJK predicate is fixed to these inclusive code-point ranges after NFKC and
case folding:

- Han: `3400-4DBF`, `4E00-9FFF`, `F900-FAFF`, `20000-2A6DF`,
  `2A700-2B73F`, `2B740-2B81F`, `2B820-2CEAF`, `2CEB0-2EBEF`,
  `2EBF0-2EE5F`, `2F800-2FA1F`, `30000-3134F`, and `31350-323AF`;
- Hiragana/Katakana: `3040-309F`, `30A0-30FF`, `31F0-31FF`,
  `1AFF0-1AFFF`, `1B100-1B12F`, `1B130-1B16F`, and `FF66-FF9D`;
- Hangul: `1100-11FF`, `3130-318F`, `A960-A97F`, `AC00-D7A3`, and
  `D7B0-D7FF`.

These are lexical ranges, not a linguistic claim. Punctuation, emoji, and
symbols outside the table are delimiters for this field.

A maximal adjacent run of predicate-matching characters is processed left to
right. At character position `i`, emit the one-character unigram, then emit the
two-character bigram `i:i+2` when a next character exists. After all fields are
processed in title, body, then tag order, retain only the first occurrence of
each token. Tokens are joined with one ASCII space. Thus a one-character run
emits one token, a two-character run emits unigram/bigram/unigram, and no token
crosses a field or non-CJK boundary.

Exact examples are:

```text
记忆       -> 记 记忆 忆
长期记忆   -> 长 长期 期 期记 记 记忆 忆
ChatGPT记忆
  general  -> chatgpt
  CJK      -> 记 记忆 忆
テスト     -> テ テス ス スト ト
메모리     -> 메 메모 모 모리 리
```

For non-CJK text, a general token is a maximal run of Unicode letters or
numbers, plus combining marks only when attached to an existing run. A CJK
character, whitespace, punctuation, symbol, or orphan combining mark closes the
general run. General tokens also retain first occurrence only and are joined by
one ASCII space. Latin and numeric runs adjacent to CJK therefore remain
separate and searchable.

Indexing derives `title_tokens`, `body_tokens`, and `tag_tokens` separately,
and one CJK stream from title/body/tags in that order. Querying uses the same
functions. Python's bundled Unicode database supplies NFKC/casefold behavior;
golden tests freeze all listed examples. V2.1 claims bounded lexical matching,
not word segmentation, stemming, morphology, semantic recall, or full
linguistic CJK search.

## Search filters, candidate bound, and stable order

The FTS query joins rowids to `memory_search_documents`, then to the exact
identity/current revision. SQL applies the exact project and scope predicates
and exact required-tag predicates in the same parameterized statement as
MATCH. A row from another project or another task can never enter the eligible
candidate set and is not filtered after materialization.

All general query tokens target the FTS column set
`{title_tokens body_tokens tag_tokens}`; all CJK tokens target `cjk_tokens`.
Every generated clause uses AND. FTS5 rank, BM25, implicit row order, insertion
order, and rowid are ignored.

Eligible rows are ordered only by:

1. task scope before project scope;
2. current revision timestamp descending; and
3. memory ID ascending under SQLite `BINARY` comparison.

If only one scope is enabled, rule 1 is constant and rules 2-3 apply unchanged.
The repository requests at most 1,001 rows in this explicit order. Finding row
1,001 raises `MemorySearchCandidateLimitError(limit=1000)` and returns no
partial hits. Otherwise the exact candidate count is the bounded row count and
the first `result_limit` rows become hits. A result limit is not an omission:
it is part of the explicit search request. No offset/pagination contract is
introduced in V2.1.

## Explicit V2.0 Context integration

The accepted operation remains unchanged:

```text
ContextService.build_context(task_id) -> schema-1 task/event ContextPacket
```

It performs no memory lookup or search and must preserve its accepted canonical
bytes, digest, ordering, limits, errors, and read-only repository interface.
V2.1 adds one separate explicit operation:

```text
ContextService.build_context_with_memory(MemoryContextBuildRequest)
    -> schema-2 ContextPacket
```

`MemoryContextBuildRequest` contains one `MemoryOperationContext` and exactly
one tagged selection:

- `ExactMemorySelection`: 1 through 100 unique
  `MemoryRevisionReference` values; or
- `LexicalMemorySelection`: query, canonical enabled scopes, task scope ID,
  required tags, and result limit with the same rules as `MemorySearchRequest`.

Exact references and lexical search are mutually exclusive. Exact selection
can name an immutable historical revision. Lexical selection returns only
current revisions. Input reference order has no output meaning; after access
and digest verification, all selected revisions use the packet order below.
A lexical query with zero hits is valid and produces a schema-2 task/event
packet with no memory item. No selection means the caller must use the existing
task/event-only operation.

### Consistent memory-aware snapshot

The storage boundary exposes one immutable memory-context snapshot contract,
not a connection. One SQLite read transaction captures:

- the operation task and exact workspace root;
- task version, event total, event watermark, and bounded event rows;
- the normalized selection request;
- scope-authorized memory identities;
- exact current pointers or explicitly requested historical revisions;
- immutable tags and all relevant digests;
- the current search documents and FTS candidates for lexical selection; and
- the ordered selected-memory count and exact references.

Task/events, pointers, revisions, tags, search projection, and FTS rows are read
from the same SQLite snapshot. A concurrent memory update is therefore seen
entirely before or entirely after its revision/pointer/projection/event
transaction. The service never combines an old task/event snapshot with a new
pointer, stale FTS row, or different revision. A corrupt or missing reference
fails the build; it is not dropped or replaced.

Standalone search also uses one read transaction for operation-task validation,
MATCH, scope/tag filters, current pointer, revision, provenance, candidate
count, and hit shaping. Create and update use the write transactions already
specified. No connection, cursor, or row escapes storage.

### Memory context item representation

Memory continues to use `ContextContentType.CANONICAL_JSON`; no second content
type is needed. A memory item uses:

```text
source_kind    = memory
source_id      = canonical memory UUID
source_version = exact revision version, minimum 1
source_locator = None
content_sha256 = SHA-256 of the exact complete item JSON below
```

For schema 2, memory source IDs are UUID-validated and locators must be `None`.
The complete item content has exactly these keys:

```json
{
  "body": "...",
  "content_sha256": "...",
  "memory_id": "...",
  "project_root": "...",
  "provenance": {
    "actor": "...",
    "created_at": "...",
    "origin_event_id": null,
    "origin_task_id": "...",
    "source_label": "..."
  },
  "revision_created_at": "...",
  "revision_sha256": "...",
  "scope": "task",
  "scope_task_id": "...",
  "tags": ["..."],
  "title": "...",
  "version": 1
}
```

Serialization is the repository's canonical JSON profile, so the rendered
wire text is compact and sorted despite the explanatory layout above. Direct
packet construction validates the exact key set, UUID/version identity,
scope/task relation, normalized root, provenance, canonical tags, content and
revision digests, revision timestamp, 65,536-byte item limit, and the outer
context-content digest. This representation is self-contained, exact, and
suitable for V2.3 to reference later without V2.1 implementing recovery.

### Packet item order

Schema-2 items are ordered:

1. task;
2. events by ascending global event sequence;
3. task-scoped memory revisions by revision timestamp descending, then memory
   ID ascending; and
4. project-scoped memory revisions by the same timestamp/ID order.

The service does not use FTS rank or caller reference order. An exact historical
revision uses its own revision timestamp. Duplicate memory IDs or duplicate
exact `(memory_id, version)` references are rejected before assembly; one
memory identity appears at most once per packet.

### Packet schema decision

Adding memory item validation and memory omission metadata is a public wire
change, but it does not change the meaning of an accepted public constant. The
frozen constants are:

```text
CONTEXT_PACKET_SCHEMA_VERSION = 1
MEMORY_CONTEXT_PACKET_SCHEMA_VERSION = 2
SUPPORTED_CONTEXT_PACKET_SCHEMA_VERSIONS = (1, 2)
LATEST_CONTEXT_PACKET_SCHEMA_VERSION = 2
```

`CONTEXT_PACKET_SCHEMA_VERSION` remains the compatibility constant for the
accepted task/event-only packet. Existing `ContextPacket.create(...)` and
`ContextService.build_context(task_id)` continue to emit schema 1 with
byte-identical canonical JSON and digests. They do not dispatch to the latest
schema and never inspect memory.

A separately named `ContextPacket.create_memory_context(...)` factory is the
only schema-2 constructor, and
`ContextService.build_context_with_memory(MemoryContextBuildRequest)` is its
only V2.1 service path. A version-routed parser/validator accepts exactly the
ordered supported versions `(1, 2)`, applies the complete schema-specific
validator, and rejects booleans, nonintegers, zero/negative values, and every
unknown version. `LATEST_CONTEXT_PACKET_SCHEMA_VERSION` is informational for
new explicit callers; it never changes either existing factory's output.

No accepted public constant silently changes from `1` to `2`, no schema-1
packet is interpreted as memory-aware, and no schema-1 digest is upgraded or
rewritten.

Schema 2 retains the top-level task ID, task version, event watermark, items,
omissions, and packet SHA-256 fields. Its item and omission wire values are
version-specific; schema-1 canonical bytes are not rewritten.

### Complete schema-2 fitting and omission algorithm

Schema 2 is constructed directly from the raw immutable memory-aware snapshot.
The implementation must not finalize a schema-1 packet and append memory to it.
Task/event validation and accepted V2.0 omission arithmetic are reused as pure
version-specific helpers, while schema-2 position fields and memory candidates
participate in every complete-size calculation.

Schema 2 adds `first_omitted_position`, the zero-based position within the
source kind's candidate order, to each omission value. Positions are frozen as:

```text
event item_limit or byte_limit:
  first_omitted_position = included_event_count

event candidate_limit:
  first_omitted_position = 1000

memory item_limit or byte_limit:
  first_omitted_position = included_memory_count
```

The fitting objective is the lexicographically maximal pair:

```text
(included_event_count, included_memory_count)
```

Event count is the first coordinate and has strict priority. Memory count is
maximized only among packets with the same event count. The algorithm never
removes an event merely to include more memory, but if an event must be removed
because no complete packet at the larger event count is byte-representable, it
restarts memory-prefix selection for the newly available item/byte capacity.

Let `examined_event_count` be the accepted V2.0 candidate count, at most 1,000,
and let `selected_memory_count` be the fully validated explicit selection. Set:

```text
initial_event_count = min(
    examined_event_count,
    MAX_CONTEXT_ITEMS - 1,
)

maximum_memory_count(event_count) = min(
    selected_memory_count,
    MAX_CONTEXT_ITEMS - 1 - event_count,
)
```

The complete deterministic algorithm is:

1. validate the task, all event candidates examined under the accepted V2.0
   1,000-candidate rule, its required boundary row, and every explicitly
   selected memory revision before fitting any prefix;
2. freeze event order as global sequence ascending and memory order as task
   scope then project scope, revision timestamp descending, memory ID ascending;
3. set `event_count = initial_event_count`;
4. for that event count, compute `maximum_memory_count(event_count)` and test
   `memory_count` from that maximum down through zero;
5. for every tested pair, derive event and memory omission reasons from that
   pair's final-state facts, create every exact omission and position, and
   construct the complete real schema-2 packet candidate, including canonical
   unsigned JSON, the packet digest, and final canonical JSON containing the
   digest;
6. return the first candidate that satisfies both the 256-item limit and the
   262,144-byte complete-packet limit; descending memory search makes it the
   largest memory prefix for the current event count;
7. if no memory prefix, including zero, yields a representable complete packet
   and `event_count > 0`, decrement `event_count` by one, recompute the event
   omission, and restart the memory loop from the new
   `maximum_memory_count(event_count)`;
8. if no prefix fits at `event_count == 0`, raise
   `ContextPacketTooLargeError` because the mandatory task plus every exact
   omission is unrepresentable; and
9. otherwise continue until a packet fits.

No memory prefix discarded while testing a larger event count stays discarded
after event backoff. Each outer-loop iteration begins from the maximum memory
prefix permitted by the remaining item slots. Every inner-loop iteration
calculates real packet bytes; no estimate based on schema 1, omitted metadata,
an empty digest, or a prior failed pair is authoritative. The separate event
`candidate_limit` remains mandatory when the task has more than 1,000 events.

### Final omission-reason rules

Reasons describe the returned pair, never an earlier failed candidate.

For the event examined range:

- there is no examined-range omission when
  `event_count == examined_event_count`;
- use `item_limit` only when
  `event_count == initial_event_count < examined_event_count`, meaning the
  packet-item cap selected the final event prefix and no byte-driven event
  reduction occurred; and
- use `byte_limit` whenever `event_count < initial_event_count`, because every
  memory prefix, including zero, failed complete-byte representation at each
  larger event count.

The accepted separate `candidate_limit` reason and all V2.0 count, watermark,
endpoint, sequence-space, single-final-event, and global-gap rules remain
unchanged.

For memory, the invariant is always:

```text
omitted_item_count = selected_memory_count - included_memory_count
```

Only one memory omission is allowed. It follows all event omissions, and its
first ID/version/position must identify the exact first excluded revision. When
`included_memory_count < selected_memory_count`, derive its reason against the
returned event count:

- use `item_limit` only when `included_memory_count` equals
  `maximum_memory_count(event_count)` and that maximum is below
  `selected_memory_count` because the final event prefix leaves insufficient
  item slots; and
- use `byte_limit` when `included_memory_count` is below
  `maximum_memory_count(event_count)` because the next larger memory prefix
  fails the complete canonical packet byte limit.

If all selected memories are included, there is no memory omission. A prior
`item_limit` decision is never retained after event backoff opens an item slot;
the new maximum is searched again and the reason is recomputed from the final
pair. More than 1,000 eligible lexical candidates remains a structured search
failure before context assembly, not a memory `candidate_limit` omission.

The case behavior is frozen:

- if zero selected memory items fit, the memory omission starts at position 0
  and covers every selected memory;
- event and memory omissions may coexist and are both mandatory;
- if no memory prefix at one event count can represent all mandatory metadata,
  one event is removed and memory selection restarts from the new maximum;
- exact or lexical selection returning one memory either includes that exact
  revision or emits one count-1 omission at position 0;
- lexical selection returning zero memories emits neither a memory item nor a
  memory omission, but still uses the same complete schema-2 event-fitting
  calculation;
- adding omission/position metadata can change byte fitting and therefore
  triggers the same nested prefix search and full recomputation; and
- unrepresentable mandatory metadata raises `ContextPacketTooLargeError`.

Task content has first priority, event content second, and memory content third.
Omission metadata is not optional content: it is mandatory integrity data. No
validated event or selected memory may disappear without its exact accepted
event omission or memory suffix omission. All accepted V2.0 watermark,
endpoint, single-final-event, sequence-space, examined-range count,
candidate-limit count, and global-sequence-gap invariants remain unchanged.

### Worked prefix examples

These examples describe complete-packet results after all omission metadata and
the digest field participate in byte fitting:

1. **Event priority:** with 255 examined events and one selected memory,
   `maximum_memory_count(255) == 0`. If the complete 255-event/zero-memory
   packet fits, return `(255, 0)`. Keep all events and emit one count-1 memory
   `item_limit` omission; do not remove an event solely to include memory.
2. **Memory retry after required event backoff:** with 255 examined events and
   one selected memory, suppose the 255-event/zero-memory packet is oversized
   because its mandatory memory omission cannot fit. Decrement to 254 events,
   recompute `maximum_memory_count(254) == 1`, and test memory again. If that
   complete packet fits, return `(254, 1)`, emit the exact event `byte_limit`
   omission, and emit no memory omission.
3. **Partial memory recovery:** with 255 examined events and three ordered
   memories, suppose no packet fits at 255 or 254 events, while the complete
   `(253, 2)` packet fits. Return the first two ordered memories and one exact
   count-1 suffix omission for the third at position 2. In this example the
   memory reason is `item_limit` because
   `maximum_memory_count(253) == 2`; the event reason is `byte_limit`.
4. **Final reason accuracy:** if a final event prefix leaves two memory slots
   for three selections and both fit, the third is truly `item_limit`. If it
   leaves at least three slots but only the first two fit complete canonical
   bytes, the third is `byte_limit`. An initially item-limited memory that fits
   after required event backoff is included, and any examined-event omission
   after that backoff is `byte_limit`.

## Structured failures

The candidate adds finite Memory errors under the existing
`HarnessGatewayError` hierarchy. Validation errors carry only field/code/limit;
access and corruption errors may carry canonical IDs/versions but never memory
text, query text, tags, project-root text, SQL, rows, secrets, or unbounded
caller input.

| Failure | Required representation and behavior |
| --- | --- |
| memory missing | `MemoryNotFoundError(memory_id)` after authorized scope lookup |
| exact revision missing | `MemoryRevisionNotFoundError(memory_id, version)` |
| invalid scope combination | `MemoryScopeError(invalid_scope)` |
| operation task missing/root mismatch | `MemoryAccessError(operation_task_missing | task_project_mismatch)` |
| task-memory access mismatch | `MemoryAccessError(operation_task_mismatch)` |
| origin event missing/wrong task | `MemoryAccessError(origin_event_mismatch)` |
| optimistic conflict | `MemoryOptimisticConflictError(memory_id, expected, actual)` |
| no content change | `MemoryNoChangeError(memory_id, version)` |
| title/body/tag/source/query validation | `MemoryValidationError(code, field, limit?)` |
| canonical/token/revision size | `MemorySizeLimitError(code, actual, limit)` |
| FTS5 unsupported | `MemoryCapabilityError(fts5_unavailable)` |
| over 1,000 eligible candidates | `MemorySearchCandidateLimitError(limit=1000)` |
| FTS object missing | `MemorySearchStateError(fts_state_missing)` |
| pointer/projection mismatch | `MemorySearchStateError(fts_state_inconsistent)` |
| rank-1 external-content integrity command failure | `MemorySearchStateError(fts_integrity_failed)`; initialization/reopen fails before readiness, no result is returned, and the original SQLite exception is diagnostic chaining only |
| malformed/corrupt FTS during ordinary MATCH/trigger work | `MemorySearchStateError(fts_corrupt)` |
| malformed revision/tag row | `MemoryCorruptionError(corrupt_revision)` |
| recomputed digest mismatch | `MemoryCorruptionError(digest_mismatch)` |
| closed storage | existing `StorageClosedError` |
| migration/checksum failure | existing `MigrationError` / `MigrationChecksumError`, with FTS capability cause chained |
| transaction/SQLite failure | existing bounded `StorageError`, original exception chained only for diagnostics |

Validation codes are finite: `invalid_uuid`, `invalid_timestamp`,
`invalid_scope`, `invalid_title`, `invalid_body`, `invalid_tag`,
`invalid_source_label`, `invalid_query`, `invalid_limit`,
`canonical_content_too_large`, `context_revision_too_large`,
`search_tokens_too_large`, and `clock_regression`. Unknown SQLite failures do
not become “not found” or empty search results.

## Migration, restart, and rollback strategy

The candidate must prove:

- fresh initialization from no database applies `0001` then `0002` exactly;
- accepted schema `1` upgrades to schema `2` without changing V1 rows;
- fresh, upgraded, repeated, and close/reopen initialization executes the
  external-content rank-1 integrity check before reporting search readiness;
- repeated initialization verifies checksums/integrity and changes nothing;
- failure before or during any `0002` step rolls back every new object and does
  not insert migration version `2`;
- failure of the migration-time rank-1 check participates in that same rollback;
- FTS5-unavailable upgrade leaves the schema-1 database usable by the accepted
  V1/V2.0 code and reports the capability failure;
- close/reopen preserves every identity, revision, tag, pointer, projection,
  event, and exact search result;
- missing index entries, stale tokens, orphan index rows, or internally corrupt
  FTS state fail explicitly after restart rather than becoming empty results;
- established schema/migration records are not rewritten after an integrity
  failure; and
- existing task/event packets remain byte-identical through the upgraded store.

The migration is forward-only and additive. It never rewrites an applied
migration or deletes V1 data. Before applying an accepted migration to durable
operator data, the operator takes a database backup and verifies restoration;
this plan does not perform that operational step. Pre-merge rollback is
discarding the candidate task branch. After schema 2 is applied, running older
schema-1-only code must fail on the unsupported migration state rather than
downgrade or delete memory tables. FTS projection is derived, but V2.1 includes
no public rebuild or destructive rollback command.

## Security and privacy boundaries

- Callers must not store secrets in memory. V2.1 does not claim automatic
  secret detection or redaction.
- Bodies are bounded but not encrypted by this slice. Database file ownership,
  permissions, backups, and encryption-at-rest are operator responsibilities.
- There is no network access, home-directory scan, repository-file scan,
  implicit current directory, or cross-project fallback.
- Creation, update, selection, and search are explicit. There is no automatic
  extraction, reflection, summarization, retention, deletion, prefetch, or
  prompt injection.
- Search accepts no raw SQL or FTS syntax. Scope and tag predicates are bound
  parameters, and unauthorized rows do not enter the candidate set.
- Memory text and search query text are excluded from errors and audit events.
- Implementation and tests run with Coding Tools MCP in `trusted` mode and do
  not require disabling Landlock.
- Core implementation/tests require no root, `sudo`, `chown`, host
  administration, system-service change, SSH change, or permission-policy
  change.
- Codex operates only on its authorized task branch/worktree. Permanent refs,
  worktree topology, system services, ownership, and permissions are operator
  responsibilities.
- While open, supported memory/projection/FTS writes use only the owned storage
  transaction path. Direct external database mutation is unsupported and is
  checked on the next initialization/reopen, not by a background monitor.
- No failure may escape the configured workspace or alter Coding Tools MCP
  security policy.

## Deterministic candidate test strategy

All implementation tests use standard-library `unittest`, temporary
worktree-local databases, injected UUID/clock/failure factories, and no network.

### Contract and normalization tests

- frozen/slot-based public values and immutable tuples;
- canonical lowercase UUID acceptance and uppercase/noncanonical rejection for
  every memory/task/event/reference field;
- exact fixed-microsecond UTC timestamps and clock regression;
- normalized absolute roots and exact comparison;
- all scope/provenance/operation-context combinations;
- actor/source/title/body/query/tag byte boundaries and NUL/invalid UTF-8;
- tag NFKC/casefold/whitespace, duplicate collapse, UTF-8-byte order, 32-tag
  cap, and 4,127-byte aggregate cap;
- exact canonical content, revision, and context-item digests;
- canonical/revision/token derived-size rejection with no truncation; and
- initial version `1`, exact revision identity, and no-change updates.

### Scope-isolation tests

- project memory visible only to a task with exactly equal project root;
- task memory visible only to its exact task;
- same-project sibling and parent/child tasks cannot read/search/update task
  memory;
- other projects cannot read/search/update project memory;
- request root/task mismatch fails before memory/FTS access;
- origin event must belong to create operation task;
- no scope/root/task/provenance mutation; and
- case or normalization variants do not alias.

### Atomic storage and audit tests

- create atomically persists identity/revision/tags/projection/FTS/pointer/event;
- identity-first create succeeds while immediate identity INSERT triggers do
  not require not-yet-inserted child rows;
- the deferred current-revision FK and bounded precommit query reject each
  missing/multiple/mismatched revision, tag, projection, version, and digest
  case before commit;
- update atomically persists one revision/tag set/projection/FTS/pointer/event;
- pointer UPDATE rejects non-unit increments, missing revisions, missing or
  duplicate projections, and projected version/digest mismatch after the new
  child rows are inserted;
- failure injection after every listed step leaves all tables/events unchanged;
- optimistic conflict and no-change update leave all state unchanged;
- pointer increments exactly once and revision versions have no gaps;
- old revision/tag rows reject UPDATE and DELETE at SQLite trigger level;
- audit event task/actor/trace/payload are exact and body/title/tags/root are
  absent;
- current lookup joins the pointer; exact lookup returns historical bytes;
- malformed rows, tag gaps/order, and every digest mismatch fail closed; and
- close/reopen preserves exact canonical results.

### Search tests

- FTS5 capability probe and structured unsupported-build failure;
- a valid external-content index passes the mandatory rank-1 integrity check at
  fresh, upgraded, repeated, and close/reopen verification;
- a search document whose FTS index entry is removed fails initialization or
  reopen instead of producing a valid empty search result;
- stale indexed token content inconsistent with the current search document
  fails the rank-1 check;
- an orphan FTS index row fails the rank-1 check;
- internally corrupted FTS state at the rank-1 call fails with
  `MemorySearchStateError(fts_integrity_failed)`;
- integrity failure mutates no identity, revision, tags, projection, migration,
  event, schema-version, or checksum state;
- no automatic rebuild occurs after any integrity failure;
- no LIKE, full-scan, in-memory, network, embedding, vector, or empty-result
  fallback occurs;
- the bounded no-result MATCH smoke test remains separately exercised and is
  never accepted as the external-content integrity proof;
- corruption fixtures are bounded but retain real index/content comparison;
- English, mixed-case Latin, numeric, punctuation, and NFKC behavior;
- exact CJK golden streams for `记忆`, `长期记忆`, `ChatGPT记忆`, `テスト`,
  and `메모리`;
- one/two-character runs, repeated-token first-occurrence behavior, mixed
  Latin/CJK boundaries, and token/byte limits;
- raw FTS injection strings become literal AND tokens;
- exact required-tag filtering and no scope leakage;
- task-before-project, timestamp-descending, memory-ID ordering with no BM25,
  rowid, or insertion-order effect;
- one enabled scope behaves identically after removing the constant rank;
- result limits 1 and 100, exact candidate counts, and row 1,001 failure;
- malformed/missing/corrupt FTS and projection/current mismatch; and
- explicit proof that LIKE/full-scan/in-memory/network/vector fallbacks are
  absent.

### Context integration tests

- `CONTEXT_PACKET_SCHEMA_VERSION` remains exactly `1`, and the memory,
  supported-version, and latest-version constants are exactly `2`, `(1, 2)`,
  and `2` respectively;
- every existing schema-1 V2.0 test and accepted packet golden byte remains
  unchanged;
- existing `ContextPacket.create(...)` remains schema 1, the separately named
  memory factory is schema 2, and the routed parser rejects unknown versions;
- no memory lookup occurs in `build_context(task_id)`;
- exact and lexical tagged selections are mutually exclusive and explicit;
- historical exact references verify revision digest and scope;
- one SQLite snapshot covers task/events/FTS/pointer/revision/tags;
- schema-2 task/event/task-memory/project-memory order;
- complete memory JSON, all three digest meanings, and `source_locator=None`;
- direct schema-2 constructor rejects malformed key sets, scope, ID/version,
  tag order, digests, order, duplicates, omission position/count, and unknown
  packet versions;
- schema 2 is fit directly from the raw snapshot rather than by extending a
  finalized schema-1 packet;
- deterministic item-limit and byte-limit memory suffix omissions, including
  zero included memory items and a one-memory exact/lexical selection;
- event and memory omissions coexist without overlap or silent loss;
- the returned `(included_event_count, included_memory_count)` is the
  lexicographically maximal representable pair, with no event removed solely
  to include memory;
- 255 fitting events plus one selected memory returns `(255, 0)` with a true
  memory `item_limit` when the zero-memory packet is representable;
- when the mandatory memory omission makes that packet unrepresentable,
  required event backoff restarts memory selection and can return `(254, 1)`
  with an event `byte_limit` and no memory omission;
- after required event backoff, partial recovery of two of three ordered
  memories returns those first two and one exact suffix omission for the third;
- final memory `item_limit` and `byte_limit` reasons follow the returned pair's
  `maximum_memory_count`, an initially item-limited memory is retried after
  event backoff, and every byte-driven event reduction reports `byte_limit`;
- every tested prefix includes event/memory omissions, schema-2 positions,
  unsigned canonical JSON, digest, and complete canonical JSON, including
  cases where that metadata crosses the byte boundary;
- lexical zero-result selection emits no memory omission but still runs the
  complete schema-2 fitting calculation;
- mandatory task plus omission metadata that cannot fit raises
  `ContextPacketTooLargeError`;
- event item/byte positions equal included event count, candidate-limit
  position equals 1,000, and memory position/count equal the frozen formulas;
- repeated build from the same snapshot is byte-identical; and
- close/reopen returns the same packet and packet digest.

### Migration and complete-suite tests

- fresh `0001 -> 0002`, accepted schema-1 upgrade, repeated initialize, and
  exact migration checksum;
- failure rollback at FTS probe, every DDL group, FTS trigger, and migration
  record, including the precommit rank-1 integrity verification;
- schema version remains `1` after failed upgrade and becomes `2` only after
  complete success;
- no damage to V1 tasks/events/context when migration succeeds or rolls back;
- all 68 accepted V1/V2.0 tests remain passing; and
- complete implementation suite, compileall, diff check, and offline health
  verification pass without root/network/service changes.

## Hermes reference mapping

Hermes is an architectural reference, not a package, service, submodule, or
source donor. Evidence was inspected in the official repository at fixed
revision `0a62610f10cc34d696b2239b2c69fa1ba0f1ca63`. “Observed” below means the
linked revision directly supports the statement. Harness-specific contracts
are labeled local adaptations; they are not attributed to Hermes.

| Pattern | Hermes evidence | Local decision | Adopt / adapt / reject | Reason |
| --- | --- | --- | --- | --- |
| bounded curated memory | Observed in [`tools/memory_tool.py`](https://github.com/NousResearch/hermes-agent/blob/0a62610f10cc34d696b2239b2c69fa1ba0f1ca63/tools/memory_tool.py) and [memory docs](https://github.com/NousResearch/hermes-agent/blob/0a62610f10cc34d696b2239b2c69fa1ba0f1ca63/website/docs/user-guide/features/memory.md): bounded `MEMORY.md`/`USER.md` with explicit add/replace/remove | bounded explicit service requests; no files or remove | adapt | Retain explicit bounds and errors while using scoped SQLite revisions |
| immediate durable write and fail-closed overwrite | Observed file lock, same-snapshot drift check, unreadable-state refusal, and atomic rename in [`tools/memory_tool.py`](https://github.com/NousResearch/hermes-agent/blob/0a62610f10cc34d696b2239b2c69fa1ba0f1ca63/tools/memory_tool.py) | one SQLite transaction; rollback on any failure | adopt principle | Prevent partial or stale overwrite without copying file code |
| frozen context snapshot | Observed session-start prompt snapshot and next-session refresh in [`tools/memory_tool.py`](https://github.com/NousResearch/hermes-agent/blob/0a62610f10cc34d696b2239b2c69fa1ba0f1ca63/tools/memory_tool.py) | explicit one-transaction memory-aware Context snapshot | adapt | Preserve snapshot consistency, reject automatic prompt injection |
| durable restart-safe state | Observed SQLite `state.db`, session/message persistence, WAL handling, foreign keys, and explicit writes in [`hermes_state.py`](https://github.com/NousResearch/hermes-agent/blob/0a62610f10cc34d696b2239b2c69fa1ba0f1ca63/hermes_state.py) and [session-storage docs](https://github.com/NousResearch/hermes-agent/blob/0a62610f10cc34d696b2239b2c69fa1ba0f1ca63/website/docs/developer-guide/session-storage.md) | extend existing Harness SQLite owner and restart tests | adopt principle | Matches the accepted durable core without importing Hermes runtime |
| FTS5 external-content synchronization | Observed FTS definitions/triggers in [`hermes_state_common.py`](https://github.com/NousResearch/hermes-agent/blob/0a62610f10cc34d696b2239b2c69fa1ba0f1ca63/hermes_state_common.py) and startup handling in [`hermes_state_schema.py`](https://github.com/NousResearch/hermes-agent/blob/0a62610f10cc34d696b2239b2c69fa1ba0f1ca63/hermes_state_schema.py) | external-content FTS over a current-only, bounded projection | adapt | Historical memory stays immutable/exact while current search is transactional |
| bounded filtered search | Observed query limit/sanitization, bound parameters, FTS MATCH, and bounded response shaping in [`hermes_state_search.py`](https://github.com/NousResearch/hermes-agent/blob/0a62610f10cc34d696b2239b2c69fa1ba0f1ca63/hermes_state_search.py) and [`tools/session_search_tool.py`](https://github.com/NousResearch/hermes-agent/blob/0a62610f10cc34d696b2239b2c69fa1ba0f1ca63/tools/session_search_tool.py) | safe generated AND query, exact scope/tag filters, 1,000 candidates | adapt | Deterministic lexical retrieval with no raw MATCH surface |
| CJK search support | Observed trigram/CJK FTS variants in [`hermes_state_common.py`](https://github.com/NousResearch/hermes-agent/blob/0a62610f10cc34d696b2239b2c69fa1ba0f1ca63/hermes_state_common.py) | fixed Python-standard-library unigram/bigram projection | adapt | Avoid native/external tokenizer dependency and freeze exact output |
| project/task scope | Hermes evidence is session/profile/provider oriented, not this exact workspace/task identity model | exact normalized root and exact task scope | local adaptation | Do not claim Hermes implements Harness isolation |
| immutable creator provenance and revision history | No inspected Hermes file proves the proposed immutable project/task revision contract | provenance actor plus append-only numbered revisions/digests | local adaptation | Required for audit and later exact recovery, not copied upstream behavior |
| auditable changes | Hermes exposes durable state and explicit memory writes, but not the proposed Harness event payload contract | reuse append-only Harness Event Log | local adaptation | Keeps one accepted audit authority |
| agent-managed automatic saves | Observed in [memory docs](https://github.com/NousResearch/hermes-agent/blob/0a62610f10cc34d696b2239b2c69fa1ba0f1ca63/website/docs/user-guide/features/memory.md) | explicit caller-only creation/update | reject | Harness is model-free and has no Memory Agent |
| provider prefetch/sync/extraction | Observed background prefetch, sync, session-end extraction, and provider tool routing in [`agent/memory_manager.py`](https://github.com/NousResearch/hermes-agent/blob/0a62610f10cc34d696b2239b2c69fa1ba0f1ca63/agent/memory_manager.py) | no provider manager or implicit lifecycle hooks | reject | Would add hidden inputs, writes, network/model behavior, and a second loop |
| external semantic/vector providers | Observed in [memory-provider docs](https://github.com/NousResearch/hermes-agent/blob/0a62610f10cc34d696b2239b2c69fa1ba0f1ca63/website/docs/user-guide/features/memory-providers.md) | SQLite lexical FTS5 only | reject | No embeddings, vector DB, network memory, or model synthesis |
| LLM session summarization/reflection | Observed as part of Hermes session recall/provider lifecycle in [memory/provider docs](https://github.com/NousResearch/hermes-agent/blob/0a62610f10cc34d696b2239b2c69fa1ba0f1ca63/website/docs/user-guide/features/memory-providers.md) and manager hooks | no summary, reflection, or extraction call | reject | Determinism and sole-primary-Agent boundary |
| Agent tools, shell/filesystem layer, delegation | Observed provider tool injection and delegation hooks in [`agent/memory_manager.py`](https://github.com/NousResearch/hermes-agent/blob/0a62610f10cc34d696b2239b2c69fa1ba0f1ca63/agent/memory_manager.py) | Coding Tools MCP remains sole coding backend; delegation disabled | reject | Frozen architecture |
| LIKE fallback and automatic FTS repair | Observed fallback/gap scans and rebuild behavior in [`hermes_state_search.py`](https://github.com/NousResearch/hermes-agent/blob/0a62610f10cc34d696b2239b2c69fa1ba0f1ca63/hermes_state_search.py) and FTS-unavailable compatibility in [`hermes_state_schema.py`](https://github.com/NousResearch/hermes-agent/blob/0a62610f10cc34d696b2239b2c69fa1ba0f1ca63/hermes_state_schema.py) | structured capability/corruption failure | reject | No silent semantic change or unreviewed repair mutation |

No Hermes source, schema, tokenizer, Agent loop, tool layer, or provider is
copied or vendored. Hermes remains absent from dependencies.

## Implementation checkpoints

These checkpoints govern the authorized `task/v2-memory-service` candidate.
ChatGPT accepted the plan, the user separately authorized V2.1-only
implementation, and each checkpoint must satisfy its acceptance criteria
before candidate handoff.

### 1. Contract and normalization checkpoint

- add only the frozen memory values, requests/results, finite failures, limits,
  tags, canonical digest functions, and shared tokenization functions;
- freeze initial version `1` and every canonical serialization byte;
- preserve `CONTEXT_PACKET_SCHEMA_VERSION = 1` and add only the explicit
  schema-2/supported/latest constants and separately named factory/parser path;
- pass contract/tag/digest/query/CJK golden tests; and
- review the schema-1/schema-2 compatibility surface before storage work.

### 2. SQL migration and repository checkpoint

- add only `0002_memory.sql` and private repository/snapshot boundaries;
- prove fresh/upgrade/repeated/rollback/checksum/FTS-unavailable behavior;
- prove every trigger/FK/index and immutable-row guard directly;
- prove identity INSERT checks only immutable identity facts, create's bounded
  precommit query checks later child rows, and pointer UPDATE checks the
  already-inserted new revision/projection;
- expose no connection or row; and
- review the complete DDL and failure injection results before service writes.

### 3. Create/update/revision checkpoint

- implement the two exact atomic transactions and scope isolation;
- produce only bounded `memory.created`/`memory.updated` events;
- prove optimistic conflict/no-change/full rollback and historical immutability;
- prove close/reopen exact lookup; and
- review audit payloads and all persisted columns before search.

### 4. FTS5 and CJK search checkpoint

- implement external-content current projection and shared normalization;
- run the mandatory rank-1 external-content integrity command at migration,
  fresh/repeated initialization, and close/reopen readiness boundaries;
- keep the bounded MATCH capability smoke test separate from integrity proof;
- prove every golden token, AND query, filter, candidate bound, and stable order;
- prove missing index entries, stale tokens, orphan rows, and internal corruption
  fail closed with `fts_integrity_failed` and no state mutation;
- demonstrate no LIKE/full-scan/network/vector/model fallback; and
- review projection consistency before context integration.

### 5. V2.0 context-integration checkpoint

- preserve all accepted schema-1 outputs and tests;
- add only the explicit tagged memory-aware operation and schema-2 validator;
- prove one-snapshot consistency, complete memory JSON, stable order, and the
  complete raw-snapshot lexicographic prefix search, including memory restart
  after required event backoff and final-state omission reasons, through direct
  construction and service tests; and
- review packet bytes/digests and version compatibility before final candidate.

### 6. Complete candidate review

- run focused suites, all existing tests, complete new tests, compileall, diff
  checks, migration checks, close/reopen, and offline health verification;
- inspect the complete diff for scope/security/storage impact;
- confirm no V2.2/V2.3, transport, tool, model, dependency, or deployment work;
- create one scoped candidate commit and push only its authorized task branch;
- hand off with `implementation_review_status: pending-chatgpt-review` and
  `experiment_eligible: false`; and
- stop without merging, freezing an experiment, or beginning V2.2.

## V2.1 acceptance criteria

V2.1 can be called accepted only after a separately authorized implementation
candidate proves all of the following and ChatGPT accepts it:

- public contracts and canonical bytes match this reviewed plan;
- project/task isolation and operation attribution fail closed;
- every mutation is one atomic revision/projection/event transaction;
- exact historical revisions and digests survive restart;
- FTS5/CJK search is bounded, deterministic, injection-neutralized, and ordered
  independently of rank;
- unsupported/corrupt search state produces structured errors without fallback,
  and external-content index/content equality passes the mandatory rank-1
  integrity check before readiness;
- schema-1 task/event context remains byte-compatible;
- the accepted schema-1 constant/factory/service meaning remains unchanged;
- schema-2 memory context uses explicit selection, exact positions/omissions,
  lexicographically maximal event/memory prefixes, memory retry after required
  event backoff, and final-state omission reasons;
- `0002_memory.sql` is additive and all schema-1 upgrade paths pass;
- all accepted and new deterministic offline tests pass; and
- no prohibited capability or dependency is present.

Plan acceptance alone does not satisfy any implementation criterion.

## Compatibility and rollback expectations

- Schema-1 databases and packets remain valid inputs. The existing task/event
  builder emits schema 1 after V2.1.
- Memory-aware packets are schema 2 and are never downcast to schema 1.
- V1 tasks/events and their append-only/audit behavior are unchanged.
- No V2.1 operation changes an existing task version or status.
- FTS projection is derivative; identity/revisions/tags/events are authoritative,
  but V2.1 fails on drift rather than rebuilding automatically.
- Rejecting an unmerged candidate means deleting only the current task branch.
- Applied migration rollback is restore-from-verified-backup, not reverse SQL;
  no deployment or durable-data migration is authorized by this plan.
- V2.2 and V2.3 must consume public exact references and may not query V2.1
  private tables.

## Explicit non-goals

- automatic memory extraction, saving, tagging, or selection;
- automatic reflection, conversation summarization, or context compression;
- model-generated tags, model-selected writes, Memory Agent, or second loop;
- embeddings, vector database, semantic similarity, reranking, or model ranking;
- external tokenizer, native tokenizer extension, external search service, or
  network memory provider;
- hard delete, retention policy, garbage collection, compaction, merge, or
  automatic migration of memory content;
- encryption implementation or automatic secret detection;
- background workers, prefetch, provider synchronization, or repair daemon;
- MCP server transport, Coding Tools MCP client, or Tool Broker;
- Skill Registry implementation or skill-file access;
- recovery manifest/checkpoint implementation;
- code index, symbol graph, artifact service, delegation, Hermes loop, or Pi
  loop;
- arbitrary extension/plugin execution, unrestricted shell/filesystem tools,
  or copied Hermes source; and
- production deployment, systemd, root/host administration, or Git
  infrastructure changes.

## Review risks to verify before authorization

The design has no intentionally open architectural choice, but review must
verify two environment-dependent implementation risks:

1. the supported Python/SQLite environments actually expose FTS5, the exact
   external-content trigger protocol, and the rank-1 external-content integrity
   command used by the migration/readiness checks;
2. Python 3.11 Unicode NFKC/casefold behavior matches the golden corpus on every
   authoritative verification host.

The identity-first trigger order, bounded create precommit query, schema
constant compatibility, and complete schema-2 lexicographic prefix search are
frozen design requirements. The rank-1 integrity gate, finite
`fts_integrity_failed` mapping, owned-write assumption, and no-repair/no-fallback
behavior are likewise frozen rather than unresolved choices. Candidate tests
must prove them exactly and return the candidate to review on any mismatch.

A failed risk check returns the design to ChatGPT review. It does not authorize
a fallback, extra dependency, native tokenizer, schema shortcut, or silent
behavior change.

## Implementation-candidate verification and handoff

The implementation branch must run:

```powershell
git diff --check
git status --short --branch
git diff --name-status 176fb0df34d743370b39af41bca9e4bed99c4b19...HEAD
git diff --stat 176fb0df34d743370b39af41bca9e4bed99c4b19...HEAD
git diff --exit-code 176fb0df34d743370b39af41bca9e4bed99c4b19 -- src/harness_gateway/storage/migrations/0001_core.sql
python -m unittest discover -s tests -p 'test_*.py' -v
python -m compileall -q src tests
git fsck --full
```

The old migration identity check, compileall, diff check, and fsck must pass.
No dependency, generated cache/database, copied Hermes source, permanent ref,
or worktree topology may change.

```text
change_origin: codex-bootstrap
plan_review_status: accepted
accepted_plan_candidate: 9bae07eb4dc91a7722b0d17ce50a26484b4b4dd4
implementation_authorized: v2.1-only
implementation_review_status: pending-chatgpt-review
implementation_scope: v2.1-only
experiment_eligible: false
```
