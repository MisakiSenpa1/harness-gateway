# V2.0 Deterministic Context Foundation

Status: accepted

Review status: `accepted`

Accepted commit: `1b5a089b4395dee4d04f9dbe50f89f2e8dcdf732`

Historical implementation branch: `task/v2-context-foundation` (deleted after
accepted fast-forward merge)

Required base: `51baa86eeae4056835e0053cda34bcaae5d28ff8`

Implementation scope: `v2.0-only`

Experiment eligible: `false`

V2.0 is accepted on `main`, `stable`, and `bootstrap/codex`. It is not deployed.
The accepted commit remains reachable from those permanent refs after deletion
of the historical implementation branch.
The accepted V2.1 Memory Service implementation is at
`3684f5176fa48fed7bc3a4b91db6f1e6cd120887`. ChatGPT Web subsequently accepted
the separately authorized V2.2 Skill Registry implementation at
`79c832388e0cc13bf71db0828d980eaf8a529993`; `main`, `stable`, and
`bootstrap/codex` carry its closeout history. The current runtime uses schema
version `3` with immutable `0001_core.sql`, `0002_memory.sql`, and
`0003_skill_snapshots.sql`. Trusted-mode Linux passed 232/232 with zero skips;
Windows executed 232 tests with 231 passing and one privilege-dependent native
directory-link skip. It is not deployed or frozen as an experiment. The user
authorized V2.3-only implementation on 2026-08-04 after plan acceptance, and
ChatGPT Web accepted `b4166d30e9190f98c9210266c007f0f0e37e045b`. The accepted
implementation adds additive schema-4 recovery through `0004_recovery.sql`;
the complete suite passed 255 tests with one existing Windows privilege skip.
Its documentation-only closeout `aa78b7104adc117a4e2852aab3509093daa0c07f`
is accepted; the current permanent-ref state is the later synchronization
`9e55d3ba9503e4e2531c0e3514191632dcb5fc62`.

## Scope

V2.0 adds one model-free, read-only vertical slice:

```text
V1 TaskRecord + V1 HarnessEvent snapshot
    -> deterministic bounded ContextPacket
```

`ContextService.build_context(task_id)` accepts one canonical lowercase task
UUID and returns an immutable `ContextPacket`. It reads no project files,
writes no database state, appends no event, and invokes no model, network,
transport, coding tool, memory, skill, artifact, checkpoint, or recovery
service.

## Public contracts

The contracts are frozen, slot-based dataclasses and string enums under
`harness_gateway.core.contracts`.

### `ContextSourceKind`

The finite values are:

```text
task
event
memory
skill
```

V2.0 packets permit only a mandatory task item followed by event items. Memory
and skill values reserve the accepted plan vocabulary but have no loader or
service in this slice.

### `ContextProvenance`

| Field | V2.0 rule |
| --- | --- |
| `source_kind` | `task` or `event` in emitted packets |
| `source_id` | canonical lowercase task/event UUID |
| `source_version` | nonnegative task version or positive event sequence |
| `source_locator` | always `null` for task/event sources |
| `content_sha256` | 64 lowercase hexadecimal SHA-256 characters matching the exact content UTF-8 bytes |

Optional future locators are bounded to 4,096 UTF-8 bytes and must be normalized
source-relative POSIX text. V2.0 does not populate them.

### `ContextItem`

| Field | Rule |
| --- | --- |
| `provenance` | immutable `ContextProvenance` |
| `content_type` | exactly `application/json` |
| `content` | canonical UTF-8 JSON text, at most 65,536 bytes |

The content digest is validated during direct construction. `content_value`
returns a newly decoded value; mutating it cannot change the stored content or
packet digest. `ContextPacket` additionally decodes task/event item content and
rejects a non-object, a missing documented field, an additional field, or an
identity/version value that contradicts packet provenance.

### `ContextOmission`

| Field | Rule |
| --- | --- |
| `source_kind` | `event` in V2.0 packets |
| `reason` | `item_limit`, `byte_limit`, or `candidate_limit` |
| `omitted_item_count` | exact positive count |
| `first_omitted_source_id` | canonical lowercase event UUID |
| `first_omitted_source_version` | positive event sequence |

Omissions are ordered by first omitted sequence ascending, then by the fixed
reason order `item_limit`, `byte_limit`, `candidate_limit`. `item_limit` and
`byte_limit` cannot coexist because they describe the same examined range.

When no omission exists, `event_watermark` must equal the final included event
sequence, or zero when no event is included. When omissions exist, the first
omitted sequence must be strictly greater than the final included sequence.
Omission first IDs are unique and cannot match an included event ID. Every
omission must have enough integer sequence space through the watermark:
`first_omitted_source_version + omitted_item_count - 1 <= event_watermark`.
Because the final omission covers every remaining task event, a final omission
with count `1` must start exactly at `event_watermark`. Counts of two or more
may still span legitimate gaps in the global event sequence.

`candidate_limit` cannot exist alone. It requires exactly one preceding
`item_limit` or `byte_limit` omission. The candidate range must begin at a
strictly later sequence with a different first ID and at or after
`examined_first_sequence + examined_omitted_count`. The examined-range count
must equal `1000 - included_event_count`. These invariants make impossible
counts, silent gaps, or overlapping coverage of the first 1,000 candidates
unrepresentable without changing the packet schema.

### `ContextPacket`

`CONTEXT_PACKET_SCHEMA_VERSION = 1` is the accepted public compatibility
constant for this task/event-only packet and never changes meaning to denote a
later or "latest" packet schema. Existing `ContextPacket.create(...)` and
`ContextService.build_context(task_id)` continue to emit schema 1 with the
accepted canonical bytes and digests. Accepted V2.1 uses separate explicit
schema-2 constants and separately named factory/service operations; it does not
dispatch these existing APIs to schema 2.
Accepted V2.2 follows the same additive rule for schema 3 through
`ContextPacket.create_skill_context(...)` and
`ContextService.build_context_with_skills(...)`; schema-1 and schema-2 APIs and
canonical bytes remain unchanged.

| Field | Rule |
| --- | --- |
| `packet_schema_version` | exactly `1` |
| `task_id` | canonical lowercase task UUID |
| `task_version` | nonnegative V1 optimistic task version |
| `event_watermark` | maximum event sequence for this task in the read snapshot, or `0` when none exist |
| `items` | immutable tuple, one through 256 items, task first |
| `omissions` | immutable tuple, at most four records |
| `packet_sha256` | SHA-256 of the canonical packet representation with only this field omitted |

`ContextPacket.canonical_json` returns the complete canonical packet JSON,
including `packet_sha256`. The complete serialized packet must be at most
262,144 UTF-8 bytes.

### `ContextSnapshot`

This immutable storage-facing contract contains:

- the validated `TaskRecord`;
- the task-specific event watermark;
- the exact task-specific event count; and
- the first `min(total_event_count, 1001)` events in sequence order.

It exposes no SQLite connection, row, SQL text, or mutation method.

## Canonical serialization

All V2.0 context JSON uses one path equivalent to:

```python
json.dumps(
    value,
    ensure_ascii=False,
    allow_nan=False,
    sort_keys=True,
    separators=(",", ":"),
)
```

The format does not depend on `repr`, dataclass layout, dictionary insertion
order, locale, filesystem order, current time, or randomness.

The digest procedure is:

1. construct the documented packet object without `packet_sha256`;
2. serialize it through the canonical path;
3. hash the exact UTF-8 bytes with SHA-256;
4. add the lowercase digest as `packet_sha256`; and
5. canonically serialize again for the final size check and public result.

## Canonical task content schema

The task item content is a canonical JSON object containing every V1
`TaskRecord` field:

```json
{
  "created_at": "RFC3339 UTC text",
  "objective": "text",
  "parent_task_id": null,
  "status": "created",
  "task_id": "canonical UUID",
  "title": "text",
  "updated_at": "RFC3339 UTC text",
  "version": 0,
  "workspace_root": "normalized absolute path"
}
```

The task item is always first. Its provenance ID is `task_id`, and its source
version is `TaskRecord.version`. Public packet construction requires the
content to be an object with exactly the nine documented keys. The content
`task_id` must equal both the packet task ID and task provenance ID; content
`version` must equal both the packet task version and provenance version.

## Canonical event content schema

Each event item content is a canonical JSON object containing every semantic
V1 `HarnessEvent` field:

```json
{
  "actor": "text",
  "event_id": "canonical UUID",
  "event_type": "text",
  "occurred_at": "RFC3339 UTC text",
  "parent_event_id": null,
  "payload": {},
  "schema_version": 1,
  "sequence": 1,
  "task_id": "canonical UUID",
  "trace_id": "text"
}
```

The persisted `payload_json` field is represented as its decoded canonical JSON
object under `payload`; it is not double-encoded or derived from Python `repr`.
Event provenance uses `event_id` and the database event `sequence`. Public
packet construction requires each event content value to be an object with
exactly the ten documented keys. Content `event_id` and `sequence` must equal
their provenance values, content `task_id` must equal the packet task ID, and
event provenance IDs must be unique within the packet.

## Canonical packet schema

The complete serialized shape is:

```json
{
  "event_watermark": 1,
  "items": [
    {
      "content": "canonical JSON text",
      "content_type": "application/json",
      "provenance": {
        "content_sha256": "lowercase SHA-256",
        "source_id": "stable source ID",
        "source_kind": "task",
        "source_locator": null,
        "source_version": 0
      }
    }
  ],
  "omissions": [],
  "packet_schema_version": 1,
  "packet_sha256": "lowercase SHA-256",
  "task_id": "canonical UUID",
  "task_version": 0
}
```

JSON key order in this formatted example is descriptive; the actual public text
is compact and lexicographically key-sorted.

## Consistent SQLite snapshot

`SQLiteStorage.read_context_snapshot(task_id)` executes all reads inside one
deferred `BEGIN` read transaction:

1. select the task row;
2. count this task's events and calculate its task-specific maximum sequence;
3. select the first 1,001 task events by `sequence ASC`;
4. validate row types, counts, task references, order, and watermark; and
5. commit the read transaction and return an immutable `ContextSnapshot`.

There is no fallback to separate nontransactional reads and no raw connection
escapes storage. The existing `BEGIN IMMEDIATE` write transaction remains
unchanged for task/event mutations.

Snapshot validation requires `total_event_count <= event_watermark` for a
nonempty task history. When fewer rows are returned than the total count, the
unreturned count must fit after the final returned sequence through the
watermark: `last_returned_sequence + remaining_count <= event_watermark`.
These are necessary lower bounds only; gaps created by global events for other
tasks remain valid.

## Exact assembly and omission algorithm

Let `N` be the exact task event count in the snapshot and
`C = min(N, 1000)`.

1. Validate and canonicalize all first `C` event candidates. A malformed or
   oversized examined candidate fails the whole build.
2. Add the mandatory task item.
3. Initially include at most the first 255 examined events, because the packet
   item limit is 256 including the task.
4. If the complete packet is too large, remove included events from the end one
   at a time until it fits.
5. When byte trimming occurs, one `byte_limit` omission covers every examined
   event after the last included event. No overlapping `item_limit` is emitted.
6. When byte trimming does not occur and `C` exceeds the included count, one
   `item_limit` omission covers the remaining examined events.
7. When `N > 1000`, a separate `candidate_limit` omission has count
   `N - 1000` and identifies the 1,001st event returned by storage.
8. Sort omissions by first omitted sequence and fixed reason order.
9. Calculate the packet digest and verify the complete 262,144-byte limit.

At most one examined-range omission (`item_limit` or `byte_limit`) and one
`candidate_limit` omission are emitted. Counts are exact and nonoverlapping.
If the task item and required omission metadata cannot fit after all events are
removed, the build raises `ContextPacketTooLargeError`; it never truncates
content or metadata.

The event watermark is the maximum sequence for the task in the snapshot. It is
not the last included sequence, the 1,000th candidate, or a global event
watermark.

## Structured failures

- `ValidationError`: invalid direct contract input or task ID.
- `TaskNotFoundError`: requested task is absent.
- `StorageClosedError`: storage is not initialized.
- `StorageError`: SQLite cannot complete the read transaction.
- `ContextItemTooLargeError`: exact source item content exceeds 65,536 bytes.
- `ContextPacketTooLargeError`: mandatory packet content/metadata cannot fit.
- `ContextSnapshotError`: malformed or inconsistent task/event snapshot with a
  finite `ContextSnapshotFailure` reason.

Errors carry bounded identifiers, counts, limits, or finite reasons. They do
not expose rows, SQL, item content, or tracebacks as domain messages.

## Fixed limits

| Limit | Value |
| --- | ---: |
| packet schema version | 1 |
| event candidates examined | 1,000 |
| repository event rows returned | 1,001 maximum |
| packet items | 256 maximum, including task |
| item content | 65,536 UTF-8 bytes |
| complete canonical packet | 262,144 UTF-8 bytes |
| omission records | 4 maximum; V2.0 emits at most 2 |
| source-relative locator | 4,096 UTF-8 bytes |

## Compatibility and verification

- `CONTEXT_PACKET_SCHEMA_VERSION` remains exactly `1` for accepted task/event
  packets; it is not an alias for a latest schema version.
- Existing `ContextPacket.create(...)` and
  `ContextService.build_context(task_id)` remain schema 1 with unchanged
  canonical bytes and digests.
- The accepted V2.0 checkpoint used database schema version `1` with only
  `0001_core.sql`.
- The accepted V2.1 checkpoint used database schema version `2` with
  byte-identical `0001_core.sql` and additive `0002_memory.sql`.
- Accepted schema-2 memory context uses separately named constants, factory,
  parser, and `build_context_with_memory(...)` service operation.
- Accepted V2.2 uses schema version `3`, adds only
  `0003_skill_snapshots.sql`, and exposes schema-3 context only through the
  separately named skill factory/parser/service path.
- Accepted V2.3 uses independent recovery-manifest schema `1` and database
  schema version `4`, adds only `0004_recovery.sql`, and does not create packet
  schema 4 or alter schema-1/2/3 factories, services, canonical bytes, or
  digests.
- V1 task lifecycle, optimistic versions, append-only events, restart recovery,
  and offline health behavior remain unchanged.
- V2.0 uses only the Python standard library and existing SQLite support.
- The focused V2.0 suite contains 49 tests; the accepted complete suite contains
  68 deterministic offline tests at the V2.0 checkpoint. The accepted V2.1
  complete suite contains 150 deterministic offline tests. The V2.2 suite runs
  232 tests: trusted-mode Linux passes 232/232 with zero skips, while Windows
  passes 231 with one privilege-dependent native directory-link fixture
  skipped.

Run from the repository root:

```powershell
python -m unittest tests.test_context -v
python -m unittest discover -s tests -p 'test_*.py' -v
python -m compileall -q src tests
git diff --check
git status --short --branch
```

## Security and non-goals

V2.0 performs bounded SQLite reads only. Tests use worktree-local ignored
fixtures and require no network, root, `sudo`, `chown`, host administration,
service changes, or Landlock disablement.

V2.0 adds no database migration, dependency, MCP transport, Coding Tools MCP
client, Tool Broker, model call, prompt construction, summarization, semantic
compression, memory, FTS5, CJK tokenizer, skill loader, recovery manifest,
artifact, checkpoint, filesystem snapshot, code index, symbol analysis,
delegation, background worker, or deployment.

## Known limitations

- Only task and event items are emitted.
- Packets are rebuilt on demand and are not persisted.
- A valid V1 event payload near its 64 KiB limit can make the complete event
  context item exceed 65,536 bytes; that examined event fails explicitly.
- Candidate events beyond the first 1,000 are represented only by exact
  omission metadata in V2.0.
- The canonical JSON profile is documented for this repository but is not an
  external signing or cross-language canonical-JSON standard.
- SQLite snapshot and journal behavior still depends on the supported WAL or
  deterministic DELETE mode selected by V1 storage.
