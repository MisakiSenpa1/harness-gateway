# Codex Plan: V3 Code Intelligence and Bounded Context

Status: V3.0, V3.1, V3.2, and V3.3 implementation/closeout accepted;
permanent refs synchronized

Change origin: `codex-bootstrap`

Required planning base: `9e55d3ba9503e4e2531c0e3514191632dcb5fc62`

Required V3.0 implementation base: `36e50ec0aa6c045af1aece5c9e84948ae904ef83`

Required V3.1 implementation base: `b07a1e023c6f39167fb691a8adafbc73d4cbf48d`

Required V3.2 implementation base: `bfe277e28c94d1c94854c3be65811d0f8b0dd045`

Required V3.3 implementation base: `8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1`

Planning branch: `task/v3-capability-plan`

Plan scope: `v3-code-intelligence-only`

Implementation authorization: `v3.3-only-under-accepted-staged-development`
(activated after accepted V3.2 closeout `8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1`)

Plan review status: `accepted`

Accepted plan candidate: `81f50823c29e98c388e52d007897f5f09dc17b55`

V3.3 closeout review status: `accepted`

Accepted V3.3 closeout SHA: `3a5cb39c2d7cd72272a10ce06079eb3d65146eb6`

Accepted V3.0 closeout SHA: `87592cad2c68288ff546972d4850a31542a9c583`

Implementation present: `true`

Accepted V3.0 implementation: `fe72aee0823d773f2af3110e9f8b816187f97e9d`

Accepted V3.1 implementation: `7047fd5d583da528d393f0f8398d67b874454303`

Accepted V3.1 closeout SHA: `bfe277e28c94d1c94854c3be65811d0f8b0dd045`

Accepted V3.2 implementation: `06e7329764dbdcb7616bda311bc411bb8c03d7a7`

Accepted V3.2 closeout SHA: `8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1`

Accepted V3.3 implementation: `fd9489e6c689bea04e3c143680ff01f53a583d94`

Implementation review status: `accepted`

Implementation branch: `task/v3-code-context`

Implementation base: `8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1`

V3.0 closeout predecessor chain: `1ca0118c9f7817dd51aee331525bf55fb712fbd6` →
`0ce33640bd85fdd9927ad461c30b5648c6d0a732` →
`13e4a729b55393cf5b3d14155c56ad962acd5db9` →
`f595b3c6d017f659b816638cbf87b25ba4cde3b2` → accepted closeout
`87592cad2c68288ff546972d4850a31542a9c583`

Merge status: `merged`

Permanent-ref state: `main`, `stable`, and `bootstrap/codex` are at
`3a5cb39c2d7cd72272a10ce06079eb3d65146eb6`

Implementation scope: `v3.3-only`

Experiment eligible: `false`

Deployed: `false`

## Purpose

The accepted V2 capability layer ends at exact-reference cross-session recovery.
The original architecture roadmap names V3 as the next phase: code index,
symbols and relationships, impact analysis, and bounded context compression.
This document freezes that phase as four independently reviewable slices. The
accepted V3.3 closeout `3a5cb39c2d7cd72272a10ce06079eb3d65146eb6` is present on
the permanent refs and recorded in the final closeout state below. This
closeout does not
authorize or implement post-V3 MCP/Tool Broker work, V4, deployment, or
experiments. Permanent-ref movement remains a separate atomic operation after
exact closeout acceptance.

V3 remains a deterministic capability layer. ChatGPT Web / Mobile remains the
only primary reasoning and decision agent; Coding Tools MCP remains the sole
coding execution backend; delegation remains disabled until V4.

## Historical planning baseline and current branch discipline

- Accepted V2.3 implementation: `b4166d30e9190f98c9210266c007f0f0e37e045b`.
- Accepted V2.3 documentation closeout: `aa78b7104adc117a4e2852aab3509093daa0c07f`.
- Historical planning baseline on `main`, `stable`, and `bootstrap/codex` was
  `9e55d3ba9503e4e2531c0e3514191632dcb5fc62`; the planning branch was created
  from exact `origin/bootstrap/codex` at that SHA.
- During documentation-only planning, only `task/v3-capability-plan` was
  pushed. The accepted V3.0 implementation/closeout branch is
  `task/v3-code-snapshot`, based on accepted amendment
  `36e50ec0aa6c045af1aece5c9e84948ae904ef83`. The accepted V3.1
  implementation/closeout branch is `task/v3-code-graph`; the accepted V3.2
  implementation/closeout branch is `task/v3-impact-analysis`; the current
  V3.3 implementation/closeout branch is `task/v3-code-context`, based on
  exact permanent-ref state `8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1`.
- The documentation-only closeout `87592cad2c68288ff546972d4850a31542a9c583`
  was accepted and the three permanent refs were atomically fast-forwarded to
  it. The review/task branches remain retained under repository policy;
  experiment refs, worktree topology, production state, MCP/system settings,
  and V2 runtime files remain unchanged.
- ChatGPT Web accepted the corrected V3.1 documentation closeout
  `bfe277e28c94d1c94854c3be65811d0f8b0dd045`, exact V3.2 implementation
  `06e7329764dbdcb7616bda311bc411bb8c03d7a7`, and V3.2 documentation
  closeout `8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1`. It later accepted exact V3.3
  implementation `fd9489e6c689bea04e3c143680ff01f53a583d94` and documentation-only
  closeout `3a5cb39c2d7cd72272a10ce06079eb3d65146eb6`. The permanent refs are
  synchronized at the V3.3 closeout SHA.

## Frozen boundaries

1. The Harness Core is model-free and deterministic.
2. No LLM provider, prompt loop, autonomous planner, model summary, reflection,
   or second Agent loop is introduced.
3. No MCP server/client, Tool Broker, `read_file`, `apply_patch`,
   `exec_command`, shell, Git, PTY, or workspace-security implementation is
   introduced. V3 consumes explicit bounded source snapshots supplied by a
   future caller; it does not scan a workspace itself.
4. No network installation, plugin execution, arbitrary code execution,
   embeddings, vector database, semantic search, or production service is
   introduced.
5. Python standard-library facilities and SQLite are the default dependency
   boundary. A later slice may request a dependency only through a separately
   accepted plan amendment.
6. V2 migrations `0001_core.sql` through `0004_recovery.sql`, V2 packet
   schemas 1/2/3, canonical bytes, and recovery behavior remain immutable.
7. V3 delegation is out of scope and remains disabled until V4.

## Slice map

| Slice | Frozen responsibility | Explicit non-goals |
| --- | --- | --- |
| V3.0 | bounded explicit source snapshot and immutable file/build facts | AST parsing, symbols/edges, workspace scanning, execution, parser dependency, raw-source persistence |
| V3.1 | exact-snapshot Python AST parse, deterministic symbols and closed syntactic graph | heuristic semantic inference, model ranking, cross-repository graph joins |
| V3.2 | bounded forward/reverse impact traversal over an exact build | build mutation, execution planning, automatic task changes, latest fallback |
| V3.3 | mechanical code-context selection from indexed spans and graph facts | semantic summarization, embeddings, prompt construction, Agent continuation |

Each slice requires separate user authorization and separate implementation
review. V3.0 must be accepted before V3.1 implementation begins; V3.1 must be
accepted before V3.2 or V3.3 implementation begins. V3.0 and V3.1 use
separate additive migrations (`0005_code_snapshots.sql` and
`0006_code_graph.sql`) so no authorization can silently include the next
slice's storage or behavior.

## Source snapshot boundary

The future caller supplies one immutable `CodeSourceSnapshot` contract. It
contains a project identifier, normalized workspace-root digest, capture
provenance, parser profile, and an ordered bounded tuple of file descriptors.
Each file descriptor contains:

- canonical project-relative POSIX path;
- UTF-8 byte length and SHA-256 content digest;
- declared language/profile;
- bounded source bytes for validation and parsing before the write transaction;
  they are released before `BEGIN IMMEDIATE` and never persisted as raw code;
  and
- optional caller-supplied source provenance, never a credential or token.

The plan freezes these initial bounds:

```text
MAX_CODE_FILES = 10,000
MAX_CODE_FILE_BYTES = 1,048,576
MAX_CODE_SNAPSHOT_BYTES = 33,554,432
MAX_SYMBOLS_PER_FILE = 20,000
MAX_EDGES_PER_BUILD = 200,000
MAX_IMPACT_DEPTH = 256
MAX_IMPACT_NODES = 10,000
MAX_IMPACT_EDGES = 20,000
MAX_IMPACT_ROOTS = 256
MAX_CONTEXT_CANDIDATES = 10,000
MAX_CONTEXT_ITEMS = 256
MAX_CONTEXT_BYTES = 262,144
MAX_CAPTURE_PROVENANCE_BYTES = 128
MAX_SOURCE_PROVENANCE_BYTES = 512
MAX_SYMBOLS_PER_BUILD = 200,000
MAX_GRAPH_OMISSIONS_PER_BUILD = 200,000
MAX_PAGE_SIZE = 256
MAX_LOOKUP_ITEMS = 256
MAX_LOOKUP_BYTES = 262,144
```

`project_id` is nonblank NFC UTF-8 text of at most 256 bytes with no NUL; the
workspace-root digest is 64 lowercase hexadecimal characters; profile IDs and
capture-provenance IDs are NFC ASCII identifiers of at most
`MAX_CAPTURE_PROVENANCE_BYTES` (exactly 128) bytes; and
source-provenance input is NFC UTF-8 text of at most
`MAX_SOURCE_PROVENANCE_BYTES` with no NUL. Language values are finite lowercase
ASCII tokens of at most 32 bytes and are never guessed.
Paths are normalized and rejected for
absolute, parent-traversal, empty, duplicate, alias, or non-NFC forms. File
descriptors must already be in canonical project-relative POSIX path order;
the service rejects a noncanonical order instead of sorting caller data. The
source manifest digest binds project ID, workspace-root digest, parser profile,
capture provenance, and every ordered descriptor (path, byte length, content
digest, language, and the normalized source-provenance digest). A file may be
indexed only when its supplied UTF-8 bytes match its declared digest and contain
no NUL. No V3 operation reads live paths, follows links, invokes a subprocess,
or obtains credentials.

V3.0 records only the declared language/profile; it does not parse source. The
first parser profile reserved for V3.1 is exactly
`python-ast-3.11.15-canonical-v1` and is inseparable from the exact runtime
identity `cpython-3.11.15`. V3.1 accepts only
`sys.implementation.name == "cpython"` and
`sys.version_info[:3] == (3, 11, 15)`; a patch, minor, or implementation
mismatch returns finite `PARSER_RUNTIME_MISMATCH` before parsing. It calls
`ast.parse(source_text, filename="<harness-code>", mode="exec",
type_comments=False, feature_version=(3,11))` with the exact CPython 3.11.15
standard-library implementation. The parser runtime ID and profile ID are
stored in the graph build and included in `graph_sha256`; no later patch
release is silently treated as equivalent. Input bytes must be UTF-8 without a
BOM or NUL. CRLF and CR are normalized to LF for parsing while the original
bytes remain the declared content digest; symbols use one-based lines and
zero-based UTF-8 byte columns, with end spans exclusive. AST nodes are
normalized only through the frozen kind/name/scope/span rules below. The
synthetic `Module` AST span is the normalized source extent: line 1, column 0
through the end-exclusive UTF-8 byte column of the final normalized line. An
empty file has the zero-width span `(1, 0, 1, 0)`. This module span is used for
the one `module` symbol and is the only span not taken from an AST node's own
location fields.
Unsupported languages have one finite `UNSUPPORTED_LANGUAGE` result and
produce no symbols or edges; they are not parsed by a guessed fallback. A mixed
snapshot, an unsupported file, a parser failure, or any digest/bound violation
rejects the entire V3.1 graph build before any row or audit event is committed;
partial builds are never exposed.

### Canonical identity and provenance

`source_provenance` is normalized with Unicode NFC, encoded as UTF-8, checked
for NUL and `MAX_SOURCE_PROVENANCE_BYTES`, and then discarded. Its persisted
value is `source_provenance_sha256 = sha256(normalized_utf8_bytes)`, or JSON
`null` when the field is absent. `capture_provenance` is an NFC ASCII ID and is
included directly and is bounded by the shared
`MAX_CAPTURE_PROVENANCE_BYTES = 128` contract constant. `snapshot_sha256` is the SHA-256 of the canonical compact
sorted-key JSON envelope
`{snapshot_schema_version:1, project_id, workspace_root_sha256,
capture_provenance, parser_profile_id, files:[{path_posix, byte_length,
content_sha256, language, source_provenance_sha256}]}`. Source bytes are never
part of this envelope. `manifest_sha256` is exactly the supplied and
recomputed `snapshot_sha256`; a mismatch is `DIGEST_MISMATCH`.

`file_sha256` is the SHA-256 of the exact canonical compact JSON envelope
`{file_schema_version:1, path_posix, language, parser_profile_id, byte_length,
content_sha256, source_provenance_sha256}`. `ordered_file_sha256` is the tuple
of those file digests in file-ordinal order. `build_sha256` is the digest of
`{build_schema_version:5, operation_task_id, manifest_sha256,
ordered_file_sha256, file_count, total_bytes}`. Including the operation task
makes task-bound builds unique while leaving actor, trace, generated IDs,
timestamps, and audit-event IDs out of content identity. The exact envelopes and
field order above are the only accepted derivations; all digests are lowercase
hexadecimal SHA-256.

The computed `file_id` is the stable content-bound identifier
`sha256({file_id_schema_version:1, snapshot_manifest_sha256, path_posix})`;
the service never accepts a caller-supplied file ID. `symbol_id` is already
bound to the snapshot manifest, parser runtime, path, qualified name, kind, and
span. `edge_id` is
`sha256({edge_id_schema_version:1, snapshot_manifest_sha256, kind,
source_node, destination_node, source_file_id, span, certainty})`, and
`omission_id` is
`sha256({omission_id_schema_version:1, snapshot_manifest_sha256, file_id,
omission_ordinal, reason, span, target_sha256})`, where `span` is either the four-integer span
tuple or JSON `null` for the exact no-span `unsupported_syntax` case defined
below; neither includes the generated `graph_build_id`.
All three IDs are lowercase hexadecimal SHA-256 and are identical for
byte-identical fresh graph builds.

## V3.0 bounded code index

The accepted V3.0 implementation provides explicit, storage-owned operations:

- `create_code_snapshot(CodeSnapshotCreateRequest)` accepts one validated
  snapshot and creates immutable file/build facts;
- `list_code_snapshots(CodeSnapshotListRequest)` uses deterministic bounded
  keyset pagination bound to the operation task and workspace-root digest;
- `get_code_snapshot(CodeSnapshotLookupRequest)` reads one exact build without
  latest substitution; and
- `list_code_files(CodeFileListRequest)` returns bounded file metadata only.

Every V3.0 write is task-scoped. `operation_task_id`, `project_id`, actor,
trace ID, and the task's exact normalized workspace-root digest are mandatory.
The task must exist, be nonterminal, and match the snapshot workspace digest;
there is no project-only build and no null task ID. Each successful build
appends one `code.snapshot_built` HarnessEvent whose task ID, actor, trace ID,
build ID, manifest digest, and counts are cross-validated against the immutable
build row. The event ID is generated before the insert, so the build row can
store an immutable `audit_event_id` foreign key; event and build inserts are
one atomic transaction.

The exact V3.0 contracts are frozen here. `CodeSourceSnapshot` has
`project_id`, `operation_task_id`, `workspace_root_sha256`,
`capture_provenance`, `parser_profile_id`, an ordered tuple of
`CodeSourceFile`, and `snapshot_sha256`. `CodeSourceFile` has `path_posix`,
`byte_length`, `content_sha256`, `language`, `source_provenance`, and
transaction-only `source_bytes`. `CodeSnapshotCreateRequest` has
`snapshot`, `actor`, and `trace_id`; `CodeSnapshotCreateResult` has `build` and
`created` (the latter is `true` only when rows and one audit event were newly
committed). `CodeSnapshotBuild` has `build_id`, `project_id`,
`operation_task_id`, `workspace_root_sha256`, `capture_provenance`,
`parser_profile_id`, `manifest_sha256`, `file_count`, `total_bytes`,
`created_at`, `audit_event_id`, `actor`, `trace_id`,
`audit_payload_json`, `audit_payload_sha256`, and `build_sha256`. `CodeFileFact` has
`snapshot_build_id`, `file_ordinal`, `file_id`, `path_posix`, `language`,
`source_provenance_sha256`, `byte_length`, `content_sha256`, `file_sha256`, and
`parser_status` (always `snapshot_only` in V3.0); it has no symbols or raw
source.

`CodeSnapshotListRequest` has `(operation_task_id, project_id,
workspace_root_sha256, page_size, cursor)` and its result has
`items: tuple[CodeSnapshotBuild, ...]`, `next_cursor: str | None`,
`returned_count`, and `result_sha256`. `CodeSnapshotLookupRequest` has
`(operation_task_id, snapshot_build_id, expected_build_sha256)` and returns one
`CodeSnapshotBuild`. `CodeFileListRequest` has
`(operation_task_id, snapshot_build_id, expected_build_sha256, page_size,
cursor)` and its result has `items: tuple[CodeFileFact, ...]`, `next_cursor`,
`returned_count`, and `result_sha256`.

Snapshot pages sort by `(created_at ASC, build_id ASC)`; file pages sort by
`(file_ordinal ASC, file_id ASC)`. Every cursor is a base64url-without-padding
encoding of compact sorted-key JSON. A snapshot cursor contains exactly
`{kind:"snapshot", operation_task_id, project_id, workspace_root_sha256,
after_created_at, after_build_id, anchor_build_sha256}`. A file cursor contains
exactly `{kind:"file", operation_task_id, snapshot_build_id,
anchor_file_sha256, after_file_ordinal, after_file_id}`. The anchor is the
persisted `file_sha256` of the file row at the `after_*` key; missing or changed anchors,
wrong scope/kind, malformed JSON, or noncanonical encoding return finite
`CURSOR_ANCHOR_MISMATCH` or `CURSOR_SCOPE_MISMATCH` in that order. Page sizes
are integers in `1..MAX_PAGE_SIZE`; list results never exceed
`MAX_LOOKUP_ITEMS` or `MAX_LOOKUP_BYTES`.

An identical create request is deterministic and idempotent. The service first
computes `build_sha256`, then, inside the write transaction, looks up that
unique digest. If the complete immutable build/file/audit linkage matches, it
returns the original build with `created=false`, appends no event, and does not
change `created_at`. A digest collision with any mismatched field is the finite
`BUILD_IDENTITY_MISMATCH` integrity failure. Different operation tasks have
different build digests by construction; changed source, profile, provenance,
or scope therefore creates a distinct build rather than silently reusing one.

V3.0 adds only `0005_code_snapshots.sql`, changing the database schema version
from 4 to 5. Its exact immutable object inventory is three tables:
`code_snapshot_builds`, `code_snapshot_files`, and
`code_snapshot_audit_links`, plus named scope/order indexes and UPDATE/DELETE
reject triggers. The build table columns are
`build_id TEXT PRIMARY KEY`, `project_id TEXT NOT NULL`, `operation_task_id
TEXT NOT NULL REFERENCES tasks(task_id)`, `workspace_root_sha256 TEXT NOT
NULL`, `capture_provenance TEXT NOT NULL`, `parser_profile_id TEXT NOT NULL`,
`manifest_sha256 TEXT NOT NULL`, `file_count INTEGER NOT NULL`, `total_bytes
INTEGER NOT NULL`, `build_sha256 TEXT UNIQUE NOT NULL`, `created_at TEXT NOT
NULL`, `audit_event_id TEXT UNIQUE NOT NULL REFERENCES
harness_events(event_id)`, `actor TEXT NOT NULL`, `trace_id TEXT NOT NULL`, and
`audit_payload_json TEXT NOT NULL`, `audit_payload_sha256 TEXT NOT NULL`, with
the existing 65,536-byte/no-NUL payload bound and exact lowercase-digest,
count, scope, and nonterminal-task checks. File columns are `(build_id,
file_ordinal, file_id,
path_posix, language, source_provenance_sha256, byte_length, content_sha256,
file_sha256, parser_status)` with primary key `(build_id, file_ordinal)`,
unique `(build_id, file_id)`, unique `(build_id, path_posix)`, and a build
foreign key. `parser_status` is `TEXT NOT NULL CHECK(parser_status =
'snapshot_only')`. The audit-link columns are `(build_id PRIMARY KEY, event_id
UNIQUE, task_id NOT NULL, build_sha256 NOT NULL, actor NOT NULL, trace_id NOT
NULL, audit_payload_json NOT NULL, audit_payload_sha256 NOT NULL)` with foreign
keys to the exact build, event, and task. All child rows have exact foreign
keys and contiguous ordinals.

The exact V3.0 index names and keys are
`idx_code_snapshot_builds_scope_order(operation_task_id, project_id,
workspace_root_sha256, created_at, build_id)`,
`idx_code_snapshot_files_build_order(build_id, file_ordinal, file_id)`, and
`idx_code_snapshot_files_build_path(build_id, path_posix)`, plus the unique
indexes `ux_code_snapshot_builds_build_digest(build_sha256)`,
`ux_code_snapshot_builds_audit_event(audit_event_id)`,
`ux_code_snapshot_files_build_file_id(build_id, file_id)`,
`ux_code_snapshot_files_build_path(build_id, path_posix)`, and
`ux_code_snapshot_audit_links_event_id(event_id)`. The exact triggers
are `trg_code_snapshot_builds_no_update`,
`trg_code_snapshot_builds_no_delete`, `trg_code_snapshot_files_no_update`,
`trg_code_snapshot_files_no_delete`, `trg_code_snapshot_audit_links_no_update`,
`trg_code_snapshot_audit_links_no_delete`,
`trg_code_snapshot_builds_task_guard`, and
`trg_code_snapshot_audit_links_exact_guard`. The first six abort every UPDATE or
DELETE. `trg_code_snapshot_builds_task_guard` requires an existing nonterminal
task, an existing `code.snapshot_built` event with the same task, actor/trace
and payload digest, exact schema-1 payload fields/bytes, and a parent event ID
equal to the task's latest pre-insert event; the event ID is equal to
`NEW.audit_event_id`. `trg_code_snapshot_audit_links_exact_guard` also compares
the link actor, trace, and payload digest to both the event payload and build
row, and requires the link task, event, build ID, and build digest to match both
parent rows. The write protocol is
therefore fixed: generate the event ID, insert the task-linked event first,
insert build and child rows, insert the audit link, run FK/count/digest checks,
and commit once inside `BEGIN IMMEDIATE`; any mismatch aborts the transaction.
Readiness compares the full DDL/index/trigger inventory, migration checksum,
reachability, aggregate counts/digests, and cross-task audit linkage. A failed
upgrade leaves schema 4 and migrations 0001-0004 byte-identical.

V3.0 validates the complete snapshot and computes all manifest/file digests in
memory before `BEGIN IMMEDIATE`. The bounded write sequence then re-reads the
task, inserts the event/build/children, performs a bounded precommit aggregate
and foreign-key check, and commits once. Any failure rolls back every row and
event. `get_code_snapshot` and `list_code_files` cap pages at
`MAX_PAGE_SIZE`, `MAX_LOOKUP_ITEMS`, and `MAX_LOOKUP_BYTES`; no raw source is
returned or persisted.

The canonical V3.0 digest procedure uses the existing compact sorted-key JSON
rules (`ensure_ascii=False`, `allow_nan=False`, `separators=(',', ':')`). The
snapshot/manifest digest covers the exact envelope defined above, including
normalized provenance digests. A file digest covers its path, language,
profile, length, content digest, and source-provenance digest. The build digest
uses the exact task-bound envelope defined above. Generated UUIDs, timestamps,
actor/trace values, and audit-event IDs are excluded from content digests.

### Task-linked audit payloads

Both V3 write events use one exact canonical payload envelope. The bytes are
compact sorted-key JSON encoded as UTF-8, and
`audit_payload_sha256 = sha256(payload_bytes)`; the digest is never computed
over a payload containing itself. For `code.snapshot_built`, the payload fields
are exactly `{schema_version:1, event_kind:"code.snapshot_built", task_id,
parent_event_id, actor, trace_id, project_id, build_id, manifest_sha256,
file_count, total_bytes, build_sha256}`. For `code.graph_built`, the fields are
exactly `{schema_version:1, event_kind:"code.graph_built", task_id,
parent_event_id, actor, trace_id, snapshot_build_id, graph_build_id,
parser_profile_id, parser_runtime_id, parser_status, symbol_count, edge_count,
omission_count, symbol_sha256, edge_sha256, omission_sha256, graph_sha256}`.
All IDs, digests, actor, and trace values use the existing bounded HarnessEvent
validators. `parent_event_id` is the task's latest event ID immediately before
the code event, or JSON `null` when the task has no prior event; the event and
all V3 rows are inserted under the same write lock.

The corresponding `harness_events` row is also frozen: `event_type` is exactly
the payload `event_kind`, `schema_version` is exactly integer `1`,
`task_id` is the payload task ID, `actor`, `trace_id`, and `parent_event_id`
equal the payload fields, and `occurred_at` is byte-equal to the build's
`created_at`. `payload_json` is byte-equal to the canonical payload bytes above.
Before migrations or writes, the storage connection registers the deterministic
standard-library SQLite scalar `harness_sha256_utf8(TEXT)`, which returns the
lowercase SHA-256 of the argument's UTF-8 bytes and has no side effects. The
registration is mandatory; readiness fails closed if the function is absent or
non-deterministic.

The persisted V3 build/audit rows store `actor`, `trace_id`, and
`audit_payload_json` and `audit_payload_sha256` alongside their event IDs. The
service computes the exact canonical text and digest before the write. The
named task/audit triggers compare the persisted payload text byte-for-byte with
`harness_events.payload_json`, compare
`harness_sha256_utf8(audit_payload_json)` with
`audit_payload_sha256`, and compare event kind, schema version, task, parent,
actor, trace, scope, IDs, counts, child digests, and `occurred_at` against the
build row. Precommit and reopen readiness repeat the same comparisons in the
application layer. A mismatch is `GRAPH_CORRUPTION` (or the V3.0 equivalent
`BUILD_IDENTITY_MISMATCH`) and never yields a partially trusted result. This
makes actor/trace parity verifiable without trusting an unpersisted request
object.

## V3.1 symbols and relationships

V3.1 consumes an exact V3.0 snapshot build ID plus the same caller-supplied
snapshot bytes. It first verifies task scope, snapshot manifest/file digests,
parser profile, exact parser runtime, and byte/count bounds in memory. It then
exposes
`build_code_graph(CodeGraphBuildRequest)`, `list_code_symbols(CodeSymbolListRequest)`,
`list_code_edges(CodeEdgeListRequest)`, `list_code_omissions(CodeOmissionListRequest)`,
and `get_code_graph(CodeGraphLookupRequest)`.
Every request/result contains the exact snapshot build ID plus exact graph build
ID/digest; there is no latest substitution. Symbol and edge pages are bounded by
`MAX_PAGE_SIZE`, `MAX_LOOKUP_ITEMS`, and `MAX_LOOKUP_BYTES`.
`CodeGraphBuildRequest` has `snapshot_build_id`, the validated snapshot bytes,
`operation_task_id`, `actor`, and `trace_id`. `CodeGraphBuild` has
`graph_build_id`, `snapshot_build_id`, `operation_task_id`, `parser_profile_id`,
`parser_runtime_id`, `parser_status`, `symbol_count`, `edge_count`,
`omission_count`, `symbol_sha256`, `edge_sha256`, `omission_sha256`,
`graph_sha256`, `created_at`, `audit_event_id`, `actor`, `trace_id`, and
`audit_payload_json`, `audit_payload_sha256`.

`CodeSymbolListRequest` has `(operation_task_id, snapshot_build_id,
graph_build_id, expected_graph_sha256, page_size, cursor)` and returns
`items: tuple[CodeSymbol, ...]`, `next_cursor`, `returned_count`, and
`result_sha256`. `CodeEdgeListRequest` has the same fields and returns the
corresponding `CodeEdge` tuple/result fields. `CodeOmissionListRequest` has the
same fields and returns `items: tuple[CodeGraphOmission, ...]`, `next_cursor`,
`returned_count`, and `result_sha256`. `CodeGraphLookupRequest` has
`(operation_task_id, snapshot_build_id, graph_build_id,
expected_graph_sha256)` and returns one `CodeGraphBuild` with no child rows.
Symbol pages sort by `(file_id, start_line, start_col_utf8, end_line,
end_col_utf8, kind, qualified_name, symbol_id)`; edge pages sort by
`(source_file_id, start_line, start_col_utf8, end_line, end_col_utf8, kind,
source_node_kind, source_node_id, destination_node_kind, destination_node_id,
edge_id)`; omission pages sort by
`(file_id, span_present, start_line_or_zero, start_col_or_zero,
end_line_or_zero, end_col_or_zero, reason, target_present,
target_sha256_or_empty, omission_ordinal, omission_id)` with null-first
presence flags. Symbol
and edge cursors are exact base64url
encodings of sorted-key JSON. The exact symbol cursor fields are
`{kind:"symbol", operation_task_id, snapshot_build_id, graph_build_id,
graph_sha256, after_file_id, after_start_line, after_start_col_utf8,
after_end_line, after_end_col_utf8, after_kind, after_qualified_name,
after_symbol_id, anchor_symbol_sha256}`. The exact edge cursor fields are
`{kind:"edge", operation_task_id, snapshot_build_id, graph_build_id,
graph_sha256, after_source_file_id, after_start_line, after_start_col_utf8,
after_end_line, after_end_col_utf8, after_kind, after_source_node_kind,
after_source_node_id, after_destination_node_kind, after_destination_node_id,
after_edge_id, anchor_edge_sha256}`. The exact omission cursor fields are
`{kind:"omission", operation_task_id, snapshot_build_id, graph_build_id,
graph_sha256, after_file_id, after_span_present, after_start_line,
after_start_col_utf8, after_end_line, after_end_col_utf8, after_reason,
after_target_present, after_target_sha256, after_omission_ordinal,
after_omission_id,
anchor_omission_sha256}`. For a null span, all four `after_*` coordinates are
JSON `null` and `after_span_present` is `false`; for a null target,
`after_target_present` is `false` and `after_target_sha256` is JSON `null`.
Each anchor is the corresponding
persisted child-row digest at the complete `after_*` key. Scope, kind, malformed
encoding, missing anchor, or changed anchor returns `CURSOR_SCOPE_MISMATCH` or
`CURSOR_ANCHOR_MISMATCH`; no offset cursor is accepted.

`file_path` and `source_file_path` are display fields only. The exact
continuation predicate, named SQL indexes, cursor `after_*` fields, public
tuple order, and anchor lookup all use the same file-ID-first sort tuples above;
no implementation may substitute path order or a different ID order. For
omission pages specifically, continuation compares
`(file_id, span_present, start_line_or_zero, start_col_or_zero,
end_line_or_zero, end_col_or_zero, reason, target_present,
target_sha256_or_empty, omission_ordinal, omission_id)` lexicographically, with null-first
presence flags exactly matching the expression index and the cursor fields;
the anchor lookup uses that same complete tuple rather than an offset or a
database-default NULL comparison.

There is at most one graph build per immutable snapshot build. If the supplied
snapshot bytes, profile, and runtime exactly match the existing build, the
operation returns a `CodeGraphBuildResult` with `(graph, created=false)` and
appends no event or timestamp. If bytes differ, it returns `DIGEST_MISMATCH`;
if the profile identifier differs, it returns
`PARSER_PROFILE_UNSUPPORTED`; if the runtime differs, it returns
`PARSER_RUNTIME_MISMATCH`. Every changed-input branch returns before mutation.

The exact symbol contract is `CodeSymbol(symbol_id, graph_build_id, file_id,
kind, qualified_name, parent_symbol_id, start_line, start_col_utf8,
end_line, end_col_utf8, symbol_sha256)`. The finite symbol kinds are `module`,
`class`, `function`, `async_function`, `method`, `async_method`,
`import_binding`, `assignment_binding`, and `parameter`. Qualified names are
lexical AST names joined by `.`, and the parent is the nearest containing
symbol or null for a module. `symbol_id` is SHA-256 over canonical
`{snapshot_manifest_sha256, parser_runtime_id, file_id, file_path,
qualified_name, kind, start/end span}`; it never uses a generated UUID. Symbols
sort by
`(file_id, start_line, start_col_utf8, end_line, end_col_utf8, kind,
qualified_name, symbol_id)`.

AST normalization is closed: one `module` symbol covers each file using the
synthetic module span above and qualified name `<module>`; the file node
contains that module symbol, and the module symbol is the parent of every
top-level symbol. `class`, `function`, and `async_function` symbols cover
`ClassDef`, `FunctionDef`, and
`AsyncFunctionDef`. Exactly one symbol is emitted per definition: a
`FunctionDef` whose nearest enclosing definition scope is a class is a
`method`, and an `AsyncFunctionDef` in that scope is an `async_method`; no
second function symbol is emitted. Definitions nested under control-flow
nodes retain the nearest lexical definition scope. Each `ast.arg` becomes a
`parameter`; each `ast.alias` becomes an `import_binding`; and only simple
`ast.Name` assignment targets become `assignment_binding`. Function/class
definition names, parameters, imports, and simple assignments form the only
lexical binding table. Qualified names are formed from the lexical parent
stack, with no inferred types, decorators, constant evaluation, or runtime
imports. Every non-module emitted symbol has its source node's exact frozen
span; a non-module node without a representable span is an
`unsupported_syntax` omission.

The exact omission-inspection stream is frozen. For each file, traverse the
parsed `Module` in depth-first pre-order; child order is exactly
`ast.iter_child_nodes(node)` and file order is the canonical file ordinal. At
each node, inspect modeled positions in this fixed role order: `symbol`
(`ClassDef`, `FunctionDef`, `AsyncFunctionDef`, `ast.arg`, `ast.alias`, and
simple `ast.Name` assignment targets), `import` (each `Import`/`ImportFrom`
alias in source order), `inheritance` (each class-base expression), `reference`
(each `ast.Name` load), and `call_target` (each `Call` target expression,
including `Attribute`, `Subscript`, and other non-bare targets). A modeled
position that emits an omission receives the next zero-based
`omission_ordinal` within that file; successful positions emit no row, and
non-modeled AST nodes are never inspected. Ordinals are bounded, contiguous,
and are not deduplicated, so repeated no-span nodes remain distinct. The
stream is the only source of `unsupported_syntax` omissions, and that reason
always has `target_sha256 = null`; other reasons use the normalized-target rule
below. This stream and ordinal are part of the persisted identity, row digest,
count, and result ordering.

The closed graph node model is `NodeRef(node_kind, node_id)` where
`node_kind` is exactly `file` or `symbol`. The exact edge contract is
`CodeEdge(edge_id, graph_build_id, kind, source_node, destination_node,
source_file_id, start_line, start_col_utf8, end_line, end_col_utf8,
certainty, edge_sha256)`. The finite edge kinds and endpoint rules are:
`certainty` is exactly `syntactic`; no heuristic confidence value is persisted.

- `contains`: file or symbol to a directly nested symbol;
- `imports`: the file node containing an import statement to an exact file node
  selected by the canonical dotted-name rule (`foo.bar` maps to `foo/bar.py`
  or `foo/bar/__init__.py`; exactly one candidate is required; relative
  imports, namespace packages, and both-candidate matches are omissions). An
  import-binding symbol is never the source of an `imports` edge;
- `defines`: file or lexical symbol to the binding symbol it creates;
- `references`: a symbol to one unambiguous lexical binding symbol; and
- `inherits`: a class symbol to one exact class-kind base symbol in the same
  snapshot, resolved by the same lexical table; zero or multiple class
  candidates produce the corresponding unresolved/ambiguous omission.

Every edge kind has one exact relation span: `contains` and `defines` use the
destination symbol/binding span; `imports` uses the complete `Import` or
`ImportFrom` statement span; `references` uses the loaded `Name` span; and
`inherits` uses the base-expression `Name` span. The edge's `source_file_id` is
the file containing that span, and this span is the one included in `edge_id`,
`edge_sha256`, cursor order, and context relationship facts.

No filesystem or module search is performed. A `Name` load resolves against
the nearest lexical scope's binding table; exactly one candidate emits a
`references` edge, zero candidates emit `unresolved_reference`, and multiple
candidates emit `ambiguous_reference`. The omission contract is
`CodeGraphOmission(omission_id, graph_build_id, file_id, omission_ordinal,
reason, start_line, start_col_utf8, end_line, end_col_utf8, target_sha256,
omission_sha256)` with finite reasons
`unresolved_import`, `ambiguous_import`, `unresolved_reference`,
`ambiguous_reference`, `dynamic_reference`, `reflection`,
`generated_construct`, and `unsupported_syntax`. `omission_ordinal` is the
zero-based contiguous ordinal from the exact per-file inspection stream above;
the pair `(file_id, omission_ordinal)` is unique within a graph. The four span
columns are
nullable as one unit: every reason except `unsupported_syntax` requires a
non-null, valid, end-exclusive span; `unsupported_syntax` uses all four JSON
`null` values exactly when the inspected AST node has no representable span.
No sentinel coordinate is accepted for this case. `target_sha256` is SHA-256 of
the compact canonical JSON `{target_kind, normalized_target}` or JSON `null`
when no target exists; `unsupported_syntax` always uses JSON `null` regardless
of inspected-node metadata. `omission_sha256` hashes the complete omission
envelope including the ordinal, nullable span, and target value.
`normalized_target` is NFC UTF-8
without NUL: dotted import targets keep their source case and are prefixed with
the relative-import level, identifiers keep Python case, and dynamic targets
use the AST node-kind token rather than source text. It stores no raw source or
target text. The canonical omission sort key is
`(file_id, span_present, start_line_or_zero, start_col_or_zero,
end_line_or_zero, end_col_or_zero, reason, target_present,
target_sha256_or_empty, omission_ordinal, omission_id)`, where `span_present` is exactly
`(start_line IS NOT NULL)` and `target_present` is
exactly `(target_sha256 IS NOT NULL)`; both are `0` for null and `1` for
non-null, null sorts first, and
the `_or_zero`/`_or_empty` values are used only for the null branch. The
ordinal is compared immediately before `omission_id`. The same
key is used by the public result, SQL index, cursor continuation, and anchor
lookup; its ordered digest is included in the graph digest.

An omission is emitted only for these exact syntactic cases: an import with a
relative level, zero or multiple dotted-path file candidates, or a namespace
package is `unresolved_import`/`ambiguous_import`; an unresolved or multiply
bound `Name` load is `unresolved_reference`/`ambiguous_reference`; an
`Attribute`, `Subscript`, or non-bare-name call target in a relation position is
`dynamic_reference`; a bare-name call to `getattr`, `setattr`, `globals`,
`locals`, `eval`, `exec`, or `__import__` is `reflection`; a bare-name call to
`type`, `namedtuple`, or `make_dataclass` is `generated_construct` (reflection
takes precedence when both match); and an inspected node with no representable
span is `unsupported_syntax`. Other non-modeled AST nodes are ignored and do
not create an inferred edge or omission.

The same content-bound derivations apply to the persisted graph rows:
`edge_id` is SHA-256 of canonical
`{edge_id_schema_version:1, snapshot_manifest_sha256, kind, source_node,
destination_node, source_file_id, span, certainty}`, and `omission_id` is
SHA-256 of canonical
`{omission_id_schema_version:1, snapshot_manifest_sha256, file_id,
omission_ordinal, reason, span, target_sha256}`, where `span` is either the four-integer tuple or JSON
`null` under the `unsupported_syntax` rule above. Neither derivation includes
`graph_build_id`; IDs remain
stable across equivalent fresh graph builds and cannot collide across snapshot
manifests.

V3.1 adds only `0006_code_graph.sql`, changing schema 5 to schema 6. Its exact
immutable object inventory is `code_graph_builds`, `code_graph_symbols`,
`code_graph_edges`, and `code_graph_omissions`, with named scope/order indexes,
UPDATE/DELETE reject triggers, and endpoint/readiness triggers that validate
the polymorphic file/symbol node union. `code_graph_builds` columns are
`graph_build_id TEXT PRIMARY KEY`, `snapshot_build_id TEXT UNIQUE NOT NULL
REFERENCES code_snapshot_builds(build_id)`, `operation_task_id TEXT NOT NULL
REFERENCES tasks(task_id)`, `parser_profile_id TEXT NOT NULL`,
`parser_runtime_id TEXT NOT NULL CHECK(parser_runtime_id = 'cpython-3.11.15')`,
`parser_status TEXT NOT NULL CHECK(parser_status = 'parsed')`,
`symbol_count INTEGER NOT NULL`, `edge_count INTEGER NOT NULL`,
`omission_count INTEGER NOT NULL`, `symbol_sha256 TEXT NOT NULL`,
`edge_sha256 TEXT NOT NULL`, `omission_sha256 TEXT NOT NULL`,
`graph_sha256 TEXT UNIQUE NOT NULL`, `created_at TEXT NOT NULL`, and
`audit_event_id TEXT UNIQUE NOT NULL REFERENCES harness_events(event_id)`,
`actor TEXT NOT NULL`, `trace_id TEXT NOT NULL`, and
`audit_payload_json TEXT NOT NULL`, `audit_payload_sha256 TEXT NOT NULL` with
the existing 65,536-byte/no-NUL payload bound.
Symbol columns are `(graph_build_id, symbol_id, file_id, kind,
qualified_name, parent_symbol_id, start_line, start_col_utf8, end_line,
end_col_utf8, symbol_sha256)` with exact graph/file foreign keys and primary
key `(graph_build_id, symbol_id)`. Edge columns are `(graph_build_id, edge_id,
kind, source_node_kind, source_node_id, destination_node_kind,
destination_node_id, source_file_id, start_line, start_col_utf8, end_line,
end_col_utf8, certainty, edge_sha256)` with primary key `(graph_build_id,
edge_id)`; endpoint triggers validate both node kinds against the same graph.
Omission columns are `(graph_build_id, omission_id, file_id,
omission_ordinal, reason, start_line, start_col_utf8, end_line,
end_col_utf8, target_sha256, omission_sha256)` with primary key
`(graph_build_id, omission_id)` and unique key
`(graph_build_id, file_id, omission_ordinal)`. The four
span columns are nullable only for `unsupported_syntax`, where all four are
`NULL`; every other reason requires all four non-null and valid. Foreign
keys and triggers reject dangling, wrong-build, duplicate, reversed-span,
cross-task, and nonterminal-task rows.

The exact V3.1 index names and keys are
`idx_code_graph_builds_scope_order(operation_task_id, snapshot_build_id,
created_at, graph_build_id)`,
`idx_code_graph_symbols_graph_order(graph_build_id, file_id, start_line,
start_col_utf8, end_line, end_col_utf8, kind, qualified_name, symbol_id)`,
`idx_code_graph_edges_graph_order(graph_build_id, source_file_id, start_line,
start_col_utf8, end_line, end_col_utf8, kind, source_node_kind,
source_node_id, destination_node_kind, destination_node_id, edge_id)`, and
`idx_code_graph_omissions_graph_order(graph_build_id, file_id,
(start_line IS NOT NULL), COALESCE(start_line,0), COALESCE(start_col_utf8,0),
COALESCE(end_line,0), COALESCE(end_col_utf8,0), reason,
(target_sha256 IS NOT NULL), COALESCE(target_sha256,''), omission_ordinal,
omission_id)`.
The expression keys implement the same null-first `span_sort_key` and
`target_sort_key` used by public tuples, cursors, continuation predicates, and
anchor lookup; no implementation may use an implicit engine-specific NULL
ordering.
The unique indexes are `ux_code_graph_builds_snapshot(snapshot_build_id)`,
`ux_code_graph_builds_digest(graph_sha256)`,
`ux_code_graph_builds_audit_event(audit_event_id)`,
`ux_code_graph_symbols_id(graph_build_id, symbol_id)`,
`ux_code_graph_edges_id(graph_build_id, edge_id)`, and
`ux_code_graph_omissions_id(graph_build_id, omission_id)`, plus
`ux_code_graph_omissions_ordinal(graph_build_id, file_id, omission_ordinal)`.
The exact triggers are `trg_code_graph_builds_no_update`,
`trg_code_graph_builds_no_delete`, `trg_code_graph_symbols_no_update`,
`trg_code_graph_symbols_no_delete`, `trg_code_graph_edges_no_update`,
`trg_code_graph_edges_no_delete`, `trg_code_graph_omissions_no_update`,
`trg_code_graph_omissions_no_delete`, `trg_code_graph_builds_task_guard`,
`trg_code_graph_endpoint_guard`, `trg_code_graph_child_guard`, and
`trg_code_graph_omission_guard`. The accepted V3.1 implementation uses twelve
triggers because SQLite binds each trigger to one target table: the planned
child-guard responsibility is split minimally between symbol inserts and
omission inserts without changing the accepted behavior or capability scope.
`trg_code_graph_builds_task_guard` requires the exact nonterminal task,
snapshot task, parser profile/runtime, schema-1 payload bytes, parent-event
rule, actor/trace/payload digest parity, and task-linked `code.graph_built`
event before a build row is inserted; it invokes `harness_sha256_utf8` over the
persisted payload text and compares it byte-for-byte with the event row.
`trg_code_graph_endpoint_guard` validates every
file/symbol endpoint against the same graph and its exact source file. Symbol
and omission spans are validated by their table-level `CHECK` constraints;
`trg_code_graph_child_guard` validates symbol graph/file reachability, total and
per-file counts, and module/parent/qualified-name relationships;
`trg_code_graph_omission_guard` validates omission graph/file reachability,
total counts, and per-file ordinals. Initialization verifies
every DDL/index/trigger definition and every aggregate digest before the schema
is reported ready.

AST extraction is deterministic: parse occurs before `BEGIN IMMEDIATE`; the
bounded transaction revalidates the task and exact V3.0 build, appends one
task-linked `code.graph_built` event with the exact schema-1 payload, parent,
actor/trace, build/graph digests, and counts, then inserts all graph rows and
runs bounded count/digest/FK/payload precommit checks. Any failure rolls back
the event and all graph rows. The graph build is accepted
only when `symbol_count <= MAX_SYMBOLS_PER_BUILD`,
`edge_count <= MAX_EDGES_PER_BUILD`, and
`omission_count <= MAX_GRAPH_OMISSIONS_PER_BUILD`.

The symbol, edge, and omission digests are SHA-256 over complete ordered
canonical row projections that omit `graph_build_id`, `created_at`, audit-event
IDs, and any other generated value; their stable IDs and snapshot manifest are
the content identity. The graph digest covers the exact V3.0 build digest,
snapshot manifest, parser profile, parser runtime ID, `parser_status`, all
three ordered child digests, counts, and schema identifier. It also omits the
generated `graph_build_id`, timestamp, audit-event ID, actor, and trace. Reopen,
restart, and exact lookup recompute and compare these values; drift or a
runtime/profile mismatch fails closed. Two fresh graph rows have identical
child and graph digests only when their complete V3.0 build identity is the
same: the task-bound `build_sha256`, snapshot manifest/provenance, parser
profile/runtime, parser status, and canonical child rows must all match. Equal
raw snapshot bytes under different operation tasks or changed provenance are
not an idempotence claim because the V3.0 build digest is intentionally
task-bound. Generated lookup UUIDs may differ only when that full content/build
identity remains identical.

Concretely, each child row's `symbol_sha256`, `edge_sha256`, or
`omission_sha256` hashes its complete tagged row projection with the graph
foreign key omitted and its stable content-bound ID included. The corresponding
`code_graph_builds.symbol_sha256`, `edge_sha256`, and `omission_sha256` fields
hash the ordered tuples of those row digests; they are not hashes of the raw
SQLite rows. This projection rule is used by list results, cursors, readiness,
and `graph_sha256` alike.

## V3.2 bounded impact analysis

`analyze_code_impact(ImpactAnalysisRequest)` accepts exactly
`(operation_task_id, graph_build_id, graph_sha256, roots, direction, edge_kinds,
max_depth, max_nodes, max_edges)`. It requires one to `MAX_IMPACT_ROOTS` exact
`NodeRef` roots, direction (`forward` or `reverse`), a sorted nonempty
edge-kind allowlist, and explicit depth/node/edge limits. Roots are
canonicalized by `(node_kind, node_id)` and duplicates are rejected. A root
must belong to the exact graph build; a file root is a real graph node, not an
implicit symbol expansion. `contains` and `defines` edges provide the only
file-to-symbol expansion in either direction, and `imports` reaches a file
node. The operation returns an immutable `ImpactResult` with exact fields:

`ImpactResult(operation_task_id, graph_build_id, graph_sha256, roots, direction,
edge_kinds, max_depth, max_nodes, max_edges, visited_nodes, traversed_edges,
omissions, candidate_count, result_sha256)`.

`ImpactCandidate` is `(candidate_kind, candidate_id, depth)` where
`candidate_kind` is `node` or `edge`, `candidate_id` is respectively a
canonical `NodeRef` or edge ID, and depth is the candidate's BFS depth. Root
depth is 0; both an admitted edge candidate and its destination node candidate
have depth `source_depth + 1` (the neighbor depth), never the source depth. An
edge whose candidate depth exceeds `max_depth` is rejected as `depth_limit`
before a node candidate is created. The
persisted graph edge is wrapped for traversal as
`ImpactEdgeVisit(edge_id, traversal_from, traversal_to, source_depth)`, where
`traversal_from`/`traversal_to` are the actual walk orientation and
`source_depth` is the depth of `traversal_from`; `traversed_edges` is an ordered
tuple of these visits. Roots are validated inputs and are not counted as
candidates.

Forward traversal enumerates outgoing edges keyed by `source_node`; reverse
traversal enumerates incoming edges keyed by `destination_node`. In both
directions the adjacency order is `(edge_kind, edge_id, neighbor_node_kind,
neighbor_node_id)`. For every adjacency entry, the edge candidate is examined
first; only if it is admitted does its neighbor become a node candidate, and
only an admitted new node is queued for expansion. A node or edge rejected by a
depth, edge, or node limit is never expanded. Candidate keys are
`(candidate_kind, candidate_id)`, so a node reached by several edges is counted
once and an edge is never double-counted. `candidate_count` is the number of
distinct candidate keys examined, including rejected keys.

`visited_nodes` is ordered by `(depth, node_kind, node_id)` and
`traversed_edges` by `(source_depth, traversal_from, edge_kind, edge_id)`;
reverse visits retain the original edge ID but use the reversed traversal
endpoints. The bounded adjacency representation is scanned only for admitted
frontier nodes; rejected nodes are not expanded, even when later rows are
examined to produce exact omission counts.
`ImpactOmission` has `(reason, first_candidate, omitted_count,
omission_sha256)`, where `first_candidate` is the lexicographically smallest
rejected `ImpactCandidate` for that reason. There is at most one omission for
each reason. When one candidate meets more than one bound, the fixed precedence
is `depth_limit`, then `edge_limit`, then `node_limit`; it is assigned to the
first applicable reason and never counted under a later reason. The operation
processes every adjacency entry for each admitted frontier node in the
canonical frontier order. The counting surface is exactly those entries and
their admitted destination-node candidates; it does not scan adjacency for
rejected or unqueued nodes. Every `omitted_count` is exact on that bounded
surface and no work exceeds `MAX_EDGES_PER_BUILD` or
`MAX_GRAPH_OMISSIONS_PER_BUILD`. Omission
tuples are emitted in the fixed reason order `depth_limit`, `edge_limit`,
`node_limit`.

The operation never chooses a newer build, reads current files, changes tasks,
executes code, or emits a recommendation. Cross-project roots, missing
symbols, graph corruption, scope mismatch, graph-digest mismatch, and invalid
request limits map to finite domain failures. `MAX_IMPACT_DEPTH`,
`MAX_IMPACT_NODES`, and `MAX_IMPACT_EDGES` are hard request upper bounds. A
request above those maxima returns `IMPACT_LIMIT` before traversal; hitting a
valid bound returns a successful omission-bearing result. The frontier queue is
ordered by `(depth, node_kind, node_id)` and each direction-specific adjacency
list by `(edge_kind, edge_id, neighbor_node_kind, neighbor_node_id)`. Cycles are
handled by a canonical visited set and cannot cause unbounded work.
`max_depth` is an integer in `0..MAX_IMPACT_DEPTH`, and
`max_nodes`/`max_edges` are integers in `1..MAX_IMPACT_NODES`/
`1..MAX_IMPACT_EDGES`; `max_nodes` must be at least the number of roots. A
limit outside those ranges, or a node limit that cannot contain the mandatory
roots, returns `IMPACT_LIMIT` before traversal. A supplied `ImpactResult` is
accepted by V3.3 only when its graph build
ID, graph digest, task scope, roots, and limits exactly match the context
request; otherwise it returns `IMPACT_RESULT_MISMATCH`.

## V3.3 mechanical bounded code context

`build_code_context(CodeContextRequest)` accepts exactly
`(operation_task_id, graph_build_id, graph_sha256, roots, impact_result,
explicit_symbol_ids, max_items, max_bytes)`. Exactly one of `impact_result` and
`explicit_symbol_ids` is present. The roots are nonempty, ordered `NodeRef`
values and are always mandatory. An `impact_result` must pass the exact V3.2
graph/task/root/limit binding; an explicit symbol set is a sorted tuple of
symbol IDs that all belong to the graph. It selects only already-indexed symbol
facts, relationship facts, file spans, and digests using a deterministic prefix
algorithm. It emits a separate `CodeContextPacket` schema 1 with exact fields
`(packet_schema_version, graph_build_id, operation_task_id, graph_sha256, roots,
items, item_count, byte_count, candidate_count, omissions, packet_sha256)`.
`CodeContextItem` is a tagged immutable union. A node item has
`(item_kind, node_kind, node_id, file_path, start_line, start_col_utf8,
end_line, end_col_utf8, fact_json, fact_sha256)`, where `item_kind` is `root`,
`file_node`, or `symbol` and `node_kind` is `file` or `symbol`. A file-node
item has all four span fields JSON `null`; a symbol item has a non-null frozen
span. A relationship item has
`(item_kind:"relationship", edge_id, source_node, destination_node,
file_path, start_line, start_col_utf8, end_line, end_col_utf8, fact_json,
fact_sha256)`. The outer `source_node` and `destination_node` are always the
persisted edge orientation, including for reverse-impact input; they never
switch to traversal orientation. The fact JSON remains the sole place for the
separate `traversal_from`, `traversal_to`, and `direction` values. A file-span
item has
`(item_kind:"file_span", file_id, file_path, start_line, start_col_utf8,
end_line, end_col_utf8, fact_json, fact_sha256)` with a non-null span. Every
`fact_json` contains only bounded indexed metadata and never raw source.
`CodeContextCandidate` has `(candidate_kind, candidate_id, ordinal, fact_type,
node_kind, file_path, start_line, start_col_utf8, end_line, end_col_utf8,
fact_sha256)`. Both `candidate_kind` and `fact_type` are finite tagged values
and must be the same one of exactly `root`, `file_node`, `symbol`,
`relationship`, or `file_span`; `CodeContextOmission.first_candidate_kind`
uses that same finite set and records the omitted candidate's tag. Node
candidates use a canonical `NodeRef`; relationship candidates use `edge_id`;
file-span candidates use
`span_id = sha256({file_id, start_line, start_col_utf8, end_line,
end_col_utf8})`. `CodeContextOmission` has `(reason, first_candidate_kind,
first_candidate_id, first_candidate_ordinal, omitted_count, omission_sha256)`.
The packet requires a nonempty mandatory root prefix, exact counts, omission
ordering, and a digest recomputed from all wrapper/item/omission bytes.

The five `fact_type` payloads are frozen. `root` is
`{fact_schema_version:1, fact_type:"root", node_kind, node_id, file_id,
file_path, span}`; `file_node` is the same shape with `fact_type:"file_node"`;
`symbol` is `{fact_schema_version:1, fact_type:"symbol", symbol_id, file_id,
kind, qualified_name, parent_symbol_id, span, symbol_sha256}`;
`relationship` is `{fact_schema_version:1, fact_type:"relationship", edge_id,
kind, persisted_source_node, persisted_destination_node, traversal_from,
traversal_to, direction, source_file_id, span, certainty, edge_sha256}`; and
`file_span` is `{fact_schema_version:1, fact_type:"file_span", file_id,
file_path, span}`. `span` is `[start_line, start_col_utf8, end_line,
end_col_utf8]` for symbol, relationship, and file-span items; it is JSON `null`
only for a file-node root/non-root item. A symbol root has its symbol span. A
relationship always preserves persisted edge orientation in
`persisted_source_node`/`persisted_destination_node`; `traversal_from` and
`traversal_to` record the forward or reverse walk orientation, and explicit
symbol-set input uses `direction:"none"` with traversal equal to persisted
orientation. `node_kind` is file/symbol only for node items and JSON `null` for
relationship/file-span candidates. `file_path` is the source file's display
path and does not participate in ordering.

`fact_json` is the bounded compact sorted-key JSON text of exactly one payload
above, encoded as UTF-8 and capped at `MAX_LOOKUP_BYTES`; `fact_sha256` is
SHA-256 over those exact UTF-8 bytes.
The packet wrapper serializes the tagged item union and these text bytes in the
same canonical JSON form, with `packet_sha256` omitted while hashing. Thus item
typing, nullability, reverse-edge orientation, byte fitting, and final packet
bytes are all explicit.

`CodeContextPacket` is not a new `ContextPacket` schema. Existing V2 packet
factories, bytes, digests, and recovery manifest schema remain unchanged. V3
does not construct prompts, call a model, summarize code, embed code, or
automatically attach the result to a task. Raw source excerpts remain caller-
authorized and ephemeral; persisted V3 rows contain spans and digests only.

Candidate construction is closed. For an `ImpactResult`, root candidates are
the roots; every `visited_nodes` fact becomes a non-root node candidate typed
`file_node` or `symbol` by its `NodeRef`; relationship candidates are exactly
the `ImpactEdgeVisit` records; and file-span candidates are one fact for every
distinct non-null symbol/edge span referenced by those facts. A file root has
no span and therefore contributes only its node item. For an explicit symbol
set, symbol candidates are exactly the requested symbols, relationship
candidates are every edge whose source or destination is one of those symbols,
and file-span candidates are the distinct spans of those symbols and edges. No
other edge, file, or span is inferred.

Node deduplication uses the cross-category key `("node", node_kind, node_id)`;
the mandatory root candidate wins over a later visited-node candidate for the
same key, and a file node can never be mistaken for a symbol node. Relationship
deduplication uses `("edge", edge_id)`. File-span deduplication uses
`("span", file_id, start_line, start_col_utf8, end_line, end_col_utf8)`.
All remaining duplicates are removed before counting. The candidate order is
fixed as root nodes, non-root file/symbol facts, relationship facts, and
file-span facts. Roots use caller rank; non-root nodes use visited/symbol graph
order; relationships use traversal/graph edge order; file spans use file ID,
span, and span ID. The service materializes at most
`MAX_CONTEXT_CANDIDATES` deduplicated candidates and rejects a larger input with
`CONTEXT_LIMIT`. It then evaluates only canonical prefixes of that one ordered
list, stopping at the first item/byte bound and selecting the longest fitting
prefix. This is an O(candidate-count) bounded algorithm, not a combinatorial
subset search: canonical item bytes and wrapper-prefix byte sums are prepared
once, and each prefix is checked in O(1). The resulting tuple
`(included_root_count, included_file_node_count, included_symbol_count,
included_edge_count, included_span_count)` is therefore lexicographically
maximal among the allowed prefixes.

`max_items` and `max_bytes` must be integers in `1..MAX_CONTEXT_ITEMS` and
`1..MAX_CONTEXT_BYTES`. The complete canonical packet wrapper is counted. If
the mandatory root prefix exceeds either bound, the finite
`MANDATORY_ROOT_LIMIT` failure is returned and no packet is emitted. For every
optional candidate, the item limit is checked before the byte limit; if both
would fail, the omission is `item_limit`. Otherwise a valid bound hit creates
one `byte_limit` omission. Omission counts cover all remaining deduplicated
candidates, and omissions are ordered by `(reason, first_candidate_ordinal)` and
included in `packet_sha256`. No raw source bytes or semantic summary is needed
to reconstruct the packet.

## Contracts and failure behavior

Public V3 contracts are frozen, slot-based dataclasses/enums under the
narrow-waist contract module. The exact public concepts are
`CodeSourceSnapshot`, `CodeSourceFile`, `CodeSnapshotCreateResult`,
`CodeSnapshotBuild`, `CodeFileFact`, `CodeGraphBuildRequest`,
`CodeGraphBuildResult`, `CodeGraphBuild`, `CodeSymbol`, `NodeRef`, `CodeEdge`,
`CodeGraphOmission`, `ImpactCandidate`, `ImpactResult`, `ImpactOmission`,
`ImpactEdgeVisit`, `CodeContextCandidate`, `CodeContextItem`,
`CodeContextOmission`, and
`CodeContextPacket`, plus every request/result named in the V3.0/V3.1/V3.2/
V3.3 sections above. Collections are immutable tuples; no public `dict` or
unbounded text field is used.

Canonical serialization for every V3 contract is the existing compact sorted-
key JSON form encoded as UTF-8. Every digest is computed by serializing the
documented value with its digest field omitted, hashing those exact bytes with
SHA-256, inserting the lowercase digest, and applying the final byte limit.
Timestamps are RFC3339 UTC text generated by the storage boundary and are
excluded from content/build/graph/packet digests. Spans are one-based line,
zero-based UTF-8 byte-column, end-exclusive integers; invalid or inverted spans
are rejected. The only nullable graph span is the all-null
`unsupported_syntax` omission span defined above; it is not a coordinate
sentinel. Persisted `ParserStatus` is exactly `snapshot_only` for V3.0
files or `parsed` for a V3.1 graph. Parser failures are a separate finite
`ParserFailure` enum: `UNSUPPORTED_LANGUAGE`, `PARSER_PROFILE_UNSUPPORTED`,
`PARSER_RUNTIME_MISMATCH`, or `PARSE_FAILED`; failure rows are never persisted.

Failure precedence is explicit and finite: `INVALID_SCOPE`, `INVALID_PATH`,
`INVALID_SNAPSHOT`, `BOUND_EXCEEDED`, `UNSUPPORTED_LANGUAGE`,
`PARSER_PROFILE_UNSUPPORTED`, `PARSER_RUNTIME_MISMATCH`, `PARSE_FAILED`,
`DIGEST_MISMATCH`, `BUILD_IDENTITY_MISMATCH`, `BUILD_NOT_FOUND`,
`GRAPH_BUILD_NOT_FOUND`, `GRAPH_CORRUPTION`, `CURSOR_SCOPE_MISMATCH`,
`CURSOR_ANCHOR_MISMATCH`, `IMPACT_RESULT_MISMATCH`, `IMPACT_LIMIT`,
`CONTEXT_LIMIT`, and `MANDATORY_ROOT_LIMIT`. A valid impact/context bound hit
is an omission-bearing success, not a failure. `MANDATORY_ROOT_LIMIT` is used
only when the required root prefix cannot fit; it never degrades into an empty
packet. Each operation returns the first applicable failure in this order and
never mixes a later code into the same result. No exception text, path, source
bytes, caller credential, SQL text, or unbounded OS error may escape a bounded
public error.

## Security and persistence requirements

- SQLite foreign keys, busy timeout, WAL/DELETE fallback, explicit
  transactions, immutable migrations, and append-only event history remain
  mandatory.
- Source bytes are validated and, for Python files, parsed in memory before the
  write transaction; they are released before `BEGIN IMMEDIATE` and are not
  persisted by V3.0 or V3.1.
- Every write is bound to an existing nonterminal operation task, project,
  exact task workspace-root digest, actor, trace ID, and source/graph build
  digest. No project-only audit or build path exists.
- Snapshot validation and AST parsing occur before `BEGIN IMMEDIATE`; the
  transaction is bounded to task revalidation, event/build/child inserts,
  aggregate precommit checks, and one commit. It never parses source or scans
  historical rows while holding the write lock.
- Reopen readiness checks exact schema-5/schema-6 object inventories,
  migration checksums, task/event/build/file/symbol/edge/omission reachability,
  digest equality, FK integrity, polymorphic endpoint guards, and immutable
  trigger invariants. Failure leaves the prior schema intact during upgrade.
- No broad filesystem scan, symlink resolution, shell command, network request,
  model call, or automatic repair is permitted.

## Verification matrix

The documentation-only plan must freeze tests before implementation. The later
V3 implementation must cover at least:

1. V3.0/V3.1 authorization separation: schema 5 contains only snapshot/file
   facts, schema 6 contains only AST graph facts, and no V3.1 row/contract is
   reachable after a V3.0-only implementation;
2. canonical path, UTF-8/BOM/NUL/newline, byte/count, duplicate, digest, task
   workspace, actor/trace, provenance normalization, snapshot/manifest digest
   parity, the exact 128-byte `capture_provenance` acceptance/rejection
   boundary (including the 129-byte failure), and the exact
   `cpython-3.11.15` parser-profile boundary, including patch-version mismatch
   and unsupported runtime minors;
3. Python AST definitions/imports/relationships, one-symbol method and
   async-method normalization, exact span/qualified-name normalization,
   unsupported syntax/language, deterministic symbol/edge/omission ID
   derivation, stable file-ID and fresh-database graph-digest fixtures bound to
   identical full V3.0 build identity,
   target-digest fixtures including null-target rows, multiple no-span
   `unsupported_syntax` nodes in one file, repeated AST kind/target cases,
   exact inspection-order/ordinal fixtures, module/empty-file spans, every
   edge-kind relation span, file-root endpoint mapping, import endpoint
   selection, lexical
   resolution, and repeated-build digest parity;
4. task-linked `code.snapshot_built`/`code.graph_built` audit linkage,
   exact schema-1 payload bytes, parent-event chains, payload digests,
   HarnessEvent schema/timestamp parity, named SQLite digest-function
   registration, the exported/contract/DDL `capture_provenance` bound parity,
   trigger digest enforcement, nonterminal-task checks,
   payload/actor/trace parity, event/build corruption, and atomic rollback at
   every insert/precommit point;
5. schema-4-to-5 and schema-5-to-6 migration atomicity, exact object
   inventories, the schema-5 `capture_provenance` 128-byte `CHECK`, rollback,
   immutable migration identities, FK/polymorphic
   endpoint/trigger guards, orphan rows, and readiness digest checks;
6. reopen/restart, exact duplicate snapshot idempotence and collision failure,
   wrong-task/workspace, changed source/provenance, dangling symbol/edge/
   omission, wrong-build, graph-digest/runtime drift, and cross-build
   `ImpactResult` misuse;
7. bounded page/result item and byte limits for every list/get operation,
   global symbol/edge/omission bounds, parse-before-write timing, explicit
   parser-status persistence, and no unbounded work while holding the SQLite
   write transaction;
8. every snapshot/file/symbol/edge/omission cursor's exact JSON envelope,
   path-versus-ID order parity, scope, type-specific durable digest anchor,
   stale anchor, malformed/canonical encoding, omission-list pagination,
   nullable-span/nullable-target null-first continuation and anchor parity,
   omission ordinal persistence/count/digest parity, and cursor tampering;
9. impact file/symbol roots, forward/reverse direction with incoming-edge
   ordering, cycles, edge allowlists, depth/node/edge request failures,
   rejected-edge non-expansion, traversal-edge typing, and exact reverse
   candidate fixtures, successful omission precedence, exact
   `ImpactCandidate` identity/type,
   one-omission-per-reason ordering, compound-limit precedence,
   edge-candidate depth at `max_depth` boundaries, candidate deduplication, and
   graph-size bounds;
10. code-context graph/task/digest binding, impact-versus-explicit candidate
     construction, file-node handling, tagged node/relationship/file-span item
     typing, cross-category root deduplication, candidate deduplication,
     finite candidate/first-omission-kind tags, mandatory-root overflow,
     item/byte collision precedence, canonical prefix fitting under adversarial
     item sizes, exact packet/omission fields and digests, root span
     nullability, persisted-versus-traversal orientation parity for outer
     relationship items and fact JSON,
     repeated-byte parity, and no-source, no-model, no-latest fallback behavior;
     and
11. negative-capability scans proving no MCP transport, shell/subprocess,
    model, network, embedding, delegation, or dependency was added.

The planning branch runs the existing accepted 255-test suite, compileall,
`git diff --check`, a documentation allowlist, source/test/migration/dependency
identity checks, and `git fsck --full`. The handoff records the current
repository's dangling-object count separately from any Web/MCP observation;
these are pre-existing object-store metadata, not candidate corruption. The
planning branch does not add runtime files, tests, migrations, dependencies, or
deployment.

## Planning handoff (historical)

This historical planning closeout changed only the V3 plan and factual
state/architecture documentation. The substantive plan was accepted at the
exact SHA above. The user subsequently authorized V3.0-only implementation;
that implementation and its separate documentation-only closeout are recorded
below. No later V3 slice follows automatically.

## V3.0 implementation-review amendment: capture provenance bound

The accepted plan's original bounds block listed
`MAX_CAPTURE_PROVENANCE_BYTES = 512`, while the adjacent contract prose
defined `capture_provenance` as an NFC ASCII identifier of at most 128 bytes.
That contradiction is resolved narrowly for the V3.0 snapshot slice: the
canonical bound is exactly **128 UTF-8 bytes**. The 512-byte table entry is
superseded; it does not authorize a wider V3.0 identifier or a raw capture
value. The V3.0 contract constant, validation path, schema-5 `CHECK`, exported
constant, and fixtures must all use this same value. A 128-byte ASCII ID is
accepted and a 129-byte ID is rejected before any write; no source or capture
value beyond the bounded identifier is persisted. This amendment changes no
V3.1, V3.2, or V3.3 behavior and does not authorize another slice.

The amendment itself was documentation-only and has been accepted by Web at
the SHA recorded below. Its required implementation coverage is the
acceptance/rejection pair in verification-matrix item 2 plus migration/readiness
parity in items 4 and 5.

```text
amendment_scope: v3.0-only
amendment_reason: resolve P1-06 capture-provenance bound contradiction
amendment_bound: MAX_CAPTURE_PROVENANCE_BYTES=128
amendment_review_status: accepted
amendment_review_sha: 36e50ec0aa6c045af1aece5c9e84948ae904ef83
implementation_authorized: v3.0-only
```

## V3.0 accepted closeout state

ChatGPT Web accepted the exact documentation-only closeout
`87592cad2c68288ff546972d4850a31542a9c583` with no P0, P1, or P2 findings.
The accepted implementation is
`fe72aee0823d773f2af3110e9f8b816187f97e9d`; the closeout adds no runtime,
test, migration, dependency, MCP/system, deployment, experiment, model, or
delegation behavior. The permanent refs `main`, `stable`, and `bootstrap/codex`
were atomically fast-forwarded from
`075699ac42a5c138f68415589a65845839f8a1c8` to the closeout SHA. The review
branch remains retained under repository policy, and `experiment/v1` remains
frozen.

```text
closeout_review_status: accepted
closeout_sha: 87592cad2c68288ff546972d4850a31542a9c583
merge_status: merged
permanent_ref_state_sha: 87592cad2c68288ff546972d4850a31542a9c583
implementation_authorized: v3.0-only
implementation_review_status: accepted
implementation_scope: v3.0-only
experiment_eligible: false
deployed: false
next_action: preserve V3.0; V3.1 remains unauthorized and may begin only after separate user authorization under this accepted V3 plan, followed by separate implementation review
```

The V3.0 block above records the historical authorization gate that preceded
the user's later V3.1-only authorization. The V3.1 block below is also
historical; the current state is authoritative in the V3.2 block that follows.

## V3.1 accepted implementation; documentation closeout pending

The user separately authorized `V3.1-only` after the accepted V3.0 closeout.
Desktop Codex created `task/v3-code-graph` from exact permanent-ref base
`b07a1e023c6f39167fb691a8adafbc73d4cbf48d` and pushed the single scoped
implementation commit `7047fd5d583da528d393f0f8398d67b874454303`.
ChatGPT Web consumed the final acceptance of that exact commit under request
`implementation-v3.1-finalize-7047fd5d583d-4`, using the trusted Linux runtime
evidence from `implementation-v3.1-linux-portable-7047fd5d583d-3`. The final
review returned no P0 or P1 findings, explicitly accepted the minimal twelfth
`trg_code_graph_omission_guard`, and retained one non-blocking P2 performance
risk: the immutable per-row count guards are quadratic at large legal graph
bounds, with the 200,000-edge ceiling still untimed.

Authoritative trusted Linux verification used a pinned, size- and SHA-verified
Astral CPython 3.11.15 runtime in scratch outside the repository. The focused
suite ran `31` tests with zero skips and passed; the complete deterministic
suite ran `304` tests with zero skips and passed; `compileall` passed. Local
Windows verification remains focused `31/31` and complete `304` tests with the
one existing directory-link privilege skip on exact CPython 3.11.15, plus the
documented exact-runtime skips under CPython 3.14.6. No source, test, migration,
dependency, repository worktree/index, ref, deployment, experiment, or
MCP/system state changed during Web review.

The first documentation-only closeout candidate
`33802063a1d992a92ba83d056cc047f329683374` received `changes_requested` under
`closeout-v3.1-33802063a1d9-1` for request-provenance and fsck-attribution
wording only. This linear documentation-only correction records the final
consumed acceptance request and the distinct local/Web object-store counts. It
does not move permanent refs, authorize V3.2/V3.3/V4, create an experiment, or
deploy the runtime.

```text
change_origin: codex-bootstrap
closeout_scope: documentation-only-correction
required_base: 33802063a1d992a92ba83d056cc047f329683374
branch: task/v3-code-graph
plan_scope: v3-code-intelligence-only
plan_review_status: accepted
accepted_plan_candidate: 81f50823c29e98c388e52d007897f5f09dc17b55
implementation_authorized: v3.1-only
implementation_present: true
implementation_review_status: accepted
accepted_implementation_commit: 7047fd5d583da528d393f0f8398d67b874454303
implementation_review_request: implementation-v3.1-finalize-7047fd5d583d-4
implementation_runtime_verification_request: implementation-v3.1-linux-portable-7047fd5d583d-3
prior_closeout_candidate: 33802063a1d992a92ba83d056cc047f329683374
prior_closeout_review_request: closeout-v3.1-33802063a1d9-1
prior_closeout_review_status: changes-requested
closeout_review_status: pending-chatgpt-review
merge_status: unmerged
permanent_ref_state_sha: b07a1e023c6f39167fb691a8adafbc73d4cbf48d
implementation_scope: v3.1-only
experiment_eligible: false
deployed: false
known_performance_path: immutable child count triggers are O(n^2); 10k-symbol/20k-edge probe was about 25.5s and the maximum bound is untested
remaining_work: exact corrected-closeout Web review and a separately user-authorized permanent-ref operation
next_action: submit the exact documentation-only correction child of 33802063a1d992a92ba83d056cc047f329683374 for ChatGPT Web review; do not move permanent refs or begin V3.2 before exact closeout acceptance and separate authorization
```

## V3.2 implementation accepted; documentation closeout pending

The corrected V3.1 documentation closeout is accepted at
`bfe277e28c94d1c94854c3be65811d0f8b0dd045`, and the user separately
authorized `V3.2-only` implementation from that exact permanent-ref state.
Desktop Codex created `task/v3-impact-analysis` directly from the full SHA. The
accepted implementation lineage is the initial candidate
`3d55b5d1d76451e99abfd18701daf469163aff50`, the first linear correction
`98fa145181232648a218c97a17164abc1cc86730`, and the final correction
`06e7329764dbdcb7616bda311bc411bb8c03d7a7`.

ChatGPT Web reviewed exact final candidate
`06e7329764dbdcb7616bda311bc411bb8c03d7a7`, whose exact parent is
`98fa145181232648a218c97a17164abc1cc86730`, under request
`implementation-v3.2-fix2-06e7329764db-3`. The complete matching response
accepted that exact implementation with no P0, P1, or P2 findings. Trusted
Linux CPython 3.11.15 passed the focused `47/47`, complete `320/320` with zero
skips, and `compileall`. The Web review performed no repository write or ref
movement.

The accepted V3.2 slice adds deterministic read-only forward/reverse traversal
over one caller-selected exact V3.1 graph. It retains the frozen impact bounds,
canonical candidate and omission behavior, non-overridable tuple cardinality,
and graph-independent `ImpactResult` destination/depth/`node_limit` closure.
It adds no migration, schema object, dependency, persisted impact result,
event, source read, latest-build fallback, execution, recommendation, MCP or
Tool Broker behavior, model or Agent loop, delegation, deployment, experiment,
V3.3, or V4 behavior.

Local CPython 3.11.15 verification passed focused `47/47`, complete `320` with
the one existing Windows directory-link privilege skip, and `compileall`.
CPython 3.14.6 passed focused `47` with `29` exact-runtime skips, complete `320`
with `30` skips including that privilege fixture, and `compileall`. The
transaction fixture passed baseline `45/45`, modified `47/47`, rollback
`45/45`, and exact tracked-byte restoration. `git diff --check`, the exact
implementation allowlist, migration/dependency identity, negative-capability
scans, and local `git fsck --full` passed; the local object store retained only
its four pre-existing dangling blobs.

This documentation-only closeout candidate records the accepted implementation
without embedding its own not-yet-created commit identity. It is constrained to
the six state/architecture documents and leaves runtime, tests, migrations,
dependencies, refs, experiment eligibility, and deployment unchanged. The
closeout itself remains pending exact-SHA ChatGPT review. Any later permanent-
ref fast-forward remains a separate explicitly authorized, atomic,
fast-forward-only operation. A future V3.3 consumer must still recompute any
supplied `ImpactResult` against the exact persisted graph and require complete
result equality; digest parity alone is insufficient.

```text
change_origin: codex-bootstrap
closeout_scope: documentation-only
required_base: 06e7329764dbdcb7616bda311bc411bb8c03d7a7
implementation_base: bfe277e28c94d1c94854c3be65811d0f8b0dd045
branch: task/v3-impact-analysis
plan_scope: v3-code-intelligence-only
plan_review_status: accepted
accepted_plan_candidate: 81f50823c29e98c388e52d007897f5f09dc17b55
implementation_authorized: v3.2-only
implementation_present: true
implementation_review_status: accepted
accepted_implementation_commit: 06e7329764dbdcb7616bda311bc411bb8c03d7a7
implementation_review_request: implementation-v3.2-fix2-06e7329764db-3
implementation_review_findings: P0=0; P1=0; P2=0
implementation_review_trusted_linux: CPython 3.11.15 focused 47/47; complete 320/320; zero skips; compileall passed
implementation_review_repository_write_performed: false
implementation_review_ref_movement_performed: false
closeout_review_status: pending-chatgpt-review
review_status: pending-chatgpt-review
merge_status: unmerged
permanent_ref_state_sha: bfe277e28c94d1c94854c3be65811d0f8b0dd045
implementation_scope: v3.2-only
experiment_eligible: false
deployed: false
runtime_impact: deterministic read-only exact-build bounded forward/reverse impact traversal
storage_impact: none; accepted schema-6 facts remain read-only and no impact result is persisted
security_impact: non-overridable count-first tuple bounds, exact task/build/digest/root binding, finite failures, no latest/source/execution/recommendation
dependency_impact: none
migration_impact: none; 0001-0006 immutable
production_impact: none
known_environment_skip: one existing Windows directory-link privilege fixture; exact graph positive paths skip outside CPython 3.11.15
known_untested_path: maximum legal graph traversal timing remains unmeasured
known_performance_path: accepted V3.1 immutable child-count triggers remain O(n^2) during graph build; V3.2 adds no write-path cost
known_consumer_requirement: V3.3 must recompute and compare any supplied ImpactResult against the exact persisted graph; digest parity alone is insufficient
remaining_work: exact documentation-only closeout review and a separately authorized permanent-ref operation
next_action: submit the externally reported exact closeout candidate SHA for ChatGPT Web review; do not move refs or begin V3.3/V4, MCP or Tool Broker work, deployment, or experiments
```
## V3.3 implementation accepted; documentation closeout pending

The V3.2 documentation-only closeout `8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1` was accepted under request
`closeout-v3.2-8a25c83c6104-1`, and `main`, `stable`, and `bootstrap/codex` were atomically
normalized to that exact SHA under `permanent-ref-v3.2-normalize-8a25c83-1`. Continued staged
development then activated only V3.3. Desktop Codex created
`task/v3-code-context` directly from that exact permanent-ref state.

ChatGPT Web reviewed exact candidate `fd9489e6c689bea04e3c143680ff01f53a583d94`, whose exact parent is
`8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1`, under request
`implementation-v3.3-fd9489e6c689-1`. The complete matching response returned
`implementation_review_status: accepted` with no P0, P1, or P2 findings.
Trusted Linux CPython 3.11.15 passed focused `62/62`; bounded full partitions
totalled `404/404` with zero skips, and `compileall` passed. The Web environment
explicitly reported that the local handoff's single `335`-test full-suite shape
was not reproducible there. The review was read-only and performed no
repository write, ref movement, system or MCP change, deployment, or experiment.

The accepted V3.3 slice adds the separate schema-1 `CodeContextPacket`, exact
request/candidate/tagged-item/omission contracts, frozen five-type fact payloads,
canonical fact/omission/packet digests, complete-wrapper `byte_count`, mandatory
caller-ranked roots, closed node/relationship/file-span candidate construction,
and deterministic item-before-byte prefix selection. A supplied V3.2
`ImpactResult` is fully rebuilt and compared over the same exact graph;
digest parity alone is insufficient. Explicit-symbol input stays closed and
does not infer edges from roots.

Local exact CPython 3.11.15 verification passed focused `62/62`, complete `335`
with the one existing Windows directory-link privilege skip, and `compileall`.
CPython 3.14.6 passed focused `62` with `39` exact-runtime/storage skips,
complete `335` with `40` skips including the privilege fixture, and
`compileall`. The implementation transaction fixture passed baseline `47/47`,
modified `62/62`, rollback `47/47`, and exact restoration of all `74` original
tracked paths with both new V3.3 files removed. Diff/allowlist,
migration/dependency/server identity, schema/FK, negative-capability, audit, and
local fsck checks passed; the local object store retained only its four
pre-existing dangling blobs.

V3.3 adds no migration, table, index, trigger, dependency, persisted context
packet or result, event, source read, filesystem scan, latest-build fallback,
execution, recommendation, MCP transport, Tool Broker, model, Agent loop,
delegation, deployment, experiment, post-V3 slice, or V4 behavior. Schema
version remains `6`; migrations `0001_core.sql` through `0006_code_graph.sql`,
`pyproject.toml`, and `server.py` remain byte-identical to the exact base.
Maximum legal 10,000-candidate/262,144-byte timing remains unmeasured; accepted
V3.1 graph-build child-count triggers remain the known quadratic write path,
while V3.3 prefix selection is O(candidate-count).

This documentation-only closeout candidate records the accepted implementation
without embedding its own not-yet-created commit identity. It is constrained to
the six state/architecture documents and leaves runtime, tests, migrations,
dependencies, refs, experiment eligibility, and deployment unchanged. Closeout
review remains pending. Any later permanent-ref operation is separate, atomic,
fast-forward-only, and requires exact closeout acceptance.

```text
change_origin: codex-bootstrap
closeout_scope: documentation-only
required_base: fd9489e6c689bea04e3c143680ff01f53a583d94
implementation_base: 8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1
exact_implementation_parent: 8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1
branch: task/v3-code-context
plan_scope: v3-code-intelligence-only
plan_review_status: accepted
accepted_plan_candidate: 81f50823c29e98c388e52d007897f5f09dc17b55
implementation_authorized: v3.3-only-under-accepted-staged-development
implementation_present: true
implementation_review_status: accepted
accepted_implementation_commit: fd9489e6c689bea04e3c143680ff01f53a583d94
implementation_review_request: implementation-v3.3-fd9489e6c689-1
implementation_review_findings: P0=0; P1=0; P2=0
implementation_review_trusted_linux: CPython 3.11.15 focused 62/62; bounded full partitions 404/404; zero skips; compileall passed; local handoff 335-test full-suite shape not reproducible in that environment
implementation_review_repository_write_performed: false
implementation_review_ref_movement_performed: false
implementation_review_system_or_mcp_change_performed: false
implementation_review_deployment_performed: false
implementation_review_experiment_performed: false
closeout_review_status: pending-chatgpt-review
review_status: pending-chatgpt-review
merge_status: unmerged
permanent_ref_state_sha: 8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1
implementation_scope: v3.3-only
experiment_eligible: false
deployed: false
runtime_impact: deterministic read-only exact-graph mechanical bounded code-context packets
storage_impact: none; schema-6 graph facts are read in one consistent transaction and no context packet/result/event is persisted
security_impact: exact impact replay, non-overridable count-first tuple bounds, closed candidates, mandatory roots, canonical prefix limits, no source/latest/execution/model behavior
dependency_impact: none
migration_impact: none; 0001-0006 immutable
production_impact: none
known_environment_skip: one existing Windows directory-link privilege fixture; exact graph positive paths skip outside CPython 3.11.15
known_untested_path: maximum legal 10,000-candidate/262,144-byte timing remains unmeasured
known_performance_path: accepted V3.1 immutable child-count triggers remain O(n^2) during graph build; V3.3 prefix selection is O(candidate-count)
remaining_work: exact documentation-only closeout review and a separately authorized permanent-ref operation
next_action: submit the externally reported exact closeout candidate SHA through Coding Tools MCP VPS; do not move refs or begin post-V3 MCP/Tool Broker implementation, V4, deployment, or experiments before exact closeout acceptance and separate gating
```

## V3.3 closeout accepted and permanent refs synchronized

The preceding closeout block is the exact candidate-time snapshot embedded in
the accepted documentation commit. ChatGPT Web later accepted exact closeout
'3a5cb39c2d7cd72272a10ce06079eb3d65146eb6' under request
'closeout-v3.3-3a5cb39c2d7c-1' with no P0, P1, or P2 findings. Trusted Linux
CPython 3.11.15 passed focused 62/62, exact unique full 335/335 with zero
skips, and compilation of 50 Python files.

Coding Tools MCP VPS then atomically fast-forwarded 'main', 'stable', and
'bootstrap/codex' from '8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1' to
'3a5cb39c2d7cd72272a10ce06079eb3d65146eb6' under
'permanent-ref-v3.3-normalize-3a5cb39-1'. The retained
'task/v3-code-context' ref is at the same closeout, while
'task/v3-impact-analysis', 'task/v3-code-graph', and 'experiment/v1' remain at
their accepted frozen identities.

V3 is complete. The next active documentation candidate is
'docs/exec-plans/active/post-v3-execution-plane.md'. It does not alter the V3
runtime or schema-6 migrations.

~~~text
closeout_review_status: accepted
accepted_closeout_commit: 3a5cb39c2d7cd72272a10ce06079eb3d65146eb6
closeout_review_request: closeout-v3.3-3a5cb39c2d7c-1
closeout_review_findings: P0=0; P1=0; P2=0
merge_status: merged
permanent_ref_state_sha: 3a5cb39c2d7cd72272a10ce06079eb3d65146eb6
permanent_ref_request: permanent-ref-v3.3-normalize-3a5cb39-1
experiment_eligible: false
deployed: false
next_action: obtain exact-SHA review of the documentation-only post-V3 execution-plane plan
~~~
