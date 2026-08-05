# Codex Plan: V3 Code Intelligence and Bounded Context

Status: documentation-only planning candidate

Change origin: `codex-bootstrap`

Required base: `9e55d3ba9503e4e2531c0e3514191632dcb5fc62`

Planning branch: `task/v3-capability-plan`

Plan scope: `v3-code-intelligence-only`

Implementation authorization: `false` until this plan is accepted and the user
separately authorizes a V3 slice

Plan review status: `pending-chatgpt-review`

Implementation present: `false`

Experiment eligible: `false`

Deployed: `false`

## Purpose

The accepted V2 capability layer ends at exact-reference cross-session recovery.
The original architecture roadmap names V3 as the next phase: code index,
symbols and relationships, impact analysis, and bounded context compression.
This document freezes that phase as four independently reviewable slices. It
does not implement V3, add a dependency, move a permanent ref, create an
experiment, or deploy a service.

V3 remains a deterministic capability layer. ChatGPT Web / Mobile remains the
only primary reasoning and decision agent; Coding Tools MCP remains the sole
coding execution backend; delegation remains disabled until V4.

## Exact baseline and branch discipline

- Accepted V2.3 implementation: `b4166d30e9190f98c9210266c007f0f0e37e045b`.
- Accepted V2.3 documentation closeout: `aa78b7104adc117a4e2852aab3509093daa0c07f`.
- Current post-closeout documentation state on `main`, `stable`, and
  `bootstrap/codex`: `9e55d3ba9503e4e2531c0e3514191632dcb5fc62`.
- Planning branch is created from exact `origin/bootstrap/codex` at that SHA.
- Only `task/v3-capability-plan` may be pushed by this task. Permanent refs,
  experiment refs, worktree topology, production state, MCP/system settings,
  and V2 runtime files remain unchanged.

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
- bounded source bytes for parsing during the build, held only for the
  transaction and never persisted as raw code; and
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
MAX_CAPTURE_PROVENANCE_BYTES = 512
MAX_SOURCE_PROVENANCE_BYTES = 512
MAX_SYMBOLS_PER_BUILD = 200,000
MAX_GRAPH_OMISSIONS_PER_BUILD = 200,000
MAX_PAGE_SIZE = 256
MAX_LOOKUP_ITEMS = 256
MAX_LOOKUP_BYTES = 262,144
```

`project_id` is nonblank NFC UTF-8 text of at most 256 bytes with no NUL; the
workspace-root digest is 64 lowercase hexadecimal characters; profile IDs and
capture-provenance IDs are NFC ASCII identifiers of at most 128 bytes; source
provenance digests are at most `MAX_SOURCE_PROVENANCE_BYTES`. Language values
are finite lowercase ASCII tokens of at most 32 bytes and are never guessed.
Paths are normalized and rejected for
absolute, parent-traversal, empty, duplicate, alias, or non-NFC forms. File
descriptors must already be in canonical project-relative POSIX path order;
the service rejects a noncanonical order instead of sorting caller data. The
source manifest digest binds project ID, workspace-root digest, parser profile,
capture provenance, and every ordered descriptor (path, byte length, content
digest, and language). A file may be indexed only when its supplied UTF-8 bytes
match its declared digest and contain no NUL. No V3 operation reads live paths,
follows links, invokes a subprocess, or obtains credentials.

V3.0 records only the declared language/profile; it does not parse source. The
first parser profile reserved for V3.1 is exactly
`python-ast-3.11-canonical-v1`. V3.1 accepts only CPython 3.11.x with
`ast.parse(source_text, filename="<harness-code>", mode="exec",
type_comments=False, feature_version=(3,11))`; another Python minor version
returns finite `PARSER_PROFILE_UNSUPPORTED` rather than silently changing the
grammar. Input bytes must be UTF-8 without a BOM or NUL. CRLF and CR are
normalized to LF for parsing while the original bytes remain the declared
content digest; symbols use one-based lines and zero-based UTF-8 byte columns,
with end spans exclusive. AST nodes are normalized only through the frozen
kind/name/scope/span rules below. Unsupported languages have one finite
`UNSUPPORTED_LANGUAGE` result and produce no symbols or edges; they are not
parsed by a guessed fallback. A mixed snapshot, an unsupported file, a parser
failure, or any digest/bound violation rejects the entire V3.1 graph build
before any row or audit event is committed; partial builds are never exposed.

## V3.0 bounded code index

V3.0 adds explicit, storage-owned operations in a later implementation:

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
transaction-only `source_bytes`. `CodeSnapshotCreateRequest` adds `actor` and
`trace_id`. `CodeSnapshotBuild` returns `build_id`, the exact scope fields,
`manifest_sha256`, `file_count`, `total_bytes`, `created_at`, `audit_event_id`,
and `build_sha256`. `CodeFileFact` returns the same file metadata plus
`snapshot_build_id` and `file_sha256`; it has no parser status or symbol data.
The list cursor contains task ID, workspace digest, an exact
`(created_at, build_id)` key, and its persisted build-digest anchor. A cursor
with the wrong scope, missing anchor, or changed anchor returns finite
`CURSOR_SCOPE_MISMATCH` or `CURSOR_ANCHOR_MISMATCH`.

V3.0 adds only `0005_code_snapshots.sql`, changing the database schema version
from 4 to 5. Its exact immutable object inventory is three tables:
`code_snapshot_builds`, `code_snapshot_files`, and
`code_snapshot_audit_links`, plus named scope/order indexes and UPDATE/DELETE
reject triggers. The build table columns are
`build_id TEXT PRIMARY KEY`, `project_id TEXT`, `operation_task_id TEXT NOT
NULL REFERENCES tasks(task_id)`, `workspace_root_sha256 TEXT`,
`capture_provenance TEXT`, `parser_profile_id TEXT`, `manifest_sha256 TEXT`,
`file_count INTEGER`, `total_bytes INTEGER`, `build_sha256 TEXT UNIQUE`,
`created_at TEXT`, and `audit_event_id TEXT UNIQUE REFERENCES
harness_events(event_id)`, with exact lowercase-digest, count, scope, and
nonterminal-task checks. File columns are `(build_id, file_ordinal, file_id,
path_posix, language, source_provenance_sha256, byte_length, content_sha256,
file_sha256)` with primary key `(build_id, file_ordinal)`, unique
`(build_id, file_id)`, unique `(build_id, path_posix)`, and a build foreign key.
The audit-link columns are `(build_id PRIMARY KEY, event_id UNIQUE, task_id,
build_sha256)` with foreign keys to the exact build, event, and task. All child
rows have exact foreign keys and contiguous ordinals. Readiness compares the
full DDL/index/trigger inventory, migration checksum, reachability, aggregate
counts/digests, and cross-task audit linkage. A failed upgrade leaves schema 4
and migrations 0001-0004 byte-identical.

V3.0 validates the complete snapshot and computes all manifest/file digests in
memory before `BEGIN IMMEDIATE`. The bounded write sequence then re-reads the
task, inserts the event/build/children, performs a bounded precommit aggregate
and foreign-key check, and commits once. Any failure rolls back every row and
event. `get_code_snapshot` and `list_code_files` cap pages at
`MAX_PAGE_SIZE`, `MAX_LOOKUP_ITEMS`, and `MAX_LOOKUP_BYTES`; no raw source is
returned or persisted.

The canonical V3.0 digest procedure uses the existing compact sorted-key JSON
rules (`ensure_ascii=False`, `allow_nan=False`, `separators=(',', ':')`). The
snapshot/manifest digest covers exact scope, profile, provenance, ordered file
paths, lengths, languages, and content digests. A file digest covers its path,
language, profile, length, and content digest. A build digest covers the
manifest digest, file digest list, counts, and schema identifier. Generated
UUIDs, timestamps, and audit-event IDs are excluded from content digests.

## V3.1 symbols and relationships

V3.1 consumes an exact V3.0 snapshot build ID plus the same caller-supplied
snapshot bytes. It first verifies task scope, snapshot manifest/file digests,
parser profile, and byte/count bounds in memory. It then exposes
`build_code_graph(CodeGraphBuildRequest)`, `list_code_symbols(CodeSymbolListRequest)`,
`list_code_edges(CodeEdgeListRequest)`, and `get_code_graph(CodeGraphLookupRequest)`.
Every request/result contains the exact snapshot build ID plus exact graph build
ID/digest; there is no latest substitution. Symbol and edge pages are bounded by
`MAX_PAGE_SIZE`, `MAX_LOOKUP_ITEMS`, and `MAX_LOOKUP_BYTES`.
`CodeGraphBuildRequest` has `snapshot_build_id`, the validated snapshot bytes,
`operation_task_id`, `actor`, and `trace_id`; `CodeGraphBuild` additionally
returns `audit_event_id` and `created_at`.
There is at most one graph build per immutable snapshot build. An identical
repeat returns the first graph build and does not append a second audit event;
changed bytes or a changed parser profile return `DIGEST_MISMATCH` or
`PARSER_PROFILE_UNSUPPORTED` without mutation.

The exact symbol contract is `CodeSymbol(symbol_id, graph_build_id, file_id,
kind, qualified_name, parent_symbol_id, start_line, start_col_utf8,
end_line, end_col_utf8, symbol_sha256)`. The finite symbol kinds are `module`,
`class`, `function`, `async_function`, `method`, `import_binding`,
`assignment_binding`, and `parameter`. Qualified names are lexical AST names
joined by `.`, and the parent is the nearest containing symbol or null for a
module. `symbol_id` is SHA-256 over canonical `{snapshot_manifest_sha256,
file_path, qualified_name, kind, start/end span}`; it never uses a generated
UUID. Symbols sort by `(file_path, start_line, start_col_utf8, end_line,
end_col_utf8, kind, qualified_name, symbol_id)`.

AST normalization is closed: one `module` symbol covers each file; `class`,
`function`, and `async_function` symbols cover `ClassDef`, `FunctionDef`, and
`AsyncFunctionDef`; a function directly under a class is additionally kind
`method`; each `ast.arg` becomes a `parameter`; each `ast.alias` becomes an
`import_binding`; and only simple `ast.Name` assignment targets become
`assignment_binding`. Qualified names are formed from the lexical parent
stack, with no inferred types, decorators, constant evaluation, or runtime
imports. Every emitted symbol has the source node's exact frozen span; a node
without a representable span is an `unsupported_syntax` omission.

The closed graph node model is `NodeRef(node_kind, node_id)` where
`node_kind` is exactly `file` or `symbol`. The exact edge contract is
`CodeEdge(edge_id, graph_build_id, kind, source_node, destination_node,
source_file_id, start_line, start_col_utf8, end_line, end_col_utf8,
certainty, edge_sha256)`. The finite edge kinds and endpoint rules are:
`certainty` is exactly `syntactic`; no heuristic confidence value is persisted.

- `contains`: file or symbol to a directly nested symbol;
- `imports`: file or import-binding symbol to an exact file node selected by
  the canonical dotted-name rule (`foo.bar` maps to `foo/bar.py` or
  `foo/bar/__init__.py`; exactly one candidate is required; relative imports,
  namespace packages, and both-candidate matches are omissions);
- `defines`: file or lexical symbol to the binding symbol it creates;
- `references`: a symbol to one unambiguous lexical binding symbol; and
- `inherits`: a class symbol to one exact base symbol in the same snapshot.

No filesystem or module search is performed. A missing or ambiguous import,
ambiguous lexical reference, dynamic dispatch, reflection, generated construct,
or unsupported AST form is persisted as a `CodeGraphOmission` rather than an
edge. The omission contract is
`CodeGraphOmission(omission_id, graph_build_id, file_id, reason,
start/end span, target_sha256, omission_sha256)` with finite reasons
`unresolved_import`, `ambiguous_import`, `ambiguous_reference`,
`dynamic_reference`, `reflection`, `generated_construct`, and
`unsupported_syntax`. It stores no raw source or target text. Omissions sort
by file path, span, reason, target digest, and omission ID; their ordered
digest is included in the graph digest.

V3.1 adds only `0006_code_graph.sql`, changing schema 5 to schema 6. Its exact
immutable object inventory is `code_graph_builds`, `code_graph_symbols`,
`code_graph_edges`, and `code_graph_omissions`, with named scope/order indexes,
UPDATE/DELETE reject triggers, and endpoint/readiness triggers that validate
the polymorphic file/symbol node union. `code_graph_builds` columns are
`graph_build_id TEXT PRIMARY KEY`, `snapshot_build_id TEXT UNIQUE REFERENCES
code_snapshot_builds(build_id)`, `operation_task_id TEXT NOT NULL REFERENCES
tasks(task_id)`, `parser_profile_id TEXT`, `symbol_count INTEGER`,
`edge_count INTEGER`, `omission_count INTEGER`, `symbol_sha256 TEXT`,
`edge_sha256 TEXT`, `omission_sha256 TEXT`, `graph_sha256 TEXT UNIQUE`,
`created_at TEXT`, and `audit_event_id TEXT UNIQUE REFERENCES
harness_events(event_id)`. Symbol columns are `(graph_build_id, symbol_id,
file_id, kind, qualified_name, parent_symbol_id, start_line, start_col_utf8,
end_line, end_col_utf8, symbol_sha256)` with exact graph/file foreign keys and
primary key `(graph_build_id, symbol_id)`. Edge columns are `(graph_build_id,
edge_id, kind, source_node_kind, source_node_id, destination_node_kind,
destination_node_id, source_file_id, start_line, start_col_utf8, end_line,
end_col_utf8, certainty, edge_sha256)` with primary key `(graph_build_id,
edge_id)`; endpoint triggers validate both node kinds against the same graph.
Omission columns are `(graph_build_id, omission_id, file_id, reason,
start_line, start_col_utf8, end_line, end_col_utf8, target_sha256,
omission_sha256)` with primary key `(graph_build_id, omission_id)`. Foreign
keys and triggers reject dangling, wrong-build, duplicate, reversed-span, and
cross-task rows. Initialization verifies all DDL/index/trigger definitions and
every aggregate digest before the schema is reported ready.

AST extraction is deterministic: parse occurs before `BEGIN IMMEDIATE`; the
bounded transaction revalidates the task and exact V3.0 build, appends one
task-linked `code.graph_built` event with actor/trace/build/graph digest, then
inserts all graph rows and runs bounded count/digest/FK precommit checks. Any
failure rolls back the event and all graph rows. The graph build is accepted
only when `symbol_count <= MAX_SYMBOLS_PER_BUILD`,
`edge_count <= MAX_EDGES_PER_BUILD`, and
`omission_count <= MAX_GRAPH_OMISSIONS_PER_BUILD`.

The symbol, edge, omission, and graph digests are SHA-256 over their complete
ordered canonical rows. The graph digest covers the exact V3.0 build digest,
parser profile, all three ordered child digests, counts, and schema identifier;
generated graph UUIDs, timestamps, and audit-event IDs are excluded. Reopen,
restart, and exact lookup recompute and compare these values; drift fails
closed.

## V3.2 bounded impact analysis

`analyze_code_impact(ImpactAnalysisRequest)` accepts one exact graph build ID,
one to `MAX_IMPACT_ROOTS` exact `NodeRef` roots, direction (`forward` or
`reverse`), a sorted edge-kind allowlist, and explicit depth/node/edge limits.
The request also carries the graph digest and operation task ID. Roots are
canonicalized by `(node_kind, node_id)` and duplicates are rejected. A root
must belong to the exact graph build; a file root is a real graph node, not an
implicit symbol expansion. `contains` and `defines` edges provide the only
file-to-symbol expansion in either direction, and `imports` reaches a file
node. The operation returns an immutable `ImpactResult` with exact fields:

`ImpactResult(operation_task_id, graph_build_id, graph_sha256, roots, direction,
edge_kinds, max_depth, max_nodes, max_edges, visited_nodes, traversed_edges,
omissions, candidate_count, result_sha256)`.

`visited_nodes` is ordered by `(depth, node_kind, node_id)` and
`traversed_edges` by `(source_depth, source_node, edge_kind, edge_id)`.
`candidate_count` is the exact number of distinct eligible node/edge candidates
examined at the sorted frontier, including candidates represented by an
omission; it is never a guessed total over an unbounded graph.
`ImpactOmission` has `reason`, `first_candidate`, `omitted_count`, and an
ordered omission digest. Its only successful-result reasons are
`depth_limit`, `node_limit`, and `edge_limit`; each count is the number of
distinct eligible candidates rejected at that exact frontier. The graph-wide
row bounds (`MAX_EDGES_PER_BUILD` and `MAX_GRAPH_OMISSIONS_PER_BUILD`) make the
frontier count a bounded scan, so no omission requires work beyond the declared
global limits.

The operation never chooses a newer build, reads current files, changes tasks,
executes code, or emits a recommendation. Cross-project roots, missing
symbols, graph corruption, scope mismatch, graph-digest mismatch, and invalid
request limits map to finite domain failures. `MAX_IMPACT_DEPTH`,
`MAX_IMPACT_NODES`, and `MAX_IMPACT_EDGES` are hard request upper bounds. A
request above those maxima returns `IMPACT_LIMIT` before traversal; hitting a
valid bound returns a successful omission-bearing result. The queue and
outgoing edges are ordered by depth, node kind, node ID, edge kind, and edge
ID. Cycles are handled by a canonical visited set and cannot cause unbounded
work. A supplied `ImpactResult` is accepted by V3.3 only when its graph build
ID, graph digest, task scope, roots, and limits exactly match the context
request; otherwise it returns `IMPACT_RESULT_MISMATCH`.

## V3.3 mechanical bounded code context

`build_code_context(CodeContextRequest)` accepts one exact graph build, the
matching graph digest, a bounded ordered root set, an exact compatible
`ImpactResult` or explicit symbol set, and item/byte limits. It selects only
already-indexed symbol facts, relationship facts, file spans, and digests using
a deterministic prefix algorithm. It emits a separate `CodeContextPacket`
schema 1 with exact fields `(packet_schema_version, graph_build_id,
operation_task_id, graph_sha256, roots, items, item_count, byte_count,
candidate_count, omissions, packet_sha256)`.
`CodeContextItem` has `(item_kind, node_kind, node_id, file_path,
start_line, start_col_utf8, end_line, end_col_utf8, fact_json,
fact_sha256)`; `fact_json` contains only bounded indexed metadata and never
raw source. `CodeContextOmission` has `(reason, first_candidate_id,
first_candidate_ordinal, omitted_count)`. The packet requires a nonempty
mandatory root prefix, exact counts, omission ordering, and a digest recomputed
from all wrapper/item/omission bytes.

`CodeContextPacket` is not a new `ContextPacket` schema. Existing V2 packet
factories, bytes, digests, and recovery manifest schema remain unchanged. V3
does not construct prompts, call a model, summarize code, embed code, or
automatically attach the result to a task. Raw source excerpts remain caller-
authorized and ephemeral; persisted V3 rows contain spans and digests only.

The code-context candidate order is fixed as root nodes, selected symbol
facts, relationship facts, and file-span facts, each internally ordered by
root rank, kind, canonical path, span, and ID. The service materializes at most
`MAX_CONTEXT_CANDIDATES` candidates and rejects a larger input with
`CONTEXT_LIMIT`. It then evaluates only canonical prefixes of that one ordered
list, stopping at the first item/byte bound and selecting the longest fitting
prefix. This is an O(candidate-count) bounded algorithm, not a combinatorial
subset search. The resulting tuple `(included_root_count, included_symbol_count,
included_edge_count, included_span_count)` is therefore lexicographically
maximal among the allowed prefixes. Valid item/byte bounds hit successful
`item_limit` or `byte_limit` omissions; an over-large candidate set or invalid
request limit returns `CONTEXT_LIMIT` before selection. `CodeContextOmission`
stores reason, first candidate ID, first candidate ordinal, and exact count;
omissions are ordered and included in `packet_sha256`. Packet byte counts
include the complete canonical wrapper, not a Python representation. No raw
source bytes or semantic summary is needed to reconstruct the packet.

## Contracts and failure behavior

Public V3 contracts are frozen, slot-based dataclasses/enums under the
narrow-waist contract module. The exact public concepts are
`CodeSourceSnapshot`, `CodeSourceFile`, `CodeSnapshotBuild`, `CodeFileFact`,
`CodeGraphBuild`, `CodeSymbol`, `NodeRef`, `CodeEdge`, `CodeGraphOmission`,
`ImpactResult`, `ImpactOmission`, `CodeContextItem`, `CodeContextOmission`,
and `CodeContextPacket`, with the request fields named in the V3.0/V3.1/V3.2/
V3.3 sections above. Collections are immutable tuples; no public `dict` or
unbounded text field is used.

Canonical serialization for every V3 contract is the existing compact sorted-
key JSON form encoded as UTF-8. Every digest is computed by serializing the
documented value with its digest field omitted, hashing those exact bytes with
SHA-256, inserting the lowercase digest, and applying the final byte limit.
Timestamps are RFC3339 UTC text generated by the storage boundary and are
excluded from content/build/graph/packet digests. Spans are one-based line,
zero-based UTF-8 byte-column, end-exclusive integers; invalid or inverted spans
are rejected. Parser status is exactly `snapshot_only`, `parsed`,
`UNSUPPORTED_LANGUAGE`, `PARSER_PROFILE_UNSUPPORTED`, or `PARSE_FAILED`.

Failure precedence is explicit and finite: `INVALID_SCOPE`, `INVALID_PATH`,
`INVALID_SNAPSHOT`, `BOUND_EXCEEDED`, `UNSUPPORTED_LANGUAGE`,
`PARSER_PROFILE_UNSUPPORTED`, `PARSE_FAILED`, `DIGEST_MISMATCH`,
`BUILD_NOT_FOUND`, `GRAPH_BUILD_NOT_FOUND`, `GRAPH_CORRUPTION`,
`CURSOR_SCOPE_MISMATCH`, `CURSOR_ANCHOR_MISMATCH`, `IMPACT_RESULT_MISMATCH`,
`IMPACT_LIMIT`, and `CONTEXT_LIMIT`. A valid impact/context bound hit is an
omission-bearing success, not a failure. Each operation returns the first
applicable failure in this order and never mixes a later code into the same
result. No exception text, path, source bytes, caller credential, SQL text, or
unbounded OS error may escape a bounded public error.

## Security and persistence requirements

- SQLite foreign keys, busy timeout, WAL/DELETE fallback, explicit
  transactions, immutable migrations, and append-only event history remain
  mandatory.
- Source bytes are validated in memory and are not persisted by V3.0 or V3.1.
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
   workspace, actor/trace, and exact parser-profile boundaries across CPython
   3.11.x and unsupported runtime minors;
3. Python AST definitions/imports/relationships, exact span/qualified-name
   normalization, unsupported syntax/language, deterministic symbol/edge IDs,
   file-root endpoint mapping, and repeated-build digest parity;
4. task-linked `code.snapshot_built`/`code.graph_built` audit linkage,
   nonterminal-task checks, payload/actor/trace parity, event/build corruption,
   and atomic rollback at every insert/precommit point;
5. schema-4-to-5 and schema-5-to-6 migration atomicity, exact object
   inventories, rollback, immutable migration identities, FK/polymorphic
   endpoint/trigger guards, orphan rows, and readiness digest checks;
6. reopen/restart, duplicate/repeated snapshot, wrong-task/workspace, changed
   source, dangling symbol/edge/omission, wrong-build, graph-digest drift,
   and cross-build `ImpactResult` misuse;
7. bounded page/result item and byte limits for every list/get operation,
   global symbol/edge/omission bounds, parse-before-write timing, and no
   unbounded work while holding the SQLite write transaction;
8. keyset pagination scope, durable anchor, stale anchor, and cursor tampering;
9. impact file/symbol roots, forward/reverse direction, cycles, edge
   allowlists, depth/node/edge request failures, successful omission precedence,
   exact frontier counts, compound-limit fixtures, and graph-size bounds;
10. code-context graph/task/digest binding, candidate/item/byte request
    failures, canonical prefix fitting under adversarial item sizes, exact
    packet/omission fields and digests, repeated-byte parity, and no-source,
    no-model, no-latest fallback behavior; and
11. negative-capability scans proving no MCP transport, shell/subprocess,
    model, network, embedding, delegation, or dependency was added.

The planning branch runs the existing accepted 255-test suite, compileall,
`git diff --check`, a documentation allowlist, source/test/migration/dependency
identity checks, and `git fsck --full`. The handoff records the current
repository's dangling-object count separately from any Web/MCP observation;
these are pre-existing object-store metadata, not candidate corruption. The
planning branch does not add runtime files, tests, migrations, dependencies, or
deployment.

## Planning handoff

This candidate changes only the V3 plan and factual state/architecture
documentation. After exact plan acceptance, a separate documentation closeout
will record the accepted SHA. Only then may the user authorize one V3 slice for
implementation. No V3 runtime follows automatically from this plan.
