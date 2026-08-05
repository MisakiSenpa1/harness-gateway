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
| V3.0 | bounded explicit source snapshot, Python syntax index, immutable build identity | workspace scanning, execution, parser dependency, raw-source persistence |
| V3.1 | deterministic symbol records and syntactic relationship graph | heuristic semantic inference, model ranking, cross-repository graph joins |
| V3.2 | bounded forward/reverse impact traversal over an exact build | build mutation, execution planning, automatic task changes, latest fallback |
| V3.3 | mechanical code-context selection from indexed spans and graph facts | semantic summarization, embeddings, prompt construction, Agent continuation |

Each slice requires separate user authorization and separate implementation
review. V3.0 must be accepted before V3.1, V3.2, or V3.3 implementation begins.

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
```

`project_id` is nonblank NFC UTF-8 text of at most 256 bytes with no NUL; the
workspace-root digest, parser-profile ID, and capture-provenance ID are bounded
lowercase SHA-256/ASCII identifiers. Paths are normalized and rejected for
absolute, parent-traversal, empty, duplicate, alias, or non-NFC forms. File
descriptors must already be in canonical project-relative POSIX path order;
the service rejects a noncanonical order instead of sorting caller data. The
source manifest digest binds project ID, workspace-root digest, parser profile,
capture provenance, and every ordered descriptor (path, byte length, content
digest, and language). A file may be indexed only when its supplied UTF-8 bytes
match its declared digest and contain no NUL. No V3 operation reads live paths,
follows links, invokes a subprocess, or obtains credentials.

V3.0 initially supports Python source through the Python 3.11+ standard-library
`ast` parser with a frozen parser-profile identifier. Unsupported languages have
one finite `unsupported_language` result and produce no symbols or edges; they
are not parsed by a guessed fallback. A mixed snapshot, an unsupported file, a
parser failure, or any digest/bound violation rejects the entire build before
any row or audit event is committed; partial builds are never exposed.

## V3.0 bounded code index

V3.0 adds explicit, storage-owned operations in a later implementation:

- `create_code_index(CodeIndexBuildRequest)` accepts one validated source
  snapshot and creates an immutable build;
- `list_code_index_builds(CodeIndexBuildListRequest)` uses deterministic keyset
  pagination bound to project and workspace-root digest;
- `get_code_index(CodeIndexLookupRequest)` reads one exact build without latest
  substitution; and
- `read_code_file_facts(CodeFileFactsRequest)` returns exact file metadata,
  parser status, symbol spans, and digests without raw-source persistence.

Every build has a UUID, project/task scope, source-manifest digest,
workspace-root digest, parser-profile ID, bounded counts, created timestamp,
and canonical build digest. A project-scoped build has a null task ID; a
task-scoped build has one canonical task ID and must match that task's exact
workspace-root digest. The generated UUID and created timestamp are not part
of the content digest, so identical input produces the same canonical build
digest even when it is indexed again. Builds are append-only and immutable.
Re-indexing creates a new build record; it never updates historical files,
symbols, or edges.

The list cursor carries the exact project ID, workspace-root digest, and last
`(created_at, build_id)` key plus a persisted build-digest anchor. A cursor is
accepted only for that scope and anchor; absent, cross-scope, stale, or
tampered cursors return finite `CURSOR_SCOPE_MISMATCH` or
`CURSOR_ANCHOR_MISMATCH` failures and never fall back to a latest build.

The database schema version becomes `5` only after `0005_code_intelligence.sql`
commits all four tables and its readiness inventory atomically. A failed
upgrade leaves schema 4 and all earlier migration bytes unchanged.

The proposed additive migration is `0005_code_intelligence.sql`. It must be
applied in one transaction with exact schema/readiness checks and rollback to
schema 4 on every failure. Candidate tables are:

- `code_index_builds` (one row per immutable project/task-scoped build);
- `code_index_files` (one row per manifest file, keyed by build and file ID);
- `code_index_symbols` (one row per canonical symbol, keyed by build and
  symbol ID); and
- `code_index_edges` (one row per canonical typed edge, keyed by build and
  edge ID).

The build row stores scope, project/task identity, workspace-root and parser
profile, source-manifest/symbol/edge digests, counts, and the content build
digest. File rows store only path, byte length, content digest, language,
parser status, and a file digest. Symbol rows store kind, qualified name,
parent symbol ID, start/end line and UTF-8 column spans, and a symbol digest.
Edge rows store kind, source/destination symbol IDs, source file ID, span,
certainty, and an edge digest. Every child row carries the build ID and exact
foreign keys; unique constraints prevent duplicate IDs and cross-build joins.
All four tables have immutable UPDATE/DELETE triggers, named indexes have
explicit `ORDER BY` parity with the public ordering, and one bounded
`code.index_built` audit event records each successful build. The migration
must freeze this object inventory and its trigger/index names before coding;
no prior migration may be edited.

The canonical content digests are defined before implementation: the file
digest covers its path, bytes, language, and parser profile; the symbol digest
is the ordered SHA-256 of canonical symbol rows; the edge digest is the ordered
SHA-256 of canonical edge rows; and the build digest covers scope, source
manifest, parser profile, all three child digests, and counts. Generated UUIDs,
timestamps, and audit-event IDs are excluded from these content digests.

The exact columns, constraints, indexes, foreign keys, immutable triggers, and
readiness inventory must be frozen before V3.0 implementation. No prior
migration may be edited.

## V3.1 symbols and relationships

Symbol IDs are canonical hashes over the source-manifest digest, file path,
qualified name, kind, and source span; this keeps repeated identical input
deterministic without using a generated build UUID. The initial symbol kinds
are module, class, function, async-function, method, import binding, assignment
binding, and parameter.
Each symbol stores only bounded metadata and source line/column spans.

Relationship edges are explicit and typed. The initial syntactic edge kinds are
`contains`, `imports`, `defines`, `references`, and `inherits`. `contains` is
the AST lexical parent relation; `imports` records only the textual import
target; `defines` records a binding that creates a local symbol; `references`
resolves only an unambiguous lexical binding in the same build; and `inherits`
records an exact AST base that resolves to one symbol in the same build. No
filesystem/module search is performed. Each edge binds source/destination
symbol IDs, source file ID, source span, and a deterministic certainty value
(`syntactic`). Dynamic dispatch, reflection, generated code, ambiguous names,
and unresolved imports are represented as bounded omissions or finite
unsupported results, never guessed edges.

Within a build, symbols and edges sort by unsigned UTF-8 canonical keys. Their
ordered digests are stored and rechecked on reopen. Duplicate IDs, dangling
edges, wrong-build references, span inversions, parser-profile drift, and
content-digest drift fail closed.

## V3.2 bounded impact analysis

`analyze_code_impact(ImpactAnalysisRequest)` accepts one exact build ID, one or
more exact symbol/file roots, direction (`forward` or `reverse`), edge-kind
allowlist, and explicit node/depth limits. Roots are canonicalized by
`(node_kind, node_id)` and the edge allowlist is sorted before validation;
duplicates are rejected. It performs a deterministic bounded BFS over the
immutable graph and returns:

- exact visited symbol/file IDs and depths;
- ordered traversed edges;
- omitted candidate count and finite omission reason when a bound is reached;
- source build and graph digests; and
- a canonical result digest.

The operation never chooses a newer build, reads current files, changes tasks,
executes code, or emits a recommendation. Cross-project roots, missing
symbols, graph corruption, scope mismatch, and limit violations map to finite
domain failures. The queue and outgoing edges are ordered by depth, node kind,
node ID, edge kind, and edge ID. `MAX_IMPACT_DEPTH`, `MAX_IMPACT_NODES`, and
`MAX_IMPACT_EDGES` are hard upper bounds; a depth omission counts distinct
eligible candidates beyond the allowed depth, while node/edge omissions count
distinct candidates rejected at the corresponding bound. Cycles are handled
by a canonical visited set and cannot cause unbounded work.

## V3.3 mechanical bounded code context

`build_code_context(CodeContextRequest)` accepts one exact build, a bounded
ordered root set, an impact result or explicit symbol set, and item/byte limits.
It selects already-indexed symbol facts, relationship facts, file spans, and
digests using a deterministic lexicographically maximal fitting rule. It emits
a separate `CodeContextPacket` schema 1 with exact item order, byte count,
candidate count, and omission records.

`CodeContextPacket` is not a new `ContextPacket` schema. Existing V2 packet
factories, bytes, digests, and recovery manifest schema remain unchanged. V3
does not construct prompts, call a model, summarize code, embed code, or
automatically attach the result to a task. Raw source excerpts remain caller-
authorized and ephemeral; persisted V3 rows contain spans and digests only.

The code-context candidate order is fixed as root symbols, selected symbol
facts, relationship facts, and file-span facts, each internally ordered by
root rank, kind, canonical path, span, and ID. The fitting objective is the
lexicographically maximal tuple `(included_root_count, included_symbol_count,
included_edge_count, included_span_count)` subject to the item and byte
limits; ties use the canonical candidate order. The packet records exact
candidate count and at most one omission per category using finite
`item_limit`, `byte_limit`, or `candidate_limit` reasons. Packet byte counts
include the complete canonical wrapper, not a Python representation. No raw
source bytes or semantic summary is needed to reconstruct the packet.

## Contracts and failure behavior

Public V3 contracts use frozen dataclasses/enums and exact fields under the
narrow-waist contract module. Proposed concepts are `CodeSourceSnapshot`,
`CodeIndexBuild`, `CodeFileFact`, `CodeSymbol`, `CodeEdge`, `ImpactResult`,
`CodeContextItem`, `CodeContextPacket`, and bounded omission/failure values.

Failure precedence is explicit and finite: invalid scope, invalid path or
snapshot, byte/count bound, unsupported language, parser failure, digest drift,
missing exact build, graph corruption, cursor scope/anchor mismatch, and
context-limit omission. The finite public codes are
`INVALID_SCOPE`, `INVALID_SNAPSHOT`, `BOUND_EXCEEDED`,
`UNSUPPORTED_LANGUAGE`, `PARSE_FAILED`, `DIGEST_MISMATCH`, `BUILD_NOT_FOUND`,
`GRAPH_CORRUPTION`, `CURSOR_SCOPE_MISMATCH`, `CURSOR_ANCHOR_MISMATCH`,
`IMPACT_LIMIT`, and `CONTEXT_LIMIT`; an operation returns the first applicable
code in that order and never mixes a later code into the same result. No
exception text, path, source bytes, or caller credential may escape a bounded
public error.

## Security and persistence requirements

- SQLite foreign keys, busy timeout, WAL/DELETE fallback, explicit
  transactions, immutable migrations, and append-only event history remain
  mandatory.
- Source bytes are validated in memory and are not persisted by V3.0.
- Every mutable input is bound to project, workspace-root digest, build ID, and
  source manifest digest before storage or analysis.
- Reopen readiness checks exact V3 object inventory, migration checksums,
  build/file/symbol/edge reachability, digest equality, FK integrity, and
  trigger invariants. Failure leaves the prior schema intact during upgrade.
- No broad filesystem scan, symlink resolution, shell command, network request,
  model call, or automatic repair is permitted.

## Verification matrix

The documentation-only plan must freeze tests before implementation. The later
V3 implementation must cover at least:

1. canonical path, UTF-8, byte/count, duplicate, digest, and parser-profile
   boundaries;
2. Python AST definitions/imports/relationships, unsupported syntax/language,
   deterministic symbol/edge IDs and order;
3. schema-4-to-5 migration atomicity, exact object inventory, rollback,
   immutable migration identities, FK and trigger guards;
4. reopen/restart, repeated build, duplicate build, corrupted digest, dangling
   symbol/edge, wrong-build, and orphan-row failures;
5. keyset pagination scope and durable-anchor misuse;
6. impact cycles, direction, edge allowlists, depth/node bounds, and exact
   omission semantics;
7. code-context byte/item/candidate fitting, deterministic packet bytes, and
   no-source/no-model/no-latest fallback behavior; and
8. negative-capability scans proving no MCP transport, shell/subprocess, model,
   network, embedding, delegation, or dependency was added.

The planning branch runs the existing accepted 255-test suite, compileall,
`git diff --check`, a documentation allowlist, and `git fsck --full`. It does
not add runtime files, tests, migrations, dependencies, or deployment.

## Planning handoff

This candidate changes only the V3 plan and factual state/architecture
documentation. After exact plan acceptance, a separate documentation closeout
will record the accepted SHA. Only then may the user authorize one V3 slice for
implementation. No V3 runtime follows automatically from this plan.
