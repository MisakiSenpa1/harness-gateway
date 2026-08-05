# Codex Plan: V2 Durable Capability Layer

Status: accepted

Change origin: `codex-bootstrap`

Review status: `accepted`

Implementation authorized: `v2.3-only`

V2.0 implementation status: `accepted` at `1b5a089b4395dee4d04f9dbe50f89f2e8dcdf732`

V2.1 plan review status: `accepted`

V2.1 accepted substantive candidate: `9bae07eb4dc91a7722b0d17ce50a26484b4b4dd4`

V2.1 implementation review status: `accepted`

V2.1 accepted implementation commit: `3684f5176fa48fed7bc3a4b91db6f1e6cd120887`

V2.1 merge status: `merged`

V2.1 implementation scope: `v2.1-only`

V2.2 plan review status: `accepted`

V2.2 accepted substantive candidate: `0f751bbdd972a9921f2d41485be7e0ce3325eba1`

V2.2 implementation review status: `accepted`

V2.2 accepted implementation commit: `79c832388e0cc13bf71db0828d980eaf8a529993`

V2.2 merge status: `merged`

V2.2 implementation branch: `task/v2-skill-registry`

V2.2 implementation base: `985b3e0f51d679f3de00734f15037f8f14a6cb5b`

V2.3 plan review status: `accepted`

V2.3 accepted substantive candidate: `650c4906fad66efd2bfd9dab457f475a684e31d9`

V2.3 predecessor plan review: `changes_requested` at
`9808357be2007ddb2144f739acc392fd7a5ce19e`; linear documentation correction
`511c7b3a92f874718fae231bcae001833f9ce9d0` and follow-up
`c050aa4450d57e64d631c0b084796a39104ee639` were reviewed with one remaining P1
each; accepted candidate `650c4906fad66efd2bfd9dab457f475a684e31d9` resolves
the final event content-digest precedence finding

V2.3 dedicated plan: `docs/exec-plans/active/v2-cross-session-recovery.md`

V2.3 implementation authorized: `v2.3-only` by the user after the accepted
documentation closeout on 2026-08-04

V2.3 plan closeout review status: `accepted` at
`23653056b053c76496fbff68824c13fdb0d48300`

V2.3 implementation branch: `task/v2-cross-session-recovery`

V2.3 implementation review status: `accepted`

V2.3 accepted implementation commit:
`b4166d30e9190f98c9210266c007f0f0e37e045b`

V2.3 documentation closeout: `aa78b7104adc117a4e2852aab3509093daa0c07f`

V2.3 closeout review status: `accepted`

V2.3 permanent-ref state synchronization: `9e55d3ba9503e4e2531c0e3514191632dcb5fc62`

V2.3 merge status: `merged`

Experiment eligible: `false`

Planning base: `51ebd38485d28a98ac00973b7ff96ebc30554c36`

## Purpose

Define V2 as a durable, deterministic capability layer built on the accepted
V1.0 persistent core. This document plans four incremental slices:

```text
V2.0 deterministic context foundation
  -> V2.1 Memory Service
  -> V2.2 Skill Registry
  -> V2.3 cross-session recovery
```

Each slice must be implemented on its own future `task/*` branch, reviewed
independently, and accepted before the next slice starts. ChatGPT has accepted
this planning document, but that acceptance does not itself authorize
implementation, permanent-branch merge, deployment, or creation of an
experiment reference. Those remain separate user decisions. No V2 capability
was implemented at the original planning base; V2.0 was subsequently
authorized, implemented, reviewed, and accepted at `1b5a089b4395dee4d04f9dbe50f89f2e8dcdf732`.
ChatGPT accepted the substantive V2.1 plan at
`9bae07eb4dc91a7722b0d17ce50a26484b4b4dd4`. The user subsequently authorized
V2.1-only implementation. The historical `task/v2-memory-service` branch was
accepted at `3684f5176fa48fed7bc3a4b91db6f1e6cd120887` and deleted after the
accepted fast-forward. No experiment reference or deployment was created.
ChatGPT later accepted the substantive V2.2 plan at
`0f751bbdd972a9921f2d41485be7e0ce3325eba1`; the user separately authorized
V2.2-only implementation. ChatGPT Web accepted the linear implementation at
`79c832388e0cc13bf71db0828d980eaf8a529993`; the permanent refs carry its
accepted closeout history. No experiment reference or deployment was created.
The user subsequently authorized planning and V2.3-only implementation. The
dedicated V2.3 plan was accepted at
`650c4906fad66efd2bfd9dab457f475a684e31d9`; its documentation closeout is
accepted at `23653056b053c76496fbff68824c13fdb0d48300`; the accepted runtime
implementation is present on the dedicated task branch, and its
documentation-only closeout was accepted at
`aa78b7104adc117a4e2852aab3509093daa0c07f`; the permanent refs now carry the
post-closeout state synchronization through
`9e55d3ba9503e4e2531c0e3514191632dcb5fc62`.

The original roadmap has no V2.4 slice. The next phase is the separate
documentation-only V3 Code Intelligence plan at
`docs/exec-plans/active/v3-capability-layer.md`, on
`task/v3-capability-plan` from exact base
`9e55d3ba9503e4e2531c0e3514191632dcb5fc62`. It is pending ChatGPT Web review;
no V3 runtime is authorized by this umbrella plan.

## Required reading

Before any V2 slice is authorized or implemented, read:

1. `AGENTS.md`
2. `research/PROJECT_STATE.md`
3. `research/DEVLOG.md`
4. `docs/architecture/ARCHITECTURE.md`
5. `docs/architecture/V1_CORE.md`
6. `docs/decisions/ADR-0001-frozen-architecture.md`
7. `docs/decisions/ADR-0002-narrow-waist.md`
8. this execution plan

## Frozen constraints

All V2 slices preserve these decisions:

1. ChatGPT Web / Mobile is the only primary reasoning and decision Agent.
2. Harness Gateway is deterministic and model-free.
3. Coding Tools MCP remains the sole coding execution backend.
4. Harness Gateway does not reimplement read, edit, shell, Git, PTY, command
   sandboxing, or workspace-security tools.
5. Pi and Hermes Agent loops remain outside the primary path.
6. Delegation remains disabled until V4.
7. There is no second model loop.
8. V2 planning and acceptance do not imply production deployment.
9. V1 task, event, health, migration, and append-only guarantees remain
   compatible and authoritative.
10. V2 uses the Python standard library and SQLite facilities already available
    through `sqlite3`; this plan authorizes no package dependency.

The user explicitly authorized V2.0 after ChatGPT accepted this plan, later
authorized V2.1-only and V2.2-only after their dedicated designs were accepted,
and on 2026-08-04 authorized planning and V2.3-only implementation. The user-
authorization condition for V2.3 is satisfied. ChatGPT Web accepted the
dedicated V2.3 substantive plan at
`650c4906fad66efd2bfd9dab457f475a684e31d9` and the implementation at
`b4166d30e9190f98c9210266c007f0f0e37e045b`; the documentation-only closeout
`aa78b7104adc117a4e2852aab3509093daa0c07f` is accepted; the current permanent
ref state is the later synchronization
`9e55d3ba9503e4e2531c0e3514191632dcb5fc62`.

## Slice and branch discipline

The historical V2.0 branch record and future planning labels are:

| Slice | Branch record or planning label | Required accepted input |
| --- | --- | --- |
| V2.0 | historical `task/v2-context-foundation`, deleted after accepted fast-forward | accepted at `1b5a089b4395dee4d04f9dbe50f89f2e8dcdf732`; commit remains reachable from `main`, `stable`, and `bootstrap/codex` |
| V2.1 | historical `task/v2-memory-service`, deleted after accepted fast-forward | accepted at `3684f5176fa48fed7bc3a4b91db6f1e6cd120887` |
| V2.2 | accepted review branch `task/v2-skill-registry`, retained by server no-delete policy | accepted at `79c832388e0cc13bf71db0828d980eaf8a529993` from exact plan closeout `985b3e0f51d679f3de00734f15037f8f14a6cb5b` |
| V2.3 | accepted review branch `task/v2-cross-session-recovery`, retained by server no-delete policy | accepted at `b4166d30e9190f98c9210266c007f0f0e37e045b` from exact plan closeout `23653056b053c76496fbff68824c13fdb0d48300` |

The V2.3 planning branch is documentation-only and its substantive plan is
accepted at `650c4906fad66efd2bfd9dab457f475a684e31d9`; its documentation
closeout was accepted at `23653056b053c76496fbff68824c13fdb0d48300`. The
implementation branch now contains the accepted implementation and final
closeout history; `main`, `stable`, and `bootstrap/codex` point to the
post-closeout state synchronization
`9e55d3ba9503e4e2531c0e3514191632dcb5fc62`. The deleted V2.0/V2.1 names are
historical.
During implementation, Desktop Codex works only in the authorized task branch
and its worktree. It never changes worktree topology, merges, or force-pushes.
A permanent-ref fast-forward is a separate atomic closeout action that requires
explicit user authorization and acceptance of the exact documentation-only
closeout SHA.

## Module boundaries

The following boundaries are proposed for V2. A slice creates only the modules
it needs after that slice is authorized.

| Module | Planned responsibility | Prohibited responsibility |
| --- | --- | --- |
| `core/contracts.py` | Frozen public value objects, enums, and structured domain failures required by the accepted slice | SQL rows, transport payloads, model messages, or speculative post-V2 APIs |
| `core/context.py` | Read a consistent task/event/capability snapshot and assemble a bounded `ContextPacket` | Model calls, summarization, semantic compression, transport, or tool execution |
| `memory/store.py` | Create, read, and optimistically revise scoped memories through a storage interface | Raw connection exposure, reflection, autonomous memory writes, or vector storage |
| `memory/search.py` | Normalize lexical queries and perform bounded deterministic FTS5 filtering | Embeddings, network search, implicit SQL/FTS query syntax, or model ranking |
| `skills/loader.py` | Read and validate bounded UTF-8 `SKILL.md` documents from configured roots | Download, install, import, execute, or grant permissions |
| `skills/registry.py` | Resolve validated descriptors and immutable snapshots in deterministic order | Plugin execution, dependency installation, or directory discovery outside configured roots |
| `core/recovery.py` | Persist and resolve bounded reference manifests and reconstruct packets after restart | Generated summaries, best-effort substitution, task planning, or Agent continuation |
| `storage/` | Private migrations, transactions, repository queries, FTS tables, and integrity checks | Cross-module business rules or a public raw SQLite connection |

`server.py` remains the offline health entrypoint during V2. No MCP server,
Coding Tools MCP client, Tool Broker, network listener, or model adapter is
added by any slice in this plan.

Business modules communicate through public contracts and repository
interfaces. They must not query another module's private tables or import its
private SQLite implementation.

## Proposed contracts

These are design candidates to freeze at the pre-implementation checkpoint for
the slice that first needs them. They do not exist at the planning base. All
persisted identifiers, text, timestamps, enums, versions, and digests must be
validated at construction and again when read from storage.

### V2.0 context contracts

- `ContextSourceKind`: the finite V2 source kinds `task`, `event`, `memory`,
  and `skill`. V2.0 emits only task and event items.
- `ContextProvenance`: source kind, stable source identifier, source version or
  event sequence, and lowercase SHA-256 content digest. Filesystem-backed
  sources also carry a normalized, bounded source-relative locator; absolute
  discovery roots are configuration, not packet content.
- `ContextItem`: immutable provenance, an allowlisted content type, and bounded
  UTF-8 text. Task and event items use canonical JSON text; memory and skill
  items use their validated persisted text when their slices are accepted.
- `ContextOmission`: source kind, deterministic omitted-item count, first
  omitted stable reference, and a finite reason such as `item_limit` or
  `byte_limit`. Omission is reported and is never a silent fallback.
- `ContextPacket`: packet schema version, task ID and task version, event
  watermark, ordered immutable items, ordered omissions, and a lowercase
  SHA-256 digest of the canonical packet representation. It has no generated
  timestamp, random packet ID, prompt, or model output.

The digest is computed over canonical UTF-8 serialization with the digest field
omitted. Tuples or equivalent immutable collections are used at public
boundaries so callers cannot mutate a validated packet in place.

V2.0 has no model calls, no LLM summarization, no semantic compression, and no
MCP transport.

### V2.1 memory contracts

- `MemoryScope`: `project` or `task`.
- `MemoryProvenance`: immutable origin task ID, optional origin event ID,
  bounded actor, bounded source label, and creation timestamp.
- `MemoryRecord`: canonical lowercase UUID, normalized project root, scope,
  optional scope task ID, immutable provenance, current optimistic version,
  bounded title/body/tags, content digest, and created/updated timestamps.

Project scope is the exact normalized workspace root. Task scope additionally
requires an existing task whose workspace root matches the project scope.
Creation identity consists of memory ID, project root, scope, scope task ID,
provenance, and creation timestamp; it never changes. `MemoryProvenance.actor`
is the single canonical creator identity; no separate duplicate `creator` field
is proposed. An update may replace only title, body, and tags, must supply
`expected_version`, appends an immutable revision, increments the version
exactly once, updates the search index, and appends a bounded audit event in one
transaction. V2.1 has no hard delete or scope-changing operation.

V2.1 has no embeddings, no vector database, and no reflection Agent or memory
Agent.

The concrete V2.1 proposal is
`docs/exec-plans/active/v2-memory-service.md`. It freezes initial revision
version `1`, one current-version optimistic pointer, exact operation-task
attribution, additive `0002_memory.sql`, fail-closed external-content FTS5, and
an explicit schema-2 memory-context operation while preserving schema-1
task/event builds. ChatGPT accepted that substantive plan at
`9bae07eb4dc91a7722b0d17ce50a26484b4b4dd4`; ChatGPT subsequently accepted the
separately authorized V2.1-only implementation at
`3684f5176fa48fed7bc3a4b91db6f1e6cd120887` with this capability and migration.

The packet-version compatibility surface is explicit:

```text
CONTEXT_PACKET_SCHEMA_VERSION = 1
MEMORY_CONTEXT_PACKET_SCHEMA_VERSION = 2
SUPPORTED_CONTEXT_PACKET_SCHEMA_VERSIONS = (1, 2)
LATEST_CONTEXT_PACKET_SCHEMA_VERSION = 2
```

The accepted `ContextPacket.create(...)` and
`ContextService.build_context(task_id)` always remain schema 1 with unchanged
canonical bytes and digests. Only a separately named memory-aware factory and
`build_context_with_memory(...)` may create schema 2. A version-routed parser
accepts exactly versions 1 and 2 and rejects every unknown version; the latest
constant never redirects either existing API.

### V2.2 skill contracts

- `SkillScope`: `repository` or `administrator`.
- `SkillPermission`: a validated declaration from a finite identifier
  allowlist. A declaration is metadata only and grants no runtime permission.
- `SkillDescriptor`: deterministic snapshot ID, name, strict semantic version,
  description, scope, normalized source-relative path, ordered permission
  declarations, source-content digest, and validated Markdown content.

The snapshot ID is a lowercase SHA-256 digest over scope, normalized
source-relative path, validated metadata, and exact normalized UTF-8 content.
A changed document therefore cannot masquerade as an existing immutable
snapshot. Reuse of the same source/name/version with different content is a
structured version conflict rather than an implicit replacement.

V2.2 has no automatic download, no automatic installation, no arbitrary Python
plugin loading, and no automatic execution.

### V2.3 recovery contracts

- `RecoveryReference`: ordinal, source kind, source ID, source
  version/sequence, and content digest. It contains no generated summary or
  executable payload.
- `RecoveryManifest`: canonical lowercase manifest UUID, task ID/version,
  workspace digest, event count/watermark, exact packet schema, ordered
  included-item references, complete original omissions, expected packet
  digest, audit identity, canonical manifest digest, manifest schema version,
  and creation timestamp.

The dedicated V2.3 plan additionally snapshots the exact mutable task item for
each captured task version. Events, Memory revisions, and Skill observations/
snapshots remain in their accepted immutable source tables. Task snapshots,
manifests, references, omissions, and audit events are append-only. Recovery
resolves exact versions and returns only when both canonical manifest and
reconstructed packet digests match.

## Deterministic and bounded behavior

For an identical validated storage snapshot, configured roots, explicit query,
and limit set, V2 must produce byte-identical canonical results.

### Context assembly

V2.0 opens one consistent SQLite read transaction, reads the task and event
watermark, and selects candidate items in this order:

1. the task record;
2. events by database `sequence ASC`;
3. task-scoped then project-scoped memory results in the ordering defined by
   V2.1; and
4. repository then administrator skill snapshots in the ordering defined by
   V2.2.

Only the categories implemented by the accepted slice participate. The task
item is mandatory. Other items are included whole until an item or packet limit
would be exceeded. Content is never sliced, summarized, semantically compressed,
or rewritten. Excluded candidates produce deterministic `ContextOmission`
entries. A single source that violates its own source limit is an error rather
than an omission.

V2.0 freezes these maximums:

| Value | Limit |
| --- | ---: |
| items in one packet | 256 |
| one item content | 65,536 UTF-8 bytes |
| complete canonical packet | 262,144 UTF-8 bytes |
| omission groups | 4 |
| event candidates examined per build | 1,000 |

The complete packet size includes all metadata and omission records. Size is
measured after canonical UTF-8 serialization. Limit values are constants in
V2.0; a later change requires a reviewed contract/schema version.

The accepted V2.0 behavior is: when more than 1,000 events exist, the service
emits a separate `candidate_limit` `ContextOmission` with exact
count `N - 1000` and the 1,001st event ID/sequence as the first omitted
reference. The first 1,000 candidates still use exactly one nonoverlapping
`item_limit` or `byte_limit` omission when required. Silent truncation is
prohibited and tested. Exact candidate contracts and algorithms are documented
in `docs/architecture/V2_CONTEXT.md`.

The candidate schema-2 memory-aware operation constructs one complete packet
directly from the raw immutable snapshot; it never finalizes schema 1 and then
appends memory. It validates every examined event and selected memory, then
selects the lexicographically maximal
`(included_event_count, included_memory_count)` pair. For each event count,
starting at the accepted maximum, it computes the largest memory prefix allowed
by the remaining item slots and tests memory counts downward using complete
real packet bytes. If no memory prefix, including zero, fits because mandatory
metadata is still too large, it removes one event and restarts memory selection
from the new maximum. It never removes an event merely to include memory, and
never permanently discards memory before a later required event backoff.

Every tested pair includes all event omissions, the exact memory suffix
omission, schema-2 positions, unsigned canonical JSON, the digest, and final
canonical JSON. Omission reasons are recomputed from the returned pair:
when memory remains omitted, `item_limit` requires that the included prefix
equal the final item-slot maximum and that maximum be below the selected count;
`byte_limit` requires a smaller prefix forced by complete packet bytes. Any
byte-driven event reduction is likewise `byte_limit`. If the task plus mandatory
omission metadata cannot fit even at zero events, the operation raises
`ContextPacketTooLargeError`; no source disappears silently.

Schema-2 omission positions are fixed: an event item/byte omission starts at
`included_event_count`, an event candidate omission starts at `1000`, and a
memory item/byte omission starts at `included_memory_count`. The memory omitted
count is exactly `selected_memory_count - included_memory_count`; all accepted
V2.0 event watermark, count, endpoint, and sequence-gap invariants remain in
force.

### Memory filtering and search

V2.1 freezes these maximums:

| Value | Limit |
| --- | ---: |
| memory title | 512 UTF-8 bytes |
| memory body | 32,768 UTF-8 bytes |
| tags per memory | 32 |
| one normalized tag | 128 UTF-8 bytes |
| lexical query | 1,024 UTF-8 bytes |
| search result limit | 1 through 100 |

Search is lexical and offline. Input is normalized with Unicode NFKC,
case-folding where applicable, bounded whitespace normalization, and escaping
that prevents callers from injecting raw FTS syntax. SQLite FTS5 with the
`unicode61` tokenizer indexes Latin/text tokens. A deterministic Python
standard-library tokenizer also emits separated CJK unigrams and overlapping
bigrams into a dedicated indexed field; the same tokenizer processes queries.
This provides CJK-compatible lexical matching without embeddings or an
external tokenizer.

FTS5 selects the candidate set but does not supply an implicit order. Results
are ordered by exact scope match (task before project), current revision
timestamp descending, and memory ID ascending. All filters are explicit and
parameterized. If FTS5 is unavailable, initialization/search raises a
structured capability error; there is no silent `LIKE`, full-scan, vector, or
network fallback.

The accepted V2.1 plan additionally freezes a 1,000-row eligible-candidate
ceiling, exact tag normalization, AND token semantics, external-content current
projection, and complete memory revision JSON for explicit schema-2 context.

Before V2.1 search becomes ready, fresh/upgraded/repeated initialization and
close/reopen verification run the external-content FTS5 `integrity-check` with
`rank = 1`, comparing the index against its current projection table. A bounded
no-result MATCH remains a separate capability smoke test, not an integrity
proof. Any rank-1 SQLite failure maps by call site to finite
`fts_integrity_failed`, returns no result, performs no repair or fallback, and
does not rewrite established schema/migration state.

### Skill discovery and loading

V2.2 reads only explicitly configured administrator roots and explicitly
configured repository-relative roots resolved beneath the task workspace. It
does not search home directories or global installation locations as a
fallback.

| Value | Limit |
| --- | ---: |
| `SKILL.md` files considered per registry build | 256 |
| recursive discovery depth below one configured root | 8 |
| one `SKILL.md` file | 65,536 UTF-8 bytes |
| skill name | 128 UTF-8 bytes |
| semantic version text | 64 UTF-8 bytes |
| description | 2,048 UTF-8 bytes |
| permission declarations | 32 |
| one permission identifier | 128 UTF-8 bytes |
| normalized source-relative path | 4,096 UTF-8 bytes |

Documents must be UTF-8 and use a documented restricted YAML-front-matter
subset: explicit `---` delimiters, allowlisted flat scalar keys, and bounded
scalar lists. Anchors, aliases, tags, nested mappings, executable values, and
unknown permission identifiers are rejected. This subset is parsed without a
third-party YAML package. Versions use a strict SemVer 2.0 shape; no dependency
resolution is performed.

Containment is checked after path resolution. Symlink, junction, reparse-point,
case-fold, or normalization ambiguity that could escape a configured root is a
structured boundary failure. Valid documents are ordered by scope priority
(repository before administrator), normalized source-relative UTF-8 path, name,
version, and snapshot ID. Duplicate identities and same-version/different-digest
documents fail explicitly; there is no shadowing by discovery order.

Loading validates and snapshots text. It never downloads, installs, imports,
executes, or invokes the instructions in a skill.

Configured administrator skill roots are read-only inputs. V2 may read and
snapshot validated documents into its own SQLite state, but it must not create,
modify, delete, install, or otherwise write skill files in those roots.

### Recovery

V2.3 considers `created`, `active`, and `blocked` tasks recoverable and orders
them by creation timestamp then task ID. A successful context build may append
a bounded recovery manifest only after all references and omission anchors have
been revalidated and an indexed, task-scoped at-most-1,001-event prefix proves
exact included/omitted ranks in the write transaction. Event-row and event-
omission-anchor failures inside that horizon use `event_horizon_mismatch`;
Memory/Skill omission-anchor failures retain their dedicated codes. Persisted
manifest/reference/omission contract or canonical manifest-digest corruption
remains `manifest_corruption`; after a successful event-horizon proof,
included event content-digest drift is `reference_digest_mismatch` and is
ordered before Memory/Skill reference and omission-anchor failures. Task-list
cursors bind project-root digest, creation time, and task; manifest-list
cursors bind task and audit sequence, and both require durable anchor
validation.

Recovery accepts an explicit manifest identity at its public boundary. V2.3 has
no implicit or latest-manifest operation.

After process restart, recovery:

1. loads the selected task and exact manifest;
2. resolves the recorded task version and proves task-scoped event prefix ranks,
   omission counts, and candidate boundary;
3. resolves exact memory revision versions and immutable skill snapshots;
4. verifies each content digest and the configured workspace boundary;
5. rebuilds using the same category and ordinal order; and
6. returns the packet only if its canonical digest matches the manifest.

There is no "latest available" substitution, omission of a missing reference,
filesystem search outside configured roots, or model-generated recovery
summary. A caller may explicitly request a new context build after handling a
recovery failure, but recovery never performs that fallback itself.

## Storage and migration strategy

V2 extends the V1 database only through ordered additive migrations. Applied
migrations remain immutable, checksummed, and fail closed when missing or
modified.

- **V2.0:** no migration. Context assembly reads V1 task/event repositories
  through new narrow repository queries and persists no packet.
- **V2.1:** candidate `0002_memory.sql` adds immutable memory identities,
  append-only versioned revisions, deterministic scope/query indexes, and the
  FTS5 index. Initial creation is identity-first inside `BEGIN IMMEDIATE`: a
  deferred composite FK permits revision 1 to follow the identity INSERT;
  identity INSERT triggers check only immutable identity facts; and a bounded
  precommit query checks the completed revision, canonical tags, unique current
  projection, version, and digests. Later updates insert revision/tags/
  projection before a pointer-UPDATE trigger checks the unit increment and
  matching child state. Identity, revision, pointer, FTS state, and audit event
  change atomically. Historical revisions remain addressable for recovery. All
  supported memory/projection/FTS writes use this owned storage path; external
  database mutation is unsupported and persisted damage is checked on the next
  initialization/reopen, without continuous background monitoring.
- **V2.2:** planned `0003_skill_snapshots.sql` adds immutable, append-only
  validated skill snapshots and provenance/digest indexes. The filesystem
  remains the discovery source; snapshot persistence is an audit/recovery copy,
  not installation or execution. Registry refresh never deletes an older
  snapshot.
- **V2.3:** planned `0004_recovery.sql` adds append-only task snapshots,
  manifests, ordered included-item references, and ordered exact omissions,
  bounded to ContextPacket limits, with task/audit foreign keys and mutation-
  prevention triggers. It copies no event, Memory, or Skill content.

Migration filenames assume no intervening accepted migration. If the accepted
baseline changes, the implementation plan must allocate the next contiguous
versions without renaming or editing any applied file. Every migration is
tested from a fresh database, from the immediately preceding accepted schema,
and after close/reopen. An error rolls back the entire migration transaction.

Memory revisions, skill snapshots, and recovery manifests are durable and may
grow. Automatic retention, compaction, vacuum policy, and deletion are not
introduced by V2. Storage documentation must quantify rows and UTF-8 limits,
and operators remain responsible for database backup and disk capacity.

## Failure behavior

Expected failures cross module boundaries as stable domain errors with a
finite reason code and bounded identifiers, not raw SQLite rows, tracebacks, or
unstructured best-effort results. At minimum, each slice must distinguish:

- invalid, oversized, noncanonical, or unsupported contract input;
- task, event, memory revision, skill snapshot, or manifest not found;
- optimistic memory-version conflict;
- context item/packet limit failure and explicit bounded omission;
- FTS5 unavailable or malformed lexical query;
- external-content FTS index/content integrity failure;
- skill metadata/version/permission conflict;
- configured-root containment or permission denial;
- persisted row, digest, FTS index, manifest, or reference corruption; and
- closed storage, transaction, and migration failures.

Corrupt or missing required state stops the operation. Security and permission
failures include the failed operation and safe configured-root/reference
identity. No slice silently broadens a path, drops a filter, changes a query
strategy, uses a newer record, or escapes the configured workspace.

V2.1 maps rank-1 external-content check failures to the finite
`MemorySearchStateError(fts_integrity_failed)` reason without exposing raw
SQLite error, SQL, memory, or token text. The original exception may be chained
for diagnostics. Readiness fails before any search result; no automatic rebuild,
empty-result substitution, or alternate search path is permitted.

## Security and operating constraints

- Implementation and tests must work while Coding Tools MCP operates in
  `trusted` mode.
- V2 must not require disabling Landlock.
- Core implementation and tests must not require root, `sudo`, `chown`, or host
  administration.
- Codex operates only in its authorized task branch and worktree.
- Permanent refs, worktree topology, system services, ownership, permissions,
  backups, and deployment are operator responsibilities.
- Security and permission failures are explicit, structured, and fail closed.
- No silent fallback may read or write outside the configured workspace or an
  explicitly configured administrator skill root.
- V2 does not modify Coding Tools MCP, its security policies, its service, or
  its deployment.
- Tests are offline and use bounded fixtures under an allowed worktree-local
  temporary root; they do not depend on network, home-directory, or privileged
  paths.
- Callers must not place secrets in tasks, events, memories, skills, context
  packets, manifests, logs, or test fixtures.

## Test strategy

Every slice adds deterministic standard-library `unittest` coverage, runs its
focused tests first, and then runs the complete offline suite. No test invokes
a model, network service, MCP transport, Coding Tools MCP client, Docker, root,
or host administration.

The minimum full verification for each future implementation candidate is:

```bash
python -m unittest discover -s tests -p 'test_*.py' -v
python -m compileall -q src tests
git diff --check
git status --short --branch
```

Tests must additionally prove:

- **V2.0:** immutable contract validation; canonical byte-for-byte output;
  consistent task/event snapshots; provenance; sequence ordering; item/count/
  packet bounds; whole-item omission metadata; and no model or MCP path.
- **V2.1:** project/task isolation; provenance and creation-identity
  immutability; optimistic updates; atomic revision/index/event writes;
  deterministic Latin and CJK queries; FTS syntax neutralization; explicit
  FTS5-unavailable behavior; valid rank-1 integrity checks plus missing/stale/
  orphan/corrupt index failures with no mutation/rebuild/fallback; a separate
  bounded MATCH smoke test; lexicographically maximal event/memory context
  prefixes with memory retry after required event backoff; final-state omission
  reasons; and close/reopen persistence.
- **V2.2:** configured-root discovery; deterministic ordering; restricted
  metadata and SemVer validation; file/count/depth bounds; duplicate/version
  conflicts; symlink/junction/path escape rejection; immutable snapshot
  persistence; permission failures; and proof that no file is executed,
  installed, or downloaded.
- **V2.3:** deterministic recoverable-task ordering; close/reopen
  reconstruction with an identical packet digest; exact historical memory and
  skill snapshot resolution; missing, changed, and corrupt references;
  workspace-boundary failures; and absence of generated summaries or silent
  fallback.

Each migration slice also tests fresh apply, repeated initialization, checksum
verification, rollback on failure, and upgrade from the immediately preceding
accepted schema. Environment capability failures are reported separately from
source regressions.

## Slice acceptance criteria

### V2.0 - Deterministic context foundation

Accepted at `1b5a089b4395dee4d04f9dbe50f89f2e8dcdf732` after proving:

- the narrow-waist `ContextPacket` family is reviewed, immutable, versioned,
  canonical, and explicitly bounded;
- task and event inputs are read from one consistent snapshot;
- provenance and ordering are complete and deterministic;
- byte/item exhaustion is visible and never performs partial semantic
  compression;
- focused and full offline tests pass in trusted-mode-compatible paths;
- no migration, model call, LLM summarization, semantic compression, MCP
  transport, or production deployment is introduced; and
- ChatGPT review accepts the candidate before V2.1 begins.

### V2.1 - Memory Service

Accepted only when:

- project and task scopes cannot leak across normalized workspace/task
  boundaries;
- creation identity and provenance are immutable, while content updates use
  optimistic versions and append-only revisions;
- SQLite identity, revision, FTS, and audit writes are atomic and recover after
  restart;
- bounded FTS5 Latin/CJK lexical search has explicit filters and stable tie
  ordering;
- FTS5 absence and corrupt index/state fail explicitly with no fallback;
- external-content index/content equality passes the rank-1 integrity gate
  before search readiness;
- there are no embeddings, vector database, reflection Agent, memory Agent, or
  additional model calls; and
- migration and candidate review are accepted before V2.2 begins.

### V2.2 - Skill Registry

Accepted only when:

- only administrator-configured or repository-local `SKILL.md` roots are
  discovered;
- metadata, strict versions, provenance, scope, permissions, digests, count,
  depth, paths, and file size are validated;
- loading and snapshot identity are deterministic across restart;
- missing, conflicting, unreadable, out-of-root, or changed-without-version
  sources fail explicitly;
- no automatic download, installation, arbitrary Python/plugin loading,
  permission grant, or automatic execution exists; and
- migration and candidate review are accepted before V2.3 begins.

### V2.3 - Cross-session recovery

Accepted only when:

- recoverable tasks and manifests are selected deterministically;
- task/event/memory/skill references include exact versions/sequences and
  digests;
- process close/reopen reconstructs the same bounded `ContextPacket` and digest;
- missing references, version drift, digest mismatch, corruption, and
  permission failures are structured and fail closed;
- no model-generated recovery summary, substitution, or second Agent/model
  loop exists; and
- the complete V2 offline suite and authoritative review pass without implying
  production deployment.

## Explicit V2 non-goals

V2 excludes:

- MCP server transport;
- a Coding Tools MCP client;
- Tool Broker implementation;
- production deployment or service management;
- code index or symbol graph;
- embeddings or vector search;
- automatic context compression or model summarization;
- Agent delegation;
- the Hermes Agent Loop;
- the Pi Agent Loop;
- additional model calls or a second model loop;
- network skill download or installation;
- arbitrary extension, plugin, or Python execution;
- workspace coding tools, shell, Git, PTY, or security reimplementation; and
- automatic retention, migration downgrade, or destructive cleanup.

## Rollback and compatibility expectations

- V1 contracts, rows, events, and `0001_core.sql` remain unchanged.
- Each V2 schema change is additive and receives a new migration and contract/
  manifest schema version where required.
- Rejection of an unmerged candidate means discarding its task branch and test
  databases; no permanent branch or production database is changed.
- Before applying an accepted migration to durable data, the operator takes a
  restorable database backup. There are no down migrations.
- After a V2 migration is applied, code that lacks that applied migration file
  is expected to fail closed under V1 checksum rules. Code rollback therefore
  also requires the matching migration sources or restoration of the
  pre-upgrade database; silent schema downgrade is not supported.
- A new reader must continue to read all valid V1 task/event data. New V2
  readers fail explicitly on unknown future contract or manifest versions.
- No slice changes the Coding Tools MCP protocol or security contract.

## Review checkpoints

1. **Plan review:** ChatGPT accepted this document. The user separately
   authorized V2.0, V2.1-only, and later V2.2-only implementation.
2. **V2.0 contract checkpoint:** completed and frozen by the explicit V2.0 authorization.
   Fields, canonical serialization, ordering, limits, failure codes, read
   snapshot, and exact item/byte/candidate omission semantics are documented in
   `docs/architecture/V2_CONTEXT.md` and covered by accepted tests.
3. **V2.0 candidate review:** completed; ChatGPT accepted the implementation,
   at `1b5a089b4395dee4d04f9dbe50f89f2e8dcdf732`. That checkpoint remains
   reachable after the later accepted V2.1 fast-forward.
4. **V2.1 plan and storage checkpoint:** completed; ChatGPT accepted the
   substantive plan in `docs/exec-plans/active/v2-memory-service.md` at
   `9bae07eb4dc91a7722b0d17ce50a26484b4b4dd4`. V2.1-only implementation is
   authorized. The accepted checkpoint covers its memory/revision/FTS schema,
   CJK fixtures, update transaction, limits, migration rollback, single
   canonical provenance actor, preserved schema-1 constants/APIs,
   identity-first/deferred-FK/precommit/pointer-trigger enforcement split,
   rank-1 external-content readiness gate, finite integrity failure, owned-write
   boundary, no-repair behavior, and
   raw-snapshot schema-2 lexicographic prefix search, memory restart after
   required event backoff, and final-state omission reasons before coding.
5. **V2.1 candidate review:** completed; ChatGPT accepted the implementation at
   `3684f5176fa48fed7bc3a4b91db6f1e6cd120887` after review of the migration,
   complete diff, restart tests, and storage/security impact. `main`, `stable`,
   and `bootstrap/codex` were fast-forwarded to that commit, and historical
   `task/v2-memory-service` was deleted. No experiment reference or deployment
   was created.
6. **V2.2 security checkpoint:** completed; the accepted plan froze discovery
   roots, restricted metadata grammar, SemVer, permission declarations, path
   containment, snapshot schema, and limits before coding. Administrator roots
   are read-only inputs: V2 may read and snapshot validated documents but never
   write skill files there.
7. **V2.2 candidate review:** completed; ChatGPT Web accepted implementation
   `79c832388e0cc13bf71db0828d980eaf8a529993` after bounded Linux traversal and
   refresh-write fixes. Trusted-mode Linux passed 232/232 with zero skips and
   targeted security/write checks passed 5/5. Windows passed 231 tests with one
   privilege-dependent native link skip. Permanent refs were fast-forwarded to
   the accepted closeout history; no experiment or deployment was created.
8. **V2.3 recovery checkpoint:** substantive plan accepted at
    `650c4906fad66efd2bfd9dab457f475a684e31d9`; documentation-only closeout
    accepted at `23653056b053c76496fbff68824c13fdb0d48300`; implementation
    `b4166d30e9190f98c9210266c007f0f0e37e045b` was accepted after the linear
    review fixes. The accepted design and implementation cover task snapshots,
    manifest/reference/omission schema, exact-version resolution, keyset
    discovery, corruption matrix, two digest layers, transaction bounds, and
    no-fallback behavior. Explicit manifest identity is mandatory; there is no
    default among multiple values. The exact documentation-only closeout
    closeout `aa78b7104adc117a4e2852aab3509093daa0c07f` was accepted and the
    permanent refs were atomically fast-forwarded. Experiment eligibility and
    production deployment remain separate decisions.

## Historical planning-task verification and handoff

This documentation-only planning task must run:

```bash
git diff --check
git status --short --branch
git diff --name-status bootstrap/codex...HEAD
```

Before later V2.1-only authorization, the completed planning task recorded:

```text
change_origin: codex-bootstrap
review_status: accepted
experiment_eligible: false
implementation_authorized: false
```

## Historical V2.0 accepted record and V2.1 accepted implementation state

The following record is historical; current V2.3 state is recorded above.

The user explicitly authorized only V2.0 implementation from reviewed baseline
`51baa86eeae4056835e0053cda34bcaae5d28ff8`. The historical implementation
branch `task/v2-context-foundation` was reviewed and accepted at
`1b5a089b4395dee4d04f9dbe50f89f2e8dcdf732`, then deleted after the accepted
fast-forward. The accepted commit remains reachable from `main`, `stable`, and
`bootstrap/codex`. That acceptance did not itself authorize later slices,
experiment creation, or production deployment.

```text
change_origin: codex-bootstrap
review_status: accepted
implementation_scope: v2.0-only
experiment_eligible: false
```

The documentation-only V2.1 plan on `task/v2-memory-plan` was accepted by
ChatGPT at substantive candidate
`9bae07eb4dc91a7722b0d17ce50a26484b4b4dd4`. The user subsequently authorized
V2.1-only implementation on the historical `task/v2-memory-service` branch
from exact base `176fb0df34d743370b39af41bca9e4bed99c4b19`. The implementation
was accepted at `3684f5176fa48fed7bc3a4b91db6f1e6cd120887`, fast-forwarded into
the permanent refs, and the historical branch was deleted. It remains
undeployed and was not frozen as an experiment. No dependency was added.
The V2.2 plan was subsequently accepted and V2.2-only implementation was
separately authorized. On 2026-08-04 the user authorized V2.3 planning and
V2.3-only implementation. ChatGPT Web accepted the substantive V2.3 plan at
`650c4906fad66efd2bfd9dab457f475a684e31d9` and the documentation-only
closeout at `23653056b053c76496fbff68824c13fdb0d48300`. The implementation is
accepted on `task/v2-cross-session-recovery`; at that historical checkpoint,
its documentation-only closeout candidate was under final Web review.

```text
change_origin: codex-bootstrap
plan_review_status: accepted
accepted_plan_candidate: 9bae07eb4dc91a7722b0d17ce50a26484b4b4dd4
implementation_authorized: v2.1-only
implementation_review_status: accepted
accepted_implementation_commit: 3684f5176fa48fed7bc3a4b91db6f1e6cd120887
merge_status: merged
implementation_scope: v2.1-only
experiment_eligible: false
```

## Historical V2.2 accepted implementation state

The documentation-only V2.2 Skill Registry plan was accepted by ChatGPT at
substantive candidate `0f751bbdd972a9921f2d41485be7e0ce3325eba1` and closed
out at `985b3e0f51d679f3de00734f15037f8f14a6cb5b`. The user separately
authorized V2.2-only implementation on `task/v2-skill-registry` from that exact
closeout. ChatGPT Web accepted the linear implementation at
`79c832388e0cc13bf71db0828d980eaf8a529993`; it adds only the frozen Skill
Registry and schema-3 context slice. `main`, `stable`, and `bootstrap/codex`
carry the accepted closeout history. It remains undeployed and was not frozen
as an experiment. V2.3 substantive planning is accepted at
`650c4906fad66efd2bfd9dab457f475a684e31d9`; the documentation closeout is
accepted at `23653056b053c76496fbff68824c13fdb0d48300`. The first
implementation candidate received six P1 and one P2 coverage finding; its
linear fix received four additional P1 boundary findings. Those are
superseded historical checkpoints; the accepted V2.3 implementation and its
closeout-review state are recorded in the current section above.

```text
change_origin: codex-bootstrap
plan_review_status: accepted
accepted_plan_candidate: 0f751bbdd972a9921f2d41485be7e0ce3325eba1
implementation_authorized: v2.2-only
implementation_present: true
implementation_review_status: accepted
accepted_implementation_commit: 79c832388e0cc13bf71db0828d980eaf8a529993
merge_status: merged
implementation_scope: v2.2-only
experiment_eligible: false
deployed: false
v2_3_authorized: v2.3-only-after-plan-acceptance
```

## V2.3 accepted implementation closeout state

The user-authorized V2.3-only implementation is accepted on
`task/v2-cross-session-recovery`, created from exact closeout
`23653056b053c76496fbff68824c13fdb0d48300`. The accepted implementation adds
only exact-reference cross-session recovery and additive schema 4 storage; the
documentation-only closeout `aa78b7104adc117a4e2852aab3509093daa0c07f` is now
on the permanent refs and does not alter any experiment ref. It remains
undeployed and does not add MCP transport, a model loop, delegation, live Skill
reads, FTS, or automatic continuation.

```text
change_origin: codex-bootstrap
plan_review_status: accepted
accepted_plan_candidate: 650c4906fad66efd2bfd9dab457f475a684e31d9
closeout_sha: aa78b7104adc117a4e2852aab3509093daa0c07f
permanent_ref_state_sha: 9e55d3ba9503e4e2531c0e3514191632dcb5fc62
implementation_authorized: v2.3-only
implementation_present: true
implementation_review_status: accepted
accepted_implementation_commit: b4166d30e9190f98c9210266c007f0f0e37e045b
closeout_review_status: accepted
implementation_scope: v2.3-only
merge_status: merged
experiment_eligible: false
deployed: false
runtime_impact: additive schema-4 recovery only
storage_impact: four recovery tables, six named indexes, twelve immutable triggers
security_impact: exact-source, bounded, fail-closed recovery validation
dependency_impact: none
production_impact: none
```
