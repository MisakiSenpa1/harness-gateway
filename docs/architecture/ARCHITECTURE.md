# Harness Gateway Architecture

## Target system topology (future)

```text
ChatGPT Web / Mobile
        |
        | MCP tools
        v
Harness Gateway MCP Server
        |
        +-- Core contracts
        +-- Task lifecycle
        +-- Single Policy Authority
        +-- Task capability leases
        +-- Append-only events
        +-- Context service
        +-- Memory and skills
        +-- Cross-session recovery
        +-- Tool broker
        +-- Optional disabled delegation
        |
        | MCP client
        v
Coding Tools MCP
        |
        v
Workspace and operating-system execution
```

This diagram represents the planned complete Harness architecture. It does not
represent the current accepted runtime: V1.0 has no MCP server or client, and
accepted V2.0 adds deterministic task/event context assembly. The accepted
V2.1 Memory Service and V2.2 Skill Registry are part of the accepted runtime
through `79c832388e0cc13bf71db0828d980eaf8a529993`. The accepted V2.3
exact-reference recovery implementation is
`b4166d30e9190f98c9210266c007f0f0e37e045b`, with documentation closeout
`aa78b7104adc117a4e2852aab3509093daa0c07f`. Accepted V3.0 implementation
`fe72aee0823d773f2af3110e9f8b816187f97e9d` has documentation closeout
`87592cad2c68288ff546972d4850a31542a9c583`. Accepted V3.1 implementation
`7047fd5d583da528d393f0f8398d67b874454303` has corrected closeout
`bfe277e28c94d1c94854c3be65811d0f8b0dd045`. Accepted V3.2 implementation
`06e7329764dbdcb7616bda311bc411bb8c03d7a7` has accepted closeout
`8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1`. ChatGPT Web separately accepted
V3.3 implementation `fd9489e6c689bea04e3c143680ff01f53a583d94` on
`task/v3-code-context` and documentation-only closeout
`3a5cb39c2d7cd72272a10ce06079eb3d65146eb6`. The later accepted post-V3 E0 execution-plane closeout is
`5c347341fdbfd70d731de1e1c2598368f38a16d3`; the E0-R authority-plan
closeout then advanced `main`, `stable`, and `bootstrap/codex` to
`b25cc7c476a76609b4051231a8da7a304d22c341`. These accepted slices add no MCP
transport, Tool Broker runtime, model, delegation, or deployment behavior.

In the target architecture, ChatGPT will remain responsible for reasoning,
planning, tool selection, intent, and final Agent decisions. Harness Gateway
will own deterministic state, routing, recovery, context assembly, quotas,
auditability, and the sole positive runtime authorization decision. Coding
Tools MCP will remain responsible for workspace-safe enforcement and coding
execution; it may narrow or reject a Harness-authorized operation but cannot
grant or expand task authority.

## Accepted V1.0 runtime boundary

The accepted V1.0 runtime contains only:

- contracts required by the task/event slice;
- SQLite migrations;
- task lifecycle and optimistic versions;
- append-only events;
- restart recovery; and
- the offline health entrypoint.

V1.0 has no MCP transport, Coding Tools MCP client, Tool Broker, Context
Service, Memory Service, Skill Registry, delegation, or second Agent/model
loop.

## Accepted V2.0, V2.1, V2.2, and V2.3 runtime boundary

The V2 durable capability plan is documented in
`docs/exec-plans/active/v2-capability-layer.md`. ChatGPT has reviewed and
accepted the plan. The user subsequently authorized V2.0, and ChatGPT accepted
the deterministic Context Foundation at
`1b5a089b4395dee4d04f9dbe50f89f2e8dcdf732`. That V2.0 checkpoint has 68
passing deterministic offline tests, schema version `1`, and only
`0001_core.sql`. The historical
`task/v2-context-foundation` implementation branch was deleted after the
accepted fast-forward; the accepted commit remains reachable from those three
permanent refs.

The V2.1 Memory Service plan in
`docs/exec-plans/active/v2-memory-service.md` was accepted by ChatGPT at the
substantive candidate `9bae07eb4dc91a7722b0d17ce50a26484b4b4dd4`. The user
subsequently authorized V2.1-only implementation on the historical
`task/v2-memory-service` branch from exact base
`176fb0df34d743370b39af41bca9e4bed99c4b19`. ChatGPT accepted the implementation
at `3684f5176fa48fed7bc3a4b91db6f1e6cd120887`; `main`, `stable`, and
`bootstrap/codex` were fast-forwarded to that commit, and the historical task
branch was deleted. The accepted runtime uses schema version `2`, immutable
`0001_core.sql`, additive `0002_memory.sql`, and a 150-test deterministic
offline suite. It is not deployed and no experiment reference was created.
ChatGPT accepted the V2.2 plan at
`0f751bbdd972a9921f2d41485be7e0ce3325eba1`; the user then authorized V2.2-only
implementation from exact closeout base
`985b3e0f51d679f3de00734f15037f8f14a6cb5b`. ChatGPT Web accepted the linear
implementation at `79c832388e0cc13bf71db0828d980eaf8a529993` after trusted-mode
Linux passed 232/232 with zero skips. `main`, `stable`, and `bootstrap/codex`
carry the accepted closeout history. It remains undeployed and has no
experiment reference. The user authorized V2.3-only work on 2026-08-04 after
dedicated plan acceptance. The V2.3 documentation closeout is accepted at
`aa78b7104adc117a4e2852aab3509093daa0c07f`; ChatGPT Web accepted the exact
implementation at `b4166d30e9190f98c9210266c007f0f0e37e045b` after the linear
review fixes, and its historical post-closeout state sync is
`9e55d3ba9503e4e2531c0e3514191632dcb5fc62`. The later V3.0 closeout was accepted at
`87592cad2c68288ff546972d4850a31542a9c583`; its historical documentation state
synchronization was `b07a1e023c6f39167fb691a8adafbc73d4cbf48d`. ChatGPT Web
accepted the corrected V3.1 documentation closeout at
`bfe277e28c94d1c94854c3be65811d0f8b0dd045`. It then accepted exact V3.2
implementation `06e7329764dbdcb7616bda311bc411bb8c03d7a7` and documentation
closeout `8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1`. ChatGPT Web later accepted exact
V3.3 implementation `fd9489e6c689bea04e3c143680ff01f53a583d94` and documentation
closeout `3a5cb39c2d7cd72272a10ce06079eb3d65146eb6`; all three permanent refs were
synchronized at that V3.3 checkpoint and later advanced documentation-only to
the accepted E0 closeout `5c347341fdbfd70d731de1e1c2598368f38a16d3`, then to the
accepted E0-R closeout `b25cc7c476a76609b4051231a8da7a304d22c341`.
V3.3 is merged but remains undeployed and ineligible for an experiment
reference. The accepted runtime remains
undeployed without a post-V1 experiment reference.

The V2 slices themselves do not add an MCP transport, Coding Tools MCP client,
Tool Broker, code index, symbol graph, embeddings, vector search, automatic
context compression, delegation, additional model call, Agent loop, or
production deployment. V3.0 adds bounded schema-5 code snapshots and immutable
file/build facts; V3.1 adds bounded schema-6 AST graph facts and exact reads;
V3.2 adds deterministic read-only bounded impact traversal over one exact graph;
V3.3 adds deterministic read-only mechanical bounded code-context packets over
those exact facts. Post-V3 execution-plane work and V4 remain separately staged
and reviewed.

## Narrow waist

The narrow waist is a small set of versioned contracts rather than a database,
transport, or Agent implementation. Accepted V1.0 contracts are:

- `TaskRecord`
- `TaskStatus`
- `HarnessEvent`
- `HealthReport`

Accepted V2.0 contracts are:

- `ContextSourceKind`
- `ContextContentType`
- `ContextProvenance`
- `ContextItem`
- `ContextOmission`
- `ContextPacket`
- the storage-facing `ContextSnapshot`

Accepted V2.1 adds immutable memory scope, operation,
provenance, revision, record, request/result, exact-reference, selection, and
memory-context snapshot contracts. It keeps
`CONTEXT_PACKET_SCHEMA_VERSION = 1` for the accepted schema-1 waist and adds a
separate explicit schema-2 memory path.

Accepted V2.2 additively defines inert Skill descriptors, observations,
registry builds and exact requests/results, plus a separately named schema-3
skill-context path. It does not redirect schema-1 or schema-2 callers.

V2.3 additively defines `RecoveryManifest`, exact source references,
bounded keyset cursors, and `RecoverySnapshot`. These contracts are independent
of ContextPacket schema numbering and route only through explicit manifest UUIDs.

Accepted V3.0 additively defines the explicit `CodeSourceSnapshot` input and
bounded snapshot/build/file contracts, immutable file and build facts, exact
bounded pagination, and task-linked `code.snapshot_built` audit linkage. The
schema-5 `0005_code_snapshots.sql` migration owns those rows and fail-closed
identity/integrity checks; source bytes are validated before persistence and are
never stored. Accepted V3.1 additively defines deterministic exact-runtime AST
symbol/edge/omission contracts, graph-build and bounded cursor/read contracts,
and finite failure precedence over schema-6 graph facts.

Accepted V3.2 additively defines `ImpactAnalysisRequest`, `ImpactCandidate`,
`ImpactEdgeVisit`, `ImpactOmission`, and `ImpactResult`, plus finite direction,
candidate, omission, and failure values with exact depth/node/edge/root bounds.
The contracts carry canonical digests and immutable tuples; the operation reads
and verifies one exact schema-6 graph and persists no result.

Accepted V3.3 additively defines `CodeContextRequest`,
`CodeContextCandidate`, the exact tagged node/relationship/file-span item
variants, `CodeContextOmission`, and the independent schema-1
`CodeContextPacket`. It also freezes exact fact payloads, complete-wrapper byte
counting, canonical digests, mandatory-root behavior, closed candidate
construction, and item-before-byte prefix omissions. This packet is not a new
V2 `ContextPacket` schema, contains no raw source, and is not persisted.

Future target contracts may still include:

- `TaskCapabilityLease`
- `TaskAuthorizationDecision`
- `DispatchClaim`
- `ProjectTaskCreateGrant` (future E4 only)
- `ToolInvocation`
- `ToolResult`
- `ArtifactReference`
- `CheckpointReference`

Future storage additions, MCP transport, context strategies, and worker
adapters will depend on the narrow-waist contracts. The contracts must not
depend on those implementations.

Each `TaskCapabilityLease` is one immutable grant/version in a stable lease
family, with a unique version identity and monotonic version. Authority is a
sorted, unique, bounded tuple of
`(capability, resource_kind, resource_identity_digest)` grants using only
backend-enforceable coarse identities such as the exact task, execution target,
and whole workspace root. Lifecycle and effectiveness come from append-only
authority transitions plus one expected-head-CAS current projection; mutable
state and head values are not part of the immutable lease digest. The only
persisted head kinds are active, revoked, and `expired_observed`; a never-issued
family has zero head rows and `empty` is only the nonpersisted expected-absence
CAS sentinel. Initial issue, active
replacement, terminal/time-expired reissue, revocation, and expiry observation
have a finite legal-successor matrix and all change the head through exact CAS;
an old revoked/expired version can never be reactivated. Principal-HMAC rotation
is an authority-neutral observation and does not advance the head.

Every authority decision uses monotonic
`effective_authority_now = max(source_now, persisted_high_water_mark)` after
bounded source validation, and persists the resulting mark atomically. A clock
rollback within skew therefore cannot revive expiry; a rollback beyond skew
fails closed. Every new version gets exactly that `issued_at` and `not_before`,
a nonempty complete tuple, and an expiry strictly after that time within the
maximum lifetime. Invalid proposals are rejected before a total disjoint
classifier maps the valid remaining tuple/expiry envelope to grant, restrict,
renew, or replace. `revoke` is a separately typed no-new-version action.
Completed grant receipts are immutable and distinguish selected historical
tuples from currently effective tuples. Later duplicate, conflict, or replay
observations are separately digested append-only facts; conflict/replay
observations and their linked denial/delta/first-saturation facts commit as one
post-rollback pair or neither persists.

`TaskAuthorizationDecision` answers only exact lease binding, current-head and
revocation evidence, trusted half-open time validity, and required-grant subset.
Operational lifecycle, kill switch, integration readiness, quota, deadline,
and adapter budget remain separate fail-closed admission decisions. Request,
tool-binding, and Harness authorization evidence use separate canonical
digests; no caller, model, token scope, catalog annotation, adapter, or upstream
response may construct positive authority. `DispatchClaim` is only worker
fencing for one already authorized dispatch and never grants authority.
Unaccepted historical dispatch/session lease identifiers are replaced by
`DispatchClaim`, `SessionOwnerClaim`, and `SessionRootFence` terminology before
schema 7. Tool-authorization and authority-change denials use distinct bounded
digest-only audit paths; a failed change leaves no partial authority state.

Read-first receipt access still requires current ingress authentication and
revocation checks plus exact negative confinement and ownership. It bypasses
only current lease reevaluation for the recorded operation. After durable
dispatch, prior authorization covers exactly the already-claimed adapter call
and terminal persistence; new I/O, child work, heartbeat renewal, or session
control requires current authority and fresh admission. Containment is a
closed-trigger deterministic internal stop/narrow action bound to the exact
task/dispatch/session and fencing evidence; it is not a caller Tool or grant.
Its authority-loss trigger compares result/current effective grants with the
active operation's exact required grants after any head change or trusted-time
expiry, so a grant-removing mixed `replace` cannot bypass it and a later
restoring reissue cannot cancel an already committed request.
Future E4 task creation uses a separately typed, one-use
`ProjectTaskCreateGrant` under the same sole Harness authority. It and its
atomic receipt bind the canonical create-request digest, preserve project-level
receipt access checks, and grant no descendant task or tool authority.

## Module responsibilities (accepted and planned)

### `core/tasks.py`

Accepted V1.0 owns task creation, lookup, explicit lifecycle transitions,
optimistic version checks, parent references, and terminal states. It does not
plan tasks or execute tools. Additional resume metadata requires a separately
reviewed execution plan.

### `core/events.py`

Accepted V1.0 owns append-only task-creation and state-transition audit events,
plus the validated generic append/query boundary. Future event types may cover
tool requests/results, artifacts, checkpoints, context builds, memory writes,
skill loads, or explicit delegation. Historical events are never updated in
place.

### `core/context.py`

No Context Service exists in the historical V1.0 slice. Accepted V2.0 adds a
read-only, model-free `ContextService` that builds a versioned `ContextPacket`
from one consistent task/event snapshot with explicit provenance, canonical
ordering, fixed byte/item/candidate limits, exact omission records, and a
canonical SHA-256 digest. It does not read project files, persist packets,
append events, or construct memory, skill, artifact, checkpoint, or recovery
context.

The accepted `CONTEXT_PACKET_SCHEMA_VERSION = 1` constant and existing
`ContextPacket.create(...)` and `ContextService.build_context(task_id)` paths
remain permanently associated with task/event-only schema-1 packets. Accepted
V2.1 adds
`MEMORY_CONTEXT_PACKET_SCHEMA_VERSION = 2`,
supported- and latest-version constants, a separately named memory factory, and
`build_context_with_memory(...)`; no accepted schema-1 constant, canonical
byte, digest, or API silently advances to schema 2.

Accepted V2.2 similarly adds
`SKILL_CONTEXT_PACKET_SCHEMA_VERSION = 3`,
`ContextPacket.create_skill_context(...)`, and
`build_context_with_skills(...)`. It reads exact persisted build membership in
one SQLite snapshot and fits event/memory/skill prefixes lexicographically.

### `core/code_graph.py`

Accepted V3.1 owns deterministic CPython 3.11.15 AST extraction from explicit
caller-supplied snapshot bytes. It emits exact symbol, edge, and omission facts
with canonical IDs, spans, ordering, and digests. Source bytes remain ephemeral;
the module performs no live workspace scan, model inference, or execution.

### `core/code_impact.py`

Accepted V3.2 owns the pure deterministic bounded forward/reverse traversal over
an exact verified graph fact set. It applies canonical root/frontier/adjacency
ordering, edge-before-node candidate admission, deduplication, fixed omission
precedence, and exact result digests. It performs no SQLite write, source read,
task change, recommendation, execution, or latest-build selection.

### `core/code_context.py`

Accepted V3.3 owns pure deterministic construction of the closed
root/node/relationship/file-span candidate surface and the longest canonical
prefix that fits frozen item and complete-wrapper byte limits. It recomputes and
fully compares supplied `ImpactResult` values against the same exact graph,
preserves persisted relationship orientation, and emits canonical fact and
packet digests. It performs no source read, latest selection, persistence,
prompt construction, model call, recommendation, or execution.

### `core/extensions.py`

No extension implementation exists in accepted V1.0. Any future internal
lifecycle hooks inspired by Pi require a separately reviewed execution plan;
arbitrary dynamic Python plugin loading remains out of scope.

### `memory/`

No Memory Service existed in accepted V1.0 or the accepted V2.0 checkpoint.
Accepted V2.1 uses Hermes-inspired explicit
provenance, scoped persistence, SQLite FTS5, and deterministic filters.
Embeddings and vector databases are not part of the accepted path.

The accepted V2.1 plan freezes project/task-scoped immutable identities,
optimistic append-only revisions, bounded FTS5/CJK-compatible lexical search,
stable filtering/order, atomic audit events, and explicit schema-2 memory
context selection. ChatGPT accepted the substantive plan at
`9bae07eb4dc91a7722b0d17ce50a26484b4b4dd4` and the implementation at
`3684f5176fa48fed7bc3a4b91db6f1e6cd120887`. It
excludes reflection, memory Agents, embeddings, vectors, automatic writes, and
model calls.

The accepted schema-2 builder operates directly on one raw immutable snapshot;
it does not append memory to an already finalized schema-1 packet. It validates
all examined events and selected memories, then chooses the lexicographically
maximal `(included_event_count, included_memory_count)` pair. For each event
prefix it tests memory prefixes from the item-slot maximum down to zero using
all omission/position/digest fields and complete canonical bytes. Only when no
memory prefix fits may it remove one event; after doing so it restarts memory
selection from the new maximum. Event content therefore keeps strict priority,
while memory newly made representable by required event backoff is recovered.
Omission reasons describe the final pair, and unrepresentable mandatory
metadata raises `ContextPacketTooLargeError`.

The accepted external-content FTS5 index becomes search-ready only after the
official `integrity-check` control command with `rank = 1` compares the index
against its current projection. The gate runs for migration, fresh/repeated
initialization, and close/reopen verification. A bounded no-result MATCH is a
separate capability smoke test, not integrity proof. Rank-1 failure maps to the
finite `fts_integrity_failed` reason, returns no result, and triggers no rebuild,
fallback, or schema/migration rewrite.

### `skills/`

No Skill Registry existed in accepted V1.0, V2.0, or V2.1. Accepted V2.2 loads
only explicitly configured repository or administrator `SKILL.md` roots through
bounded, platform-proven no-follow filesystem capabilities. It validates
restricted metadata and content and creates immutable snapshots, observations,
and exact registry builds.

Loading remains inert: it grants no permission, imports or executes no skill,
performs no network download/installation, and has no watcher or implicit
refresh.

### `core/recovery.py`

Accepted V2.3 reconstructs bounded context from exact task, event,
memory-revision, and skill-snapshot references after process restart. It stores
only the mutable task snapshot and resolves the other sources from their
immutable accepted rows. Missing, changed, or corrupt references fail
explicitly; no model-generated recovery summary or best-effort substitution is
used.

### `tools/`

No Coding Tools MCP client or Tool Broker exists in the accepted schema-6
runtime. The accepted post-V3 E0 plan retains a transport-free Tool Broker in
`broker.py`, followed by a fixed-endpoint adapter in
`coding_tools_client.py`. E0-R pauses implementation before schema 7 is frozen
and replaces only the authority model.

The future Broker owns finite invocation state, task and immutable lease-grant
binding, current lifecycle/head evidence, Harness authorization decisions,
operational admission, `DispatchClaim` at-most-once worker fencing, quotas,
digest-only audit, and `outcome_unknown` recovery. Tool binding states the
bounded enforceable capability-resource grants an operation requires but does
not grant them. Capability shortage before dispatch is a non-executing block;
a durable dispatch remains a historical fact even if the lease later changes,
and its authorization covers no new I/O.

The adapter owns exact MCP wire behavior for
`https://mcp.oceanode.space/mcp` and maps the allowed operation to Coding Tools
enforcement. Catalog locks and adapter policy prove integration integrity, not
task authority. Coding Tools may further confine or reject execution and can
never enlarge a lease. Neither layer executes a shell directly, reimplements
Coding Tools MCP tools, persists raw arguments/results, retries a tool call
automatically, or selects a follow-up operation.

### `delegation/`

No delegation implementation exists in accepted V1.0. The target architecture
reserves it for V4: disabled by default, explicitly requested by ChatGPT,
restricted to isolated Git worktrees, prohibited from merging, and excluded
from ChatGPT-only benchmarks.

### `storage/`

Accepted V1.0 owns SQLite connections, migrations, transaction boundaries,
health checks, and task/event repository implementations. Business modules
depend on store interfaces, not raw SQL from other modules.

Accepted V2.0 adds no schema migration. It adds one deferred read transaction
that returns the task, task-specific event count/watermark, and the first 1,001
ordered task events as an immutable storage-facing contract. No raw SQLite
connection escapes storage. Accepted V2.1 adds the reviewed additive
`0002_memory.sql` without modifying `0001_core.sql`.

Accepted V2.2 adds only `0003_skill_snapshots.sql`, with eight immutable Skill
tables and exact readiness/reachability verification. Existing migrations
remain byte-identical, and the accepted schema is version `3`.

Accepted V2.3 adds only `0004_recovery.sql`, with four append-only recovery
tables, six named indexes, twelve immutable/insert-validation triggers, and
exact schema/readiness verification. Existing migrations remain byte-identical;
the accepted database schema is version `4`.

Accepted V3.0 adds only `0005_code_snapshots.sql`, advancing the database schema
to version `5`. It stores explicit bounded snapshot manifests, immutable file
facts, immutable build facts, and task-linked audit linkage with deterministic
digests and exact pagination keys. Accepted V3.1 adds only
`0006_code_graph.sql`, advancing schema `5` to `6` with four immutable graph
tables, eleven indexes, and twelve triggers.

Accepted V3.2 adds no migration, table, index, trigger, event type, or persisted
impact result. `SQLiteStorage.analyze_code_impact(...)` verifies and reads one
exact schema-6 graph in a read transaction, then returns the bounded result.

Accepted V3.3 also adds no migration, schema object, event, or persisted packet.
`SQLiteStorage.build_code_context(...)` verifies and reads one caller-selected
exact schema-6 graph in a single consistent read transaction, recomputes any
supplied impact input, and returns an in-memory packet. The database schema
remains version `6`, and migrations `0001_core.sql` through
`0006_code_graph.sql` remain byte-identical.

The accepted V2.1 plan's create transaction is identity-first: insert the memory
identity under `BEGIN IMMEDIATE`, rely on a deferred composite current-revision
foreign key, then insert revision 1, canonical tags, the current search
projection/FTS row, and the audit event. Identity INSERT triggers validate only
immutable task/root/scope/provenance facts. A bounded precommit query validates
the completed child rows and digests. Later updates insert the new revision,
tags, and projection before a guarded `current_version` pointer update verifies
the unit increment and matching child/projection state.

While a V2.1 instance is open, all supported memory/projection/FTS writes belong
to those owned storage transactions and migration triggers. Direct external
database mutation is unsupported; persisted damage is checked at the next
initialization/reopen. The plan adds no continuous background integrity monitor
or repair daemon.

### `server.py`

The accepted runtime exposes only the thin offline health entrypoint. The
post-V3 E3 candidate may add an inbound Gateway MCP composition root only for
the exact profile proven by its real ChatGPT Web compatibility gate, but must
keep `server.py` thin: load bounded configuration, initialize storage,
construct services, register an exact wrapper allowlist, start transport, and
shut down cleanly without SQL or business rules. Authentication, Host/Origin,
principal/task confinement, tool binding, and Harness authority remain explicit
services rather than ad hoc transport code. Authentication and wrapper metadata
are inputs to the single Harness Policy Authority; neither is a separate
positive authorization source.

## Version path

### V1.0 (accepted)

- contracts required by the persistent task/event slice
- SQLite migrations
- task lifecycle state and optimistic versions
- append-only events
- restart recovery
- offline health entrypoint

The accepted V1.0 runtime boundary above is authoritative. Additional
capabilities require separately reviewed execution plans.

### V2 (accepted V2.0, V2.1, V2.2, and V2.3 runtime)

- V2.0: deterministic bounded `ContextPacket` foundation over task/event inputs
- V2.1: project/task Memory Service with SQLite FTS5/CJK lexical search
- V2.2: deterministic local/administrator `SKILL.md` registry and snapshots
- V2.3: exact-reference cross-session context recovery

The V2 plan and V2.0 implementation have been reviewed and accepted. ChatGPT
accepted the V2.1 plan at substantive candidate
`9bae07eb4dc91a7722b0d17ce50a26484b4b4dd4` and the V2.1-only implementation at
`3684f5176fa48fed7bc3a4b91db6f1e6cd120887`. ChatGPT then accepted V2.2 at
`79c832388e0cc13bf71db0828d980eaf8a529993`; ChatGPT then accepted the V2.3
implementation at `b4166d30e9190f98c9210266c007f0f0e37e045b`. Its exact
documentation-only closeout `aa78b7104adc117a4e2852aab3509093daa0c07f` is
accepted and present on the permanent refs. The runtime remains undeployed
and has no experiment reference. The accepted V2.3 implementation adds no MCP
transport, a Coding Tools MCP client, Tool Broker, delegation, model call, or
production deployment.

### V3.0, V3.1, V3.2, and V3.3 closeouts accepted

The V3 code-intelligence plan is accepted at
`81f50823c29e98c388e52d007897f5f09dc17b55`, with the V3.0 capture-provenance amendment accepted at
`36e50ec0aa6c045af1aece5c9e84948ae904ef83` (`128` UTF-8 bytes). ChatGPT Web
accepted V3.0 implementation `fe72aee0823d773f2af3110e9f8b816187f97e9d`
and documentation closeout `87592cad2c68288ff546972d4850a31542a9c583`.
It accepted V3.1 implementation `7047fd5d583da528d393f0f8398d67b874454303`
and corrected closeout `bfe277e28c94d1c94854c3be65811d0f8b0dd045`.

ChatGPT Web accepted V3.2 implementation `06e7329764dbdcb7616bda311bc411bb8c03d7a7` and documentation-only
closeout `8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1` under request
`closeout-v3.2-8a25c83c6104-1`. The three permanent refs were
atomically normalized to `8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1` under
`permanent-ref-v3.2-normalize-8a25c83-1`.

The V3.3 implementation `fd9489e6c689bea04e3c143680ff01f53a583d94` is the direct
child of `8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1` on
`task/v3-code-context`. ChatGPT Web accepted it under request `implementation-v3.3-fd9489e6c689-1` with no
P0, P1, or P2 findings. Trusted Linux CPython 3.11.15 passed focused `62/62`;
bounded full partitions totalled `404/404` with zero skips, and `compileall`
passed. The Web environment explicitly could not reproduce the local handoff's
single `335`-test full-suite shape. The slice adds only deterministic read-only
mechanical code-context construction and keeps schema version `6`.

ChatGPT Web accepted the V3.3 documentation-only closeout
`3a5cb39c2d7cd72272a10ce06079eb3d65146eb6` under
`closeout-v3.3-3a5cb39c2d7c-1`. The permanent refs were atomically normalized
to that exact SHA under `permanent-ref-v3.3-normalize-3a5cb39-1`. The runtime
remains undeployed and no experiment ref was created.

### Post-V3 E0 accepted; E0-R plan and documentation closeout accepted

The accepted post-V3 execution reliability plan is
`docs/exec-plans/active/post-v3-execution-plane.md`, with documentation closeout
`5c347341fdbfd70d731de1e1c2598368f38a16d3`. It retains the transport-free
Broker, exact fixed adapter, inbound wrapper, durable receipt, mutation-fence,
session, canary, and rollback sequence. It stores no raw arguments/results or
credentials, makes no exactly-once claim, and treats every ambiguous
post-dispatch result as `outcome_unknown`.

The accepted E0-R plan candidate is
`docs/exec-plans/active/post-v3-execution-authority-rebaseline.md`. It proposes
to supersede only the prior authority meanings before schema 7 is frozen:

- the user is the authority source and Harness is the sole positive runtime
  Policy Authority;
- each `TaskCapabilityLease` is an immutable grant/version in a stable family;
  append-only transitions and one expected-head-CAS projection determine its
  finite lifecycle and current effectiveness, with monotonic high-water-clamped
  authority time and no old-version reactivation;
- authority is a bounded tuple of enforceable capability-resource grants using
  only coarse task, target, and whole-workspace identities in the first release;
- authentication identifies and may confine a caller but does not grant tool
  capability;
- tool/catalog policy is an integration contract, not an authority source;
- request, tool-binding, and authorization evidence have separate digests, and
  operational admission remains independent of authority; completed authority
  receipts and later replay observations are separate immutable facts;
- capability shortage before dispatch is a resumable non-executing block;
- `DispatchClaim` fences only the worker for an already authorized call;
  post-dispatch authority covers no new I/O or session control, and operational
  session lifetime/ownership use `SessionRootFence`/`SessionOwnerClaim`;
- containment is a closed-trigger internal narrowing action bound to exact
  execution/fencing evidence; any head change or trusted-time expiry that
  leaves an active operation's required grants uncovered triggers it, including
  a grant-removing mixed `replace`, and it is never a caller grant path;
- receipt access always rechecks current authentication, revocation,
  confinement, and ownership;
- Coding Tools enforces an allowed action and may only narrow it;
- ChatGPT Web / Mobile alone owns progress-before-escalation sequencing while
  Harness evaluates only the submitted operation and returns exact minimal
  missing enforceable grants, with no automatic grant path; and
- future E4 task creation uses one typed, one-use `ProjectTaskCreateGrant`
  and canonical create-request digest under the same Harness authority and
  grants no descendant or tool authority.

ChatGPT Web accepted the exact E0-R plan candidate
`0d1aa2b6239485ccc28ffaaba344ee0a2cd9879f` under
`plan-review-e0r-0d1aa2b62394-1` with P0/P1/P2 all zero. Its documentation-only
closeout was accepted at `b25cc7c476a76609b4051231a8da7a304d22c341`; the three
permanent refs were normalized to that exact SHA. E0-R remains documentation-
only and adds no runtime, migration, dependency, deployment, or experiment.

The old uncommitted E1 worktree remains a read-only salvage source. A clean
replacement E1 branch exists under separate implementation authorization, but
its activating plan remains pending exact-SHA review. E2-E5 and V4 remain
inactive.

### Replacement E1 activating plan candidate

The user has now authorized replacement-E1-only implementation preparation.
Desktop Codex created the clean branch `task/post-v3-tool-broker-authority`
from the remotely verified `b25cc7c476a76609b4051231a8da7a304d22c341`.
The activating candidate is
`docs/exec-plans/active/post-v3-tool-broker-authority.md`.

The candidate freezes a single offline `offline.echo` read-only wrapper,
Harness-owned capability leases and authorization, exact schema-7 storage,
trusted-time high-water, digest-only denial/replay facts, and transport-free
dispatch/recovery. It explicitly keeps mutating, session, process, workload
network, task creation, MCP transport, E2+, deployment, experiment, models,
Agent loops, delegation, and production Coding Tools changes unavailable.
The candidate has no runtime or migration implementation yet. The first plan
review returned P0=0, P1=4, P2=1; its exact correction
`e5153e5bc0abe64595306634b90d1381efceafd9` was rereviewed under
`plan-review-replacement-e1-fix1-e5153e5bc0ab-1` and returned P0=0, P1=6, P2=1.
The second correction `8ecb25dd7317636dcae6007cc9126ba6e9495761`
was then reviewed under `plan-review-replacement-e1-fix2-8ecb25dd7317-1` and
returned `changes_requested`, P0=0, P1=2, P2=2. The third correction
`2d920e57adb32eaab941b2d60ffb80b1d8770841` was reviewed under
`plan-review-replacement-e1-fix3-2d920e57adb3-2` and returned
`changes_requested`, P0=0, P1=1, P2=1. The current fourth documentation-only
correction closes the exact aggregation full/delta/saturation identity,
complete local Tool-event payload and parent-chain parity, and committed-blob
provenance correction in addition to the prior semantic-digest and six-event
payload registry, digest-only denial storage, DispatchClaim equation, and lease
wording. It preserves the executable FK order, typed restart evidence, containment parity,
focused allowlist, and one-clock terminal/recovery algorithm from the prior
correction. Runtime and migration work remain paused until the next exact-SHA Web
review accepts the plan.

### Current replacement E1 local implementation candidate (authoritative)

On 2026-08-16 the user cancelled ChatGPT Web review as a development gate and
directed Desktop Codex to continue the established local sequence through E4
without intermediate Web or user approval gates. Remote push and VPS delivery
wait until E4 is complete and verified. This current section supersedes the
pending-review status above without changing its historical review record.

The `task/post-v3-tool-broker-authority` worktree now contains the local
replacement-E1 implementation candidate. Slices A-C are complete:

- model-free authority and Tool contracts with the closed capability, digest,
  transition, outcome, admission, and denial vocabularies;
- additive `0007_tool_invocations.sql`, schema-7 SQLite readiness, immutable
  authority facts, one-clock authority/terminal transactions, exact 660-second
  runtime DispatchClaims, append-only 45-key Tool events, recovery, and
  containment facts; and
- the transport-free Tool Broker plus a real `offline.echo` read-only vertical
  path through AuthorityService, SQLite prepare/claim/terminal commits, and the
  post-commit offline adapter, with no adapter replay or raw argument/result
  persistence.

Slice D is complete locally and owns factual documentation, deterministic
concurrency/crash verification, semantic reopen checks, and transaction
artifacts. The intermediate identity is `pending-local-commit`, and no remote
push has occurred. The accepted permanent
refs still carry schema 6 at
`b25cc7c476a76609b4051231a8da7a304d22c341`; schema 7 exists only in the
unmerged local candidate. The same linear local work now proceeds to E2, E3,
and E4; those slices are authorized next but are not yet implemented.
E5 and V4 remain inactive, and no dependency, deployment, experiment,
model/Agent loop, delegation, or production-service change is present.

### V4 (planned)

- optional restricted Hermes-compatible worker
- explicit user/ChatGPT invocation only
- worker-disabled comparison runs
