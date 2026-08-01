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
represent the accepted V1.0 runtime, which has no MCP server or client.

In the target architecture, ChatGPT will remain responsible for reasoning,
planning, tool selection, and final decisions. Harness Gateway will own
deterministic state, routing, recovery, context assembly, quotas, and
auditability. Coding Tools MCP will remain responsible for workspace-safe
coding execution.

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

## Accepted V2 planning boundary

The V2 durable capability plan is documented in
`docs/exec-plans/active/v2-capability-layer.md`. ChatGPT has reviewed and
accepted the plan. The user subsequently authorized V2.0 implementation only;
`task/v2-context-foundation` now contains a candidate pending ChatGPT review.
No V2 runtime capability is accepted, merged into a permanent branch, or
deployed. The plan divides work into a deterministic context foundation,
Memory Service, Skill Registry, and cross-session recovery. V2.1 through V2.3
remain unauthorized.

V2 does not plan an MCP transport, Coding Tools MCP client, Tool Broker, code
index, symbol graph, embeddings, vector search, automatic context compression,
delegation, additional model call, Agent loop, or production deployment.

## Narrow waist

The narrow waist is a small set of versioned contracts rather than a database,
transport, or Agent implementation. Accepted V1.0 contracts are:

- `TaskRecord`
- `TaskStatus`
- `HarnessEvent`
- `HealthReport`

Candidate V2.0 contracts are:

- `ContextSourceKind`
- `ContextContentType`
- `ContextProvenance`
- `ContextItem`
- `ContextOmission`
- `ContextPacket`
- the storage-facing `ContextSnapshot`

Future target contracts may still include:

- `ToolInvocation`
- `ToolResult`
- `ArtifactReference`
- `CheckpointReference`

Future storage additions, MCP transport, context strategies, and worker
adapters will depend on the narrow-waist contracts. The contracts must not
depend on those implementations.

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

No Context Service exists in accepted V1.0. The V2.0 candidate adds a read-only,
model-free `ContextService` that builds a versioned `ContextPacket` from one
consistent task/event snapshot with explicit provenance, canonical ordering,
fixed byte/item limits, exact omission records, and a canonical SHA-256 digest.
It does not read project files, persist packets, append events, or construct
memory, skill, artifact, checkpoint, or recovery context. The candidate is not
an accepted runtime capability before ChatGPT review.

### `core/extensions.py`

No extension implementation exists in accepted V1.0. Any future internal
lifecycle hooks inspired by Pi require a separately reviewed execution plan;
arbitrary dynamic Python plugin loading remains out of scope.

### `memory/`

No Memory Service exists in accepted V1.0. A future implementation may use
Hermes-inspired explicit provenance, scoped persistence, SQLite FTS5, and
deterministic filters. Embeddings and vector databases are not part of the
accepted path.

The proposed V2.1 slice would add project/task-scoped immutable identities,
optimistic append-only revisions, bounded FTS5/CJK-compatible lexical search,
and stable filtering/order. It excludes reflection and memory Agents.

### `skills/`

No Skill Registry exists in accepted V1.0. A future implementation may load
validated local or administrator-installed `SKILL.md` resources with
provenance, versions, scopes, and permission declarations. Network download and
automatic installation remain disabled.

The proposed V2.2 slice would limit discovery to explicitly configured roots,
validate bounded metadata and content, and create immutable snapshots for
audit/recovery. Loading would not grant permissions, import Python, or execute
skill content.

### `core/recovery.py`

No cross-session context recovery service exists in accepted V1.0. The
proposed V2.3 slice would reconstruct bounded context from exact task, event,
memory-revision, and skill-snapshot references after process restart. Missing,
changed, or corrupt references would fail explicitly; no model-generated
recovery summary or best-effort substitution is planned.

### `tools/`

No Coding Tools MCP client or Tool Broker exists in accepted V1.0. In a future
implementation, `coding_tools_client.py` may act as the transport adapter and
`broker.py` may normalize calls, attach task/trace identifiers, record events,
apply Harness quotas, and return compatible results. Neither may execute a
shell directly or reimplement Coding Tools MCP tools.

### `delegation/`

No delegation implementation exists in accepted V1.0. The target architecture
reserves it for V4: disabled by default, explicitly requested by ChatGPT,
restricted to isolated Git worktrees, prohibited from merging, and excluded
from ChatGPT-only benchmarks.

### `storage/`

Accepted V1.0 owns SQLite connections, migrations, transaction boundaries,
health checks, and task/event repository implementations. Business modules
depend on store interfaces, not raw SQL from other modules.

The V2.0 candidate adds no schema migration. It adds one deferred read
transaction that returns the task, task-specific event count/watermark, and the
first 1,001 ordered task events as an immutable storage-facing contract. No raw
SQLite connection escapes storage.

### `server.py`

Accepted V1.0 exposes only the thin offline health entrypoint. A future MCP
transport requires a separately reviewed execution plan and must keep
`server.py` thin: load configuration, initialize storage, construct services,
register tools, start transport, and shut down cleanly without SQL or business
rules.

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

### V2 (accepted plan; V2.0 candidate pending review)

- V2.0: deterministic bounded `ContextPacket` foundation over task/event inputs
- V2.1: project/task Memory Service with SQLite FTS5/CJK lexical search
- V2.2: deterministic local/administrator `SKILL.md` registry and snapshots
- V2.3: exact-reference cross-session context recovery

The V2 plan has been reviewed and accepted. V2.0 implementation was authorized
only as a task-branch candidate and remains pending ChatGPT review; it is not
merged, accepted as a runtime capability, or deployed. V2.1 through V2.3 remain
unauthorized. The candidate adds no MCP transport, Coding Tools MCP client,
Tool Broker, delegation, model call, or production deployment.

### V3 (planned)

- code index
- symbols and relationships
- impact analysis
- bounded context compression

### V4 (planned)

- optional restricted Hermes-compatible worker
- explicit user/ChatGPT invocation only
- worker-disabled comparison runs
