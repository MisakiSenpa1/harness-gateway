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

## Narrow waist

The narrow waist is a small set of versioned contracts rather than a database,
transport, or Agent implementation. Accepted V1.0 contracts are:

- `TaskRecord`
- `TaskStatus`
- `HarnessEvent`
- `HealthReport`

Future target contracts may include:

- `ContextPacket`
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

No Context Service exists in accepted V1.0. A future implementation may build
deterministic bounded context packets from current task state, recent events,
project snapshots, test results, artifacts, memories, and skills, but requires
a separately reviewed execution plan and must not call a model to summarize
context.

### `core/extensions.py`

No extension implementation exists in accepted V1.0. Any future internal
lifecycle hooks inspired by Pi require a separately reviewed execution plan;
arbitrary dynamic Python plugin loading remains out of scope.

### `memory/`

No Memory Service exists in accepted V1.0. A future implementation may use
Hermes-inspired explicit provenance, scoped persistence, SQLite FTS5, and
deterministic filters. Embeddings and vector databases are not part of the
accepted path.

### `skills/`

No Skill Registry exists in accepted V1.0. A future implementation may load
validated local or administrator-installed `SKILL.md` resources with
provenance, versions, scopes, and permission declarations. Network download and
automatic installation remain disabled.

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

### V2 (planned)

- project and task memory
- skills registry and loader
- cross-session recovery

### V3 (planned)

- code index
- symbols and relationships
- impact analysis
- bounded context compression

### V4 (planned)

- optional restricted Hermes-compatible worker
- explicit user/ChatGPT invocation only
- worker-disabled comparison runs
