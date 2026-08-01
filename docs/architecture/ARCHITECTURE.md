# Harness Gateway Architecture

## System topology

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

ChatGPT owns reasoning, planning, tool selection, and final decisions. Harness
Gateway owns deterministic state, routing, recovery, context assembly, quotas,
and auditability. Coding Tools MCP owns workspace-safe coding execution.

## Narrow waist

The narrow waist is a small set of versioned contracts rather than a database,
transport, or Agent implementation. Planned concepts are:

- `TaskRecord`
- `TaskStatus`
- `HarnessEvent`
- `ContextPacket`
- `ToolInvocation`
- `ToolResult`
- `ArtifactReference`
- `CheckpointReference`

Storage, MCP transport, context strategies, and worker adapters depend on these
contracts. The contracts do not depend on those implementations.

## Module responsibilities

### `core/tasks.py`

Owns task creation, lookup, explicit lifecycle transitions, optimistic version
checks, parent/child relationships, resume metadata, and terminal states. It
does not plan tasks or execute tools.

### `core/events.py`

Owns append-only audit events such as task creation, state transitions, tool
requests/results, artifacts, checkpoints, context builds, memory writes, skill
loads, and explicit delegation. Historical events are never updated in place.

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

Uses Hermes-inspired explicit provenance and scoped persistence. Initial search
uses SQLite FTS5 and deterministic filters. Embeddings and vector databases are
not part of the initial path.

### `skills/`

Loads validated local or administrator-installed `SKILL.md` resources with
provenance, versions, scopes, and permission declarations. Network download and
automatic installation are disabled.

### `tools/`

`coding_tools_client.py` is a transport adapter to Coding Tools MCP.
`broker.py` normalizes calls, attaches task/trace identifiers, records events,
applies Harness quotas, and returns compatible results. It never executes a
shell directly and never reimplements Coding Tools MCP tools.

### `delegation/`

Reserved for V4. It is disabled by default, requires an explicit ChatGPT
request, works only in isolated Git worktrees, cannot merge, and is excluded
from ChatGPT-only benchmarks.

### `storage/`

Owns SQLite connections, migrations, transaction boundaries, health checks,
and repository implementations. Business modules depend on store interfaces,
not raw SQL from other modules.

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

V1.0 does not include MCP transport, a Coding Tools MCP broker, deterministic
context packets, memory, skills, artifacts, checkpoints, delegation, or another
model loop. Those capabilities require separately reviewed execution plans.

### V2

- project and task memory
- skills registry and loader
- cross-session recovery

### V3

- code index
- symbols and relationships
- impact analysis
- bounded context compression

### V4

- optional restricted Hermes-compatible worker
- explicit user/ChatGPT invocation only
- worker-disabled comparison runs
