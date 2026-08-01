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

Builds deterministic bounded context packets from current task state, recent
events, project snapshot, test results, artifacts, memories, and skills. V1 does
not call a model to summarize context.

### `core/extensions.py`

Defines internal lifecycle hooks inspired by Pi. V1 uses only statically
registered trusted extensions. Arbitrary dynamic Python plugin loading is out
of scope.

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

Remains thin: load configuration, initialize storage, construct services,
register MCP tools, start transport, and shut down cleanly. It contains no SQL
or business rules.

## Version path

### V1

- core contracts
- SQLite migrations
- task state
- append-only events
- Coding Tools MCP broker
- deterministic context packets
- durable output references and checkpoints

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
