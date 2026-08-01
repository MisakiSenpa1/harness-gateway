# Harness Gateway

Harness Gateway is an MCP-native, model-free Harness Core for ChatGPT Web.

The frozen architecture is:

```text
ChatGPT Web / Mobile
        |
        | MCP
        v
Harness Gateway
  - Pi-inspired narrow-waist core
  - Hermes-inspired durable state and capability systems
        |
        | MCP client
        v
Coding Tools MCP
        |
        v
Workspace, Git, commands, tests
```

ChatGPT Web remains the only primary reasoning and decision-making agent. The
Gateway does not contain a model adapter, autonomous agent loop, hidden planner,
or automatic delegation policy.

## Status

The `task/v1-core-skeleton` candidate implements the first persistent core
slice: immutable contracts, ordered SQLite migrations, an optimistic Task
Store, an append-only Event Log, restart recovery, and an offline health
command. The implementation and its limits are documented in:

```text
docs/architecture/V1_CORE.md
```

The verified upstream Coding Tools MCP V0 comparison baseline lives in the
separate `adaptive-coding-mcp` repository at `experiment/v0`.

## Planned module boundary

```text
src/harness_gateway/
├── server.py
├── core/
│   ├── contracts.py
│   ├── tasks.py
│   ├── events.py
│   ├── context.py
│   └── extensions.py
├── memory/
│   ├── store.py
│   └── search.py
├── skills/
│   ├── loader.py
│   └── registry.py
├── tools/
│   ├── broker.py
│   └── coding_tools_client.py
├── delegation/
│   ├── service.py
│   └── hermes_worker.py
└── storage/
    ├── sqlite.py
    └── migrations/
```

Only the modules required by the active execution plan should be created.

## Offline verification

Run the complete suite from the repository root:

```bash
python -m unittest discover -s tests -p 'test_*.py' -v
python -m compileall -q src tests
```

Run the health entrypoint without installing the package:

```bash
cd src
python -m harness_gateway.server --db ../runtime/harness.db health
```

## Development model

- ChatGPT defines architecture, task contracts, review, and VPS verification.
- Desktop Codex implements candidate changes on `task/*` branches.
- Tokyo VPS verification is authoritative.
- Permanent branches are never used as scratch directories.
- No merge or deployment occurs without review.
