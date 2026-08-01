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

The repository is in V1 bootstrap. The first implementation task is the core
SQLite Task Store and append-only Event Log described in:

```text
docs/exec-plans/active/v1-core-skeleton.md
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

## Development model

- ChatGPT defines architecture, task contracts, review, and VPS verification.
- Desktop Codex implements candidate changes on `task/*` branches.
- Tokyo VPS verification is authoritative.
- Permanent branches are never used as scratch directories.
- No merge or deployment occurs without review.
