# Harness Gateway

Harness Gateway is an MCP-native, model-free Harness Core for ChatGPT Web.

The frozen target architecture is:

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

V1.0 persistent core skeleton was reviewed and accepted by ChatGPT at commit
`76ce55a65522a8adf75304de76404394ae784bca`. It provides immutable contracts,
ordered SQLite migrations, an optimistic Task Store, an append-only Event Log,
restart recovery, and an offline health command. All 19 deterministic offline
tests and the authoritative Tokyo VPS verification passed.

`task/v1-core-skeleton` remains at the accepted implementation commit and
`experiment/v1` is frozen there. `main`, `stable`, and `bootstrap/codex` carry
that implementation plus reviewed documentation through
`51baa86eeae4056835e0053cda34bcaae5d28ff8`. The implementation and its limits
are documented in:

```text
docs/architecture/V1_CORE.md
```

The verified upstream Coding Tools MCP V0 comparison baseline lives in the
separate `adaptive-coding-mcp` repository at `experiment/v0`.

V1.0 has not been deployed as a production service. It does not yet include an
MCP transport, Tool Broker, Context Service, Memory Service, Skill Registry,
delegation, or a second model loop.

## Accepted V2 capability plan

The documentation-only V2 plan is at:

```text
docs/exec-plans/active/v2-capability-layer.md
```

ChatGPT has reviewed and accepted the plan. It defines four separately reviewed
slices: V2.0 deterministic bounded
context assembly, V2.1 scoped/versioned memory with SQLite FTS5 and
CJK-compatible lexical search, V2.2 deterministic local/administrator
`SKILL.md` validation and snapshots, and V2.3 exact-reference cross-session
recovery.

The user subsequently authorized V2.0 implementation only. The
`task/v2-context-foundation` branch now contains a deterministic task/event
Context Foundation candidate documented in:

```text
docs/architecture/V2_CONTEXT.md
```

The candidate is pending ChatGPT review. No V2 runtime capability is accepted,
merged into a permanent branch, frozen as an experiment, or deployed. V2.1
Memory, V2.2 Skills, and V2.3 recovery remain unauthorized. The candidate adds
no MCP transport, Coding Tools MCP client, Tool Broker, production deployment,
code/symbol indexing, embeddings/vector search, automatic context compression,
delegation, additional model calls, Pi/Hermes Agent loops, network skill
installation, or arbitrary plugin execution.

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

Only modules required by an accepted active execution plan may be created.

## Offline verification

Run the complete suite from the repository root:

```bash
python -m unittest tests.test_context -v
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
