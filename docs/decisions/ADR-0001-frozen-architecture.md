# ADR-0001: Frozen Harness Architecture

Status: accepted

Date: 2026-08-01

## Decision

Build an independent MCP-native Harness Gateway with:

1. ChatGPT Web / Mobile as the sole primary reasoning and decision Agent.
2. A Pi-inspired narrow-waist, model-free Harness Core.
3. Hermes-inspired durable SQLite state, context, memory, skills, and recovery
   patterns.
4. Coding Tools MCP as the only coding execution backend.
5. Optional delegation disabled until V4 and excluded from formal ChatGPT-only
   benchmark tasks.

## Consequences

- Harness Gateway is a separate repository and process from Coding Tools MCP.
- The verified `adaptive-coding-mcp` V0 remains an unchanged comparison
  baseline.
- Gateway failure does not remove the original Coding Tools MCP rescue channel.
- No second primary model loop exists in the production path.
- Pi and Hermes are architectural references; their Agent loops are not copied
  into the main path.

## Rejected alternatives

- Embedding Harness Core directly into the Coding Tools MCP fork.
- Running Pi's complete Agent runtime behind ChatGPT.
- Running Hermes Agent as a second primary Agent.
- Reimplementing coding execution, shell, Git, or workspace security inside the
  Gateway.
