# ADR-0002: Contract-Based Narrow Waist

Status: accepted

Date: 2026-08-01

## Decision

The system's narrow waist is a small collection of stable, versioned Python
contracts under `core/contracts.py`.

Storage tables, MCP payloads, implementation classes, and model messages are
not the narrow waist. Modules exchange validated contract objects and IDs.

## Rules

- Add only contracts required by an accepted execution plan.
- Prefer frozen dataclasses, enums, and Protocols with explicit fields.
- Version persisted/event schemas independently from Python implementation
  versions.
- Avoid generic `dict[str, Any]` at public module boundaries except for bounded,
  validated event payloads where forward compatibility is required.
- Do not expose raw database connections outside storage implementations.
