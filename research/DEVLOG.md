# Harness Gateway Development Log

## 2026-08-01

- Froze the project architecture as a Pi-inspired narrow-waist Harness Core
  with Hermes-inspired persistent state/capability patterns and Coding Tools MCP
  as the only coding execution backend.
- Confirmed ChatGPT Web / Mobile remains the sole primary reasoning Agent.
- Chose an independent Gateway repository rather than modifying the Coding
  Tools MCP V0 baseline.
- Defined module responsibilities, narrow-waist rules, branch workflow, and
  source-provenance requirements.
- Prepared the first desktop Codex task: V1 persistent Task Store and Event Log
  core skeleton.
- Created the central bare repository and four permanent isolated worktrees.
- Disabled non-fast-forward pushes and branch deletion in the central repo.
- Confirmed this VPS filesystem does not permit the setgid directory mode needed
  for automatic shared-repository ownership inheritance. Root SSH pushes remain
  usable during bootstrap, but each push requires an object-ownership check
  before review or integration.
- No Gateway runtime, MCP transport, external dependency, production change, or
  deployment has been introduced yet.
