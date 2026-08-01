# Local Codex and Tokyo VPS Verification

## Canonical repository

```text
/srv/chatgpt-mcp-workspace/harness-gateway-infra/repo.git
```

The bare repository is configured as a shared Git repository so root SSH pushes
remain group-writable by the MCP service account.

## Desktop workflow

```bash
git clone root@<TOKYO_VPS>:/srv/chatgpt-mcp-workspace/harness-gateway-infra/repo.git harness-gateway
cd harness-gateway
git switch bootstrap/codex
git switch -c task/v1-core-skeleton
```

Open the repository root in Codex and execute:

```text
docs/exec-plans/active/v1-core-skeleton.md
```

Push only the task branch:

```bash
git push -u origin task/v1-core-skeleton
```

## VPS verification

ChatGPT creates a short-lived worktree below:

```text
/srv/chatgpt-mcp-workspace/harness-gateway-infra/verification/
```

The candidate is tested and reviewed there. Permanent worktrees are not used
for scratch verification. No service is deployed or restarted during review.
