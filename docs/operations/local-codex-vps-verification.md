# Local Codex and Tokyo VPS Verification

## Canonical repository

```text
/srv/chatgpt-mcp-workspace/harness-gateway-infra/repo.git
```

The bare repository is owned by the MCP service account. Root SSH can clone and
push during bootstrap, but a root push may create root-owned loose Git objects
on this VPS filesystem. After each push, ChatGPT must verify repository object
ownership before performing review commits or branch integration.

Do not solve this with mode `777`. A later operations task should provide a
dedicated Git service identity or a receive-pack wrapper that always runs as the
repository owner. Until then, one candidate push followed by one ownership check
is the supported workflow.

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

After the push, stop and hand the branch name and commit hash to ChatGPT. Do not
perform another push until the VPS repository ownership check is complete.

## VPS verification

ChatGPT creates a short-lived worktree below:

```text
/srv/chatgpt-mcp-workspace/harness-gateway-infra/verification/
```

The candidate is tested and reviewed there. Permanent worktrees are not used
for scratch verification. No service is deployed or restarted during review.

For the V1 core-skeleton candidate, run from the short-lived verification
worktree:

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
python3 -m compileall -q src tests
git diff --check
git status --short --branch
(
  cd src
  python3 -m harness_gateway.server --db ../runtime/harness.db health
)
```

The health process is offline-only and does not connect to or modify the
production Coding Tools MCP service.
