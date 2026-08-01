# Local Codex and Tokyo VPS Verification

## Canonical repository

```text
harnessgit@74.222.12.220:/srv/chatgpt-mcp-workspace/harness-gateway-infra/repo.git
```

Desktop Codex uses a dedicated Ed25519 key kept outside this repository. The
only SSH identity used for Git receive operations is `harnessgit`; root pushes
are not part of the supported workflow.

`harnessgit` and `coding-mcp` share numeric GID `992`. The bare repository uses
setgid directories and group-writable permissions so received objects inherit
the shared group. Git's system-level `safe.directory` is limited to this single
bare repository path. Mode `777`, wildcard safe-directory entries, and
post-push repair of root-owned loose objects are not used.

## Desktop workflow

```bash
git clone harnessgit@74.222.12.220:/srv/chatgpt-mcp-workspace/harness-gateway-infra/repo.git harness-gateway
cd harness-gateway
git switch bootstrap/codex
git switch -c task/<task-name>
```

Open the repository root in Codex and execute the approved active plan for the
task. Push only that task branch:

```bash
git push -u origin task/<task-name>
```

After the push, stop and hand the branch name and commit hash to ChatGPT. Never
push a permanent branch, merge remotely, or force-push.

## VPS verification

ChatGPT creates a short-lived worktree below:

```text
/srv/chatgpt-mcp-workspace/harness-gateway-infra/verification/
```

Candidates are tested and reviewed there. Permanent worktrees are not used
for scratch verification. No service is deployed or restarted during review.

The V1.0 core skeleton was authoritatively verified and accepted at
`76ce55a65522a8adf75304de76404394ae784bca`. To reproduce that verification,
run from a short-lived verification worktree:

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
