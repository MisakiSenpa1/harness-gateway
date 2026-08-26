# ChatGPT Web Self-Iteration Closure

Status: accepted by current user instruction

Date: 2026-08-24

## Goal

Close the current ChatGPT Web development loop without adding a second model
loop or changing the production Coding Tools MCP service:

`Harness edit -> deterministic tests -> Git commit/push -> isolated Candidate
-> dependency-complete acceptance -> promote or rollback`.

## Frozen architecture

- ChatGPT Web remains the sole reasoning/decision Agent.
- Harness Gateway remains the sole positive runtime policy authority.
- Coding Tools MCP remains the sole coding execution backend.
- Direct Coding Tools remains the ADR-0001 rescue/release-executor channel and
  is not used for ordinary source-file writes.
- V4 delegation remains disabled.

## Source and Git closure

- Tracked source-file changes use only Harness `coding_apply_patch`.
- The existing E4 `coding_exec_command` may execute a bounded Git metadata
  closure (`git add`, `git commit`, `git push`) for the exact task worktree.
  This does not add a Gateway Git implementation; Git remains executed by
  Coding Tools MCP under the existing process capability and workspace fence.
- No shell redirection, generated source rewrite, `sed`, `perl -pi`, or other
  source-file mutation is permitted in the Git closure command.
- Commit and push must occur only after focused tests, compile checks,
  `git diff --check`, complete diff review, and status review pass.
- The release source bare repository has a dedicated `github` offsite remote.
  Before a new Candidate handoff begins, `research/offsite_git_backup.py`
  pushes all local heads and tags to that remote and verifies every local ref
  by exact object ID.  This offsite gate runs before runtime authority loading,
  worktree preparation, database staging, or any public-route change.
- Offsite push or verification failure aborts the new Candidate handoff.  It
  does not stop, restart, mutate, or roll back the already-running predecessor.
  Git authentication is repository-local deployment configuration and is not
  embedded in source, handoff plans, or Candidate runtime arguments.

## Test closure

- `research/self_iteration_test_runner.py` is the canonical repository test
  entry. It uses only the standard library and forces the candidate worktree's
  `src/` ahead of any interpreter-installed Harness package while preserving
  the repository root for test helper imports.
- The task-local system Python is the mandatory pre-commit deterministic
  environment for tests whose accepted dependency surface is available there.
- Missing third-party packages are an environment limitation, never silently
  repaired through unreviewed task workload network access.
- Dependency-complete tests execute at the isolated Candidate acceptance gate
  using the already reviewed E5 runtime environment. A Candidate cannot be
  promoted unless those tests pass.

## Candidate and release closure

- A release is identified by one full Git commit SHA on the canonical
  `task/chatgpt-self-iteration-handoff` source branch and the matching pushed
  bare-repository ref. No dirty worktree is a release input. Candidate handoff
  additionally requires that this canonical ref, and every other local
  head/tag, is present on the offsite `github` remote at the same object ID.
- The handoff provisioner may consume a pre-existing canonical task ref only
  when the bare ref resolves to the exact sealed full `worktree_commit`; it
  never creates, moves, force-updates, or otherwise repairs a differing ref.
- Candidate materialization uses an isolated `candidate-final-<sha>` / matching
  worktree identity and does not modify the production Coding Tools MCP.
- Bootstrap database staging reads Candidate-B; successor staging reads the
  exact sealed predecessor Candidate-Final database, preserving the newest
  durable task/DCR/OAuth/authority history through SQLite backup while never
  writing the predecessor database.
- Downstream OAuth identity is project-bound rather than task-generation-bound.
  New access/refresh records bind the fixed issuer/audience/client/project/
  subject tuple and therefore survive later Candidate task changes. Retired
  task-bound access tokens remain inactive. Only refresh tokens whose legacy
  binding matches a bounded, fully verified `predecessor.json` lineage may be
  rotated once into the project binding; scopes cannot expand and introspection
  still projects only the current Candidate task ID.
- Acceptance must include source preflight, storage integrity, mTLS validity,
  OAuth discovery, unauthenticated MCP behavior, dependency-complete focused
  regressions, canary health, and public-route rollback evidence.
- Candidate `/healthz` verification uses a 30-second read bound. The sealed
  Authority health path is intentionally stronger than a shallow liveness
  probe and may approach the former 10-second bound during first-generation
  predecessor-lineage initialization; OAuth/DCR transport bounds remain
  unchanged and independently bounded.
- Promotion is fail-closed: a failed Candidate restores the prior known-good
  public route. A successor Candidate binds one canonical non-secret
  `predecessor.json` containing the prior Candidate-Final ID, source commit,
  binding digest, and task ID. The predecessor sealed binding/worktree and
  public health must verify before it can be stopped.
- The private Coding Tools Harness Backend Mode listener on `127.0.0.1:28668`
  is part of the same Candidate generation. It is never repaired with a
  mutable default-cwd operation. The controller derives the exact backend
  workspace from the sealed handoff binding, verifies the reviewed backend
  source commit and confinement fingerprint, then switches the PID-file-owned
  listener together with the Gateway route. Promotion failure and explicit
  rollback restore the predecessor CTM workspace before restoring the
  predecessor Gateway; Candidate-B remains only the second-level
  disaster-recovery route. No permanent ref is moved by deployment control.
- For this closure bootstrap, ChatGPT Web may use the retained direct Coding
  Tools channel to execute the deployment-only Candidate controller outside
  the task workspace. This is an explicit ADR-0001 rescue/release operation,
  not a source-development path and not a Codex dependency.
- If a task-generation cutover makes the ChatGPT connector unavailable before
  the project-bound OAuth bridge exists, the same ADR-0001 rescue channel may
  carry exactly that bounded bridge source change in an isolated checkout.
  Normal source development returns to Harness immediately after the connector
  refreshes successfully.

## Completion condition

The loop is complete when one commit produced from the Harness-owned worktree
is pushed to the central bare repository and independently verified on the
offsite Git remote, its Candidate passes the complete acceptance gate, the
public route and private CTM backend both resolve to that same sealed generation
after promotion (or the prior generation is proven restored on failure), and
the same ChatGPT Harness connection can read and execute against the resulting
Git worktree without a manual CTM workspace switch.
