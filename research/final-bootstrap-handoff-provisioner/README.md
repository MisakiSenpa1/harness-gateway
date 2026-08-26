# Final handoff provisioner

This is a **deployment-only**, finite E4 bootstrap helper.  It is not loaded
by the Gateway, it starts no process, it changes no Coding Tools MCP setting,
and it has no task-creation or authority API exposed to ChatGPT.

Its only permitted sequence is:

1. create and verify one clean independent Git checkout from the sealed bare
   Harness repository;
2. consume one already-signed `ProjectTaskCreateGrant` for the deterministic
   task-create request;
3. accept one already-signed nine-grant bootstrap lease;
4. make the newly created task `active` through the existing E4 durable write
   receipt;
5. accept one already-signed restriction to the ordinary eight runtime grants;
6. write a no-overwrite canonical candidate binding.

The final runtime grants are exactly:

- `harness.task.read` on the exact task;
- `coding.workspace.read`, `coding.workspace.write`, and `coding.git.read` on
  the one worktree root;
- `coding.process.exec` on that worktree root and on the fixed Coding Tools
  target; and
- `coding.process.session` on that worktree root and on the fixed Coding Tools
  target.

The temporary ninth grant is `harness.task.write` on the exact task.  It is
required only for the durable `created -> active` transition and is absent
from the final runtime lease.  The helper never creates authority evidence or
reads a signing/verification key.  A deployment-owned zero-argument context
factory returns the already configured trusted provider, trusted clock,
project binding, and task-binding resolver; opaque signed presentations are
read only for the one verification call and are never copied to state/output.

The task resolver's ingress HMAC is intentionally task-scoped and therefore
domain-separated from the project binding used by the create grant.  The
provisioner requires the same project, stable principal identity, HMAC key
identifier, target, root, and exact task identifier; it does not equate the
two different HMAC digest values.

## Sealed plan and invocation

`handoff-plan.json` must be canonical JSON and bind the final candidate source,
the final loopback backend, observed catalog/policy digests, exact worktree
path/branch/commit, and expected `origin` push ref.  On the VPS the CLI rejects
any source repository, project, target, backend endpoint, protocol/server
identity, tool count, branch, or worktree parent outside the fixed final
layout.

`candidate_handoff_runner.py` is the required candidate-only invocation.  A
deployment-owned zero-argument factory returns the existing in-memory runtime
components plus a `presentation_producer` with exactly two methods:

- `present_project_task_create_grant(ProjectCreateIntent) -> bytes`; and
- `present_authority_change(AuthorityChangeIntent) -> bytes`.

The runner obtains the three one-use signed presentations only in memory and
passes each once to the provisioner through an anonymous `/proc/self/fd/*`
pipe.  It creates no presentation file and prints only the provisioner's
digest-only result.  Before loading the deployment runtime or preparing a
Candidate worktree, it pushes every local branch and tag from the sealed source
bare repository to the required offsite Git remote and verifies every local
ref by object ID.  A failed push or verification aborts the handoff before any
Candidate state changes.  It rejects every non-POSIX host.  No credential, key,
presentation, or configuration path is an argument or environment value; Git
authentication is resolved by the named remote's normal repository-local Git
configuration:

```text
PYTHONPATH=src:research/final-bootstrap-handoff-provisioner \
  python3 research/final-bootstrap-handoff-provisioner/candidate_handoff_runner.py \
  --plan HANDOFF_PLAN.json --state HANDOFF_STATE.json --database GATEWAY.sqlite3 \
  --binding-output HANDOFF_BINDING.json \
  --runtime-context DEPLOYMENT_OWNED_MODULE:build_candidate_handoff_runtime \
  --offsite-remote github \
  --create-grant-expires-at UTC_TIMESTAMP \
  --bootstrap-lease-expires-at UTC_TIMESTAMP \
  --runtime-lease-expires-at UTC_TIMESTAMP
```

The lower-level staged CLI remains useful for synthetic tests and isolated
recovery analysis.  It never manufactures presentations and accepts opaque
presentation handles only:

```text
PYTHONPATH=src:research/final-bootstrap-handoff-provisioner \
  python3 research/final-bootstrap-handoff-provisioner/handoff_provision.py \
  --plan HANDOFF_PLAN.json --state HANDOFF_STATE.json --database GATEWAY.sqlite3 \
  prepare-worktree

# CONTEXT_FACTORY is deployment-owned and returns no serialized key material.
PYTHONPATH=src:research/final-bootstrap-handoff-provisioner \
  python3 research/final-bootstrap-handoff-provisioner/handoff_provision.py \
  --plan HANDOFF_PLAN.json --state HANDOFF_STATE.json --database GATEWAY.sqlite3 \
  create-task --runtime-context CONTEXT_FACTORY \
  --create-grant-presentation /proc/self/fd/3 3<CREATE_GRANT_PRESENTATION

PYTHONPATH=src:research/final-bootstrap-handoff-provisioner \
  python3 research/final-bootstrap-handoff-provisioner/handoff_provision.py \
  --plan HANDOFF_PLAN.json --state HANDOFF_STATE.json --database GATEWAY.sqlite3 \
  bootstrap-lease --runtime-context CONTEXT_FACTORY \
  --authority-presentation /proc/self/fd/3 --requested-expires-at UTC_TIMESTAMP \
  3<BOOTSTRAP_PRESENTATION

PYTHONPATH=src:research/final-bootstrap-handoff-provisioner \
  python3 research/final-bootstrap-handoff-provisioner/handoff_provision.py \
  --plan HANDOFF_PLAN.json --state HANDOFF_STATE.json --database GATEWAY.sqlite3 \
  activate-task --runtime-context CONTEXT_FACTORY

PYTHONPATH=src:research/final-bootstrap-handoff-provisioner \
  python3 research/final-bootstrap-handoff-provisioner/handoff_provision.py \
  --plan HANDOFF_PLAN.json --state HANDOFF_STATE.json --database GATEWAY.sqlite3 \
  restrict-runtime --runtime-context CONTEXT_FACTORY \
  --authority-presentation /proc/self/fd/3 --requested-expires-at UTC_TIMESTAMP \
  --binding-output HANDOFF_BINDING.json 3<RUNTIME_RESTRICTION_PRESENTATION
```

`verify` reopens the canonical state and binding, checks the physical Git
worktree is clean on the exact branch and commit, verifies the active task is
version 1, and evaluates the eight final grants through the trusted authority.
The candidate startup path must call `verify_deployed_workspace()` on the
binding before it constructs its Coding Tools client; that function checks the
actual branch and commit again and derives only the manifest-bound runtime
environment.
