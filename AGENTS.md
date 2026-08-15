# Harness Gateway Agent Instructions

Read this file first. Then read `research/PROJECT_STATE.md`,
`research/DEVLOG.md`, the architecture decision records, and the active
execution plan before changing code.

## Mission

Build a durable, recoverable, auditable MCP Harness that lets ChatGPT Web remain
the sole primary reasoning and decision-making agent.

The frozen architecture is:

- Pi-inspired narrow-waist Harness Core.
- Hermes-inspired SQLite state, memory, skills, context, and capability
  patterns.
- Coding Tools MCP as the only coding execution backend.
- ChatGPT Web / Mobile as the only primary Agent loop.
- The user is the runtime authority source; Harness Gateway is the sole
  positive runtime Policy Authority.
- Coding Tools MCP enforces and executes an authorized operation and may only
  narrow or reject it. It does not grant Harness task authority.

## Accepted V1.0 baseline

The V1.0 persistent core skeleton was reviewed and accepted by ChatGPT at
commit `76ce55a65522a8adf75304de76404394ae784bca` on 2026-08-01.

- `task/v1-core-skeleton` remains at the accepted implementation commit.
- `experiment/v1` is frozen at the accepted implementation commit and must not
  be moved.
- `main`, `stable`, and `bootstrap/codex` carry the accepted V1 runtime,
  accepted V2.0 Context Foundation, accepted V2.1 Memory Service, accepted
  V2.2 Skill Registry, the accepted V2.3 closeout history through the
  post-closeout state synchronization `9e55d3ba9503e4e2531c0e3514191632dcb5fc62`,
  and the accepted V3.3 documentation closeout through
  `3a5cb39c2d7cd72272a10ce06079eb3d65146eb6`.
  The accepted V2.3 implementation commit is
  `b4166d30e9190f98c9210266c007f0f0e37e045b`; the original documentation
  closeout remains `aa78b7104adc117a4e2852aab3509093daa0c07f`.
- All 19 deterministic offline tests and the authoritative Tokyo VPS
  verification passed.
- The dedicated `harnessgit` Ed25519 workflow is the stable Git receive path.
- V1.0 was not deployed as a production service.
- The historical V1.0 slice had no MCP transport, Tool Broker, Context Service,
  Memory Service, Skill Registry, delegation, or second model loop.

These accepted-baseline facts do not change the pending-review audit defaults
for new `task/*` branch handoffs below.

## Accepted V2.0, V2.1, V2.2, and V2.3 baseline

ChatGPT accepted the V2 capability-layer plan, and the user separately
authorized V2.0. ChatGPT then accepted the deterministic Context Foundation at
`1b5a089b4395dee4d04f9dbe50f89f2e8dcdf732`.

- V2.0 provides immutable task/event context contracts, deterministic bounded
  assembly, a read-only consistent SQLite snapshot, and exact item/byte/
  candidate omission semantics.
- The historical implementation branch `task/v2-context-foundation` was
  deleted after the accepted fast-forward. The accepted commit remains
  reachable from `main`, `stable`, and `bootstrap/codex`.
- V2.0 retained database schema version `1` with only `0001_core.sql`; all 68
  deterministic offline tests passed at that checkpoint.
- `CONTEXT_PACKET_SCHEMA_VERSION = 1` remains the accepted task/event packet
  compatibility constant. Existing `ContextPacket.create(...)` and
  `ContextService.build_context(task_id)` remain schema 1; the accepted V2.1
  implementation uses separate schema-2 constants and separately
  named factory/service operations.
- `task/v2-memory-plan` is documentation-only. ChatGPT accepted its substantive
  V2.1 Memory Service plan at
  `9bae07eb4dc91a7722b0d17ce50a26484b4b4dd4`.
- The user separately authorized V2.1-only implementation on the historical
  `task/v2-memory-service` branch from exact base
  `176fb0df34d743370b39af41bca9e4bed99c4b19`. ChatGPT reviewed and accepted the
  implementation at `3684f5176fa48fed7bc3a4b91db6f1e6cd120887`.
- V2.1 adds `0002_memory.sql`, the five-operation Memory Service,
  external-content FTS5, explicit schema-2 memory context, runtime code, and
  deterministic tests. The focused suite passed 82/82 and the complete offline
  suite passed 150/150.
- `main`, `stable`, and `bootstrap/codex` were fast-forwarded to the accepted
  V2.1 commit. The merged `task/v2-memory-service` branch was then deleted.
- V2.1 retained database schema version `2` with immutable `0001_core.sql` and
  `0002_memory.sql`.
- The V2.2 Skill Registry plan was accepted at
  `0f751bbdd972a9921f2d41485be7e0ce3325eba1`. The user separately authorized
  V2.2-only implementation from exact closeout base
  `985b3e0f51d679f3de00734f15037f8f14a6cb5b`; ChatGPT Web reviewed and accepted
  the linear implementation at
  `79c832388e0cc13bf71db0828d980eaf8a529993`.
- V2.2 adds the inert Skill Registry, immutable `0003_skill_snapshots.sql`, and
  explicit schema-3 skill context while preserving schema-1/schema-2 APIs and
  bytes. Database schema version `3` and all three immutable migrations are now
  the accepted baseline.
- The authoritative trusted-mode Linux suite passed 232/232 with zero skips.
  The complete Windows suite executed 232 tests on CPython 3.11.15 and 3.14.6:
  231 passed and one native directory-link fixture skipped for missing account
  privilege.
- `main`, `stable`, and `bootstrap/codex` were fast-forwarded to the accepted
  V2.2 closeout history. The review task branch is retained under the central
  repository's no-delete policy.
- No experiment reference was created and no production deployment occurred.
- The user authorized `v2.3-only` on 2026-08-04 after the accepted V2.3 plan
  and documentation closeout. ChatGPT Web accepted the exact implementation
  `b4166d30e9190f98c9210266c007f0f0e37e045b` after the linear P1 fixes and
  expanded recovery matrix. ChatGPT Web accepted the documentation-only
  closeout at `aa78b7104adc117a4e2852aab3509093daa0c07f`; the permanent refs
  were then atomically fast-forwarded through the post-closeout state
  synchronization `9e55d3ba9503e4e2531c0e3514191632dcb5fc62`. The review branch
  remains under the central repository's no-delete policy. No experiment
  reference or production deployment was created.
- Accepted V2.1 facts are `plan_review_status: accepted`,
  `accepted_plan_candidate: 9bae07eb4dc91a7722b0d17ce50a26484b4b4dd4`,
  `implementation_authorized: v2.1-only`,
  `implementation_review_status: accepted`,
  `accepted_implementation_commit: 3684f5176fa48fed7bc3a4b91db6f1e6cd120887`,
  `merge_status: merged`, `implementation_scope: v2.1-only`, and
  `experiment_eligible: false`.

## Accepted V2.2 Skill Registry

- Exact implementation base:
  `985b3e0f51d679f3de00734f15037f8f14a6cb5b`.
- Review branch: `task/v2-skill-registry`; the central repository retains it as
  accepted review history.
- The accepted implementation adds strict inert Skill contracts and parsing,
  configured-root validation, capability-gated Linux/Windows no-follow
  traversal, immutable registry builds, additive `0003_skill_snapshots.sql`,
  and explicit schema-3 skill context while preserving schema-1/schema-2 APIs
  and bytes.
- Accepted database schema version is `3`; `0001_core.sql` and
  `0002_memory.sql` remain immutable.
- ChatGPT Web accepted exact implementation commit
  `79c832388e0cc13bf71db0828d980eaf8a529993` after trusted-mode Linux passed
  232/232 with zero skips. The complete Windows suite executed 232 tests: 231
  passed and one privilege-dependent directory-link fixture skipped; native
  traversal and hard-link rejection passed.
- Accepted facts are `plan_review_status: accepted`,
  `accepted_plan_candidate: 0f751bbdd972a9921f2d41485be7e0ce3325eba1`,
  `implementation_authorized: v2.2-only`, `implementation_present: true`,
  `implementation_review_status: accepted`,
  `accepted_implementation_commit: 79c832388e0cc13bf71db0828d980eaf8a529993`,
  `merge_status: merged`, `implementation_scope: v2.2-only`,
  `experiment_eligible: false`, `deployed: false`, and
  `v2_3_authorized: v2.3-only-after-plan-acceptance`.

## Accepted V2.3 Cross-session Recovery

- Exact implementation base: `23653056b053c76496fbff68824c13fdb0d48300`.
- Review branch: `task/v2-cross-session-recovery`; the central repository
  retains it as accepted review history.
- ChatGPT Web accepted exact implementation commit
  `b4166d30e9190f98c9210266c007f0f0e37e045b` with no P0, P1, or P2 findings.
- V2.3 adds deterministic exact-reference recovery for packet schemas 1, 2,
  and 3, immutable task snapshots, bounded omissions, durable cursors, exact
  manifest/audit digests, additive schema-4 migration `0004_recovery.sql`, and
  explicit manifest-UUID reconstruction.
- The focused recovery suite passed `23/23`; the complete deterministic suite
  executed `255` tests with `254` passing and one existing Windows
  directory-link privilege skip. Compileall, diff checks, schema/FK/readiness,
  rollback, and fsck checks passed.
- Accepted facts are `plan_review_status: accepted`,
  `accepted_plan_candidate: 650c4906fad66efd2bfd9dab457f475a684e31d9`,
  `implementation_authorized: v2.3-only`, `implementation_present: true`,
  `implementation_review_status: accepted`,
  `accepted_implementation_commit: b4166d30e9190f98c9210266c007f0f0e37e045b`,
  `closeout_sha: aa78b7104adc117a4e2852aab3509093daa0c07f`,
  `closeout_review_status: accepted`, `merge_status: merged`,
  `permanent_ref_state_sha: 9e55d3ba9503e4e2531c0e3514191632dcb5fc62`,
  `implementation_scope: v2.3-only`,
  `experiment_eligible: false`, and `deployed: false`.

## Accepted V3.0, V3.1, V3.2, and V3.3 Code Intelligence state

- The accepted V3 plan is
  `docs/exec-plans/active/v3-capability-layer.md`, with substantive plan
  candidate `81f50823c29e98c388e52d007897f5f09dc17b55`.
- The narrowly scoped V3.0 capture-provenance amendment is accepted at
  `36e50ec0aa6c045af1aece5c9e84948ae904ef83` and freezes
  `MAX_CAPTURE_PROVENANCE_BYTES=128`. ChatGPT Web accepted V3.0 implementation
  `fe72aee0823d773f2af3110e9f8b816187f97e9d` and documentation closeout
  `87592cad2c68288ff546972d4850a31542a9c583`.
- The user separately authorized `V3.1-only`. ChatGPT Web accepted exact
  implementation `7047fd5d583da528d393f0f8398d67b874454303`, including the
  minimal twelfth `trg_code_graph_omission_guard`. Trusted Linux CPython
  3.11.15 passed focused `31/31`, full `304/304` with zero skips, and
  `compileall`.
- ChatGPT Web accepted the corrected V3.1 documentation-only closeout
  `bfe277e28c94d1c94854c3be65811d0f8b0dd045` under request
  `closeout-v3.1-fix1-bfe277e28c94-2`. The permanent refs `main`, `stable`,
  and `bootstrap/codex` were then atomically synchronized to that SHA under
  `permanent-ref-v3.1-normalize-bfe277e-3`; `experiment/v1` remained frozen.
- The separately authorized V3.2 implementation `06e7329764dbdcb7616bda311bc411bb8c03d7a7` adds only
  deterministic bounded forward/reverse impact traversal over one exact
  schema-6 graph. ChatGPT Web accepted it under
  `implementation-v3.2-fix2-06e7329764db-3` with no P0, P1, or P2 findings;
  trusted Linux passed focused `47/47`, full `320/320` with zero skips, and
  `compileall`.
- ChatGPT Web accepted the V3.2 documentation-only closeout `8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1` under
  request `closeout-v3.2-8a25c83c6104-1`. The permanent refs `main`, `stable`, and
  `bootstrap/codex` were atomically normalized to that exact SHA under
  `permanent-ref-v3.2-normalize-8a25c83-1`; `experiment/v1` remained frozen.
- Continued staged development activated only V3.3. Desktop Codex created
  `task/v3-code-context` directly from exact permanent-ref base `8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1`.
  ChatGPT Web accepted exact implementation `fd9489e6c689bea04e3c143680ff01f53a583d94`, whose exact parent is
  `8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1`, under request
  `implementation-v3.3-fd9489e6c689-1` with no P0, P1, or P2 findings.
- Accepted V3.3 adds the independent schema-1 `CodeContextPacket`, frozen
  request/candidate/tagged-item/omission contracts, exact fact and packet
  digests, complete-wrapper `byte_count`, mandatory caller-ranked roots,
  closed node/relationship/file-span candidates, exact V3.2 replay, and
  deterministic item-before-byte prefix selection. The SQLite entry point reads
  one exact graph in one transaction and persists no packet or result.
- Trusted Linux CPython 3.11.15 passed focused `62/62`; bounded full partitions
  totalled `404/404` with zero skips, and `compileall` passed. The Web
  environment explicitly could not reproduce the local handoff's single
  `335`-test full-suite shape. Local CPython 3.11.15 passed focused `62/62`,
  complete `335` with the one existing Windows directory-link privilege skip,
  and `compileall`.
- Current V3.3 state is
  `implementation_authorized: v3.3-only-under-accepted-staged-development`,
  `implementation_present: true`, `implementation_review_status: accepted`,
  `accepted_implementation_commit: fd9489e6c689bea04e3c143680ff01f53a583d94`,
  `implementation_review_request: implementation-v3.3-fd9489e6c689-1`,
  `closeout_review_status: accepted`,
  `accepted_closeout_commit: 3a5cb39c2d7cd72272a10ce06079eb3d65146eb6`,
  `merge_status: merged`,
  `permanent_ref_state_sha: 3a5cb39c2d7cd72272a10ce06079eb3d65146eb6`,
  `experiment_eligible: false`, and `deployed: false`.
- ChatGPT Web accepted the V3.3 closeout under
  `closeout-v3.3-3a5cb39c2d7c-1`; the permanent refs were atomically
  normalized under `permanent-ref-v3.3-normalize-3a5cb39-1`.
- The accepted post-V3 E0 execution-plane closeout is
  `5c347341fdbfd70d731de1e1c2598368f38a16d3`. The permanent refs and retained
  `task/post-v3-execution-plane-plan` ref were normalized to that exact SHA
  under `permanent-ref-post-v3-e0-normalize-5c34734-1`.
- The user subsequently authorized only the documentation-only E0-R authority
  rebaseline. Its candidate plan is
  `docs/exec-plans/active/post-v3-execution-authority-rebaseline.md` on
  `task/post-v3-authority-rebaseline`; ChatGPT Web accepted the exact plan
  candidate `0d1aa2b6239485ccc28ffaaba344ee0a2cd9879f` under
  `plan-review-e0r-0d1aa2b62394-1` with P0/P1/P2 all zero. The
  documentation-only closeout was accepted at
  `b25cc7c476a76609b4051231a8da7a304d22c341`; `main`, `stable`, and
  `bootstrap/codex` now carry that exact state.
- E0-R changes documentation only. It adds no runtime, migration, dependency,
  deployment, or experiment and moves no permanent reference.
- The historical uncommitted `task/post-v3-tool-broker` worktree remains a
  read-only salvage source and is not the active implementation workspace.
- The user subsequently authorized replacement-E1-only implementation
  preparation. The clean `task/post-v3-tool-broker-authority` branch is based
  on the remotely verified `b25cc7c476a76609b4051231a8da7a304d22c341` and its
  activating candidate is
  `docs/exec-plans/active/post-v3-tool-broker-authority.md`. The first exact-SHA
  review returned P0=0, P1=4, P2=1; its correction child
  `e5153e5bc0abe64595306634b90d1381efceafd9` was then rereviewed under
  `plan-review-replacement-e1-fix1-e5153e5bc0ab-1` with P0=0, P1=6, P2=1.
  The second correction `8ecb25dd7317636dcae6007cc9126ba6e9495761`
  was reviewed under `plan-review-replacement-e1-fix2-8ecb25dd7317-1` and
  returned `changes_requested`, P0=0, P1=2, P2=2. The third correction
  `2d920e57adb32eaab941b2d60ffb80b1d8770841` was reviewed under
  `plan-review-replacement-e1-fix3-2d920e57adb3-2` and returned
  `changes_requested`, P0=0, P1=1, P2=1. The current fourth-correction candidate
  remains documentation-only and closes the exact aggregation full/delta/
  saturation identity, complete local Tool-event payload and parent-chain
  parity, and committed-blob provenance correction before any migration 7,
  runtime source, permanent-ref movement, E2+, deployment, experiment, or V4
  work starts.
- E0-R review, closeout, permanent-ref normalization, and separate
  replacement-E1 authorization are complete. On 2026-08-16 the user cancelled
  ChatGPT Web review as a development gate and directed Desktop Codex to finish
  the established local sequence continuously through E4 without intermediate
  Web or user approval gates. Remote push and VPS delivery occur only after E4
  is complete and verified.
- The active `task/post-v3-tool-broker-authority` worktree now contains the
  uncommitted replacement-E1 implementation candidate. Slices A-C are complete:
  deterministic authority/Tool contracts, additive schema 7 and SQLite
  authority/Tool transactions, and the transport-free Tool Broker with a real
  `offline.echo` AuthorityService -> SQLite -> adapter vertical path. Slice D
  documentation, concurrency/crash verification, semantic reopen checks,
  containment, trust-boundary hardening, and transaction artifacts are complete
  locally. The intermediate identity is `pending-local-commit`, with no remote
  push.
- The same linear local development now proceeds through E2, E3, and
  E4. Those slices are authorized next but are not yet implemented. E5 and V4
  remain inactive, and no deployment, experiment, model/Agent loop, delegation,
  or production service change is part of the current candidate.

## Non-negotiable boundaries

- The Harness Core is model-free and deterministic.
- The user is the authority source and Harness Gateway is the sole positive
  runtime Policy Authority. A `TaskCapabilityLease` is one immutable
  grant/version; positive authorization additionally requires its exact
  binding, current append-only lifecycle/head evidence, and trusted half-open
  time validity. Mutable state is not part of the lease digest.
- Lease heads use only `active`, `revoked`, and `expired_observed`. A never-
  issued family has zero head rows; `empty` is only the nonpersisted expected-
  absence CAS sentinel. Every legal head change, including expiry
  observation and fresh-evidence reissue after a terminal/time-expired head,
  uses exact-head CAS; an old revoked/expired version is never reactivated.
  Principal-HMAC rotation is an authority-neutral observation and cannot move
  the head or stable family selector.
- Authority time is monotonic. An accepted within-skew source rollback uses
  `max(source_now, persisted_high_water_mark)` for every authorization/expiry
  comparison and persists the result atomically; beyond-skew rollback fails
  closed. Harness derives each new version's `issued_at` and `not_before` as
  that exact time. Every version-creating action requires a nonempty tuple and
  expiry strictly after that time within the maximum lifetime; invalid/empty
  proposals are rejected before the total disjoint grant/restrict/renew/replace
  classifier. `revoke` is a separately typed no-new-version action. Clock skew
  can never revive expired authority.
- Lease authority is a sorted, unique, bounded tuple of
  `(capability, resource_kind, resource_identity_digest)` grants. The first
  release uses only enforceable coarse identities such as the exact task,
  execution target, and whole normalized workspace root; it does not claim
  path, destination, process, or session precision the backend cannot enforce.
- Authentication, OAuth scopes or task claims, caller/model text, MCP
  annotations, catalog metadata, adapter output, Coding Tools permission mode,
  and operating-system privilege cannot mint, expand, renew, or reactivate a
  task capability lease.
- Coding Tools MCP remains the execution/enforcement mechanism. It may reject
  or further confine an authorized action but must never expand Harness
  authority. Harness must not claim a capability the backend cannot enforce.
- Operational admission is separate from lease authority. A `DispatchClaim`
  fences worker ownership and never grants authority. After durable dispatch,
  prior authority covers only the already-claimed adapter call and terminal
  persistence; every new I/O or session control requires current authority and
  fresh admission. Historical dispatch/session `lease` names must become
  `DispatchClaim`, `SessionOwnerClaim`, or `SessionRootFence` before schema 7.
- Completed authority receipts are immutable; later duplicate, conflict, or
  replay observations are separate append-only facts. Receipts distinguish
  prior/result selected immutable grants from prior/result currently effective
  grants, so late revoke preserves history without treating expired authority
  as effective. Tool-authorization and
  authority-change denials use separately typed bounded digest-only audit paths
  after authentication/confinement and never leave partial authority state.
  A conflicting reuse or rejected replay atomically appends its evidence
  observation with the linked denial/delta/first-saturation fact after the
  failed authority transaction rolls back; neither half may persist alone.
- Containment is a closed-trigger deterministic internal negative-safety path,
  not a caller Tool. It binds the exact task/dispatch/session/target and current
  claim/owner/fence evidence, may only stop/narrow at most once, and cannot
  grant, cross bindings, guess handles, or replay uncertain execution. Its
  authority trigger is result-based: any accepted head change or trusted-time
  expiry that leaves an active operation's exact required grants uncovered,
  including grant-removing `replace`, triggers containment; a restoring reissue
  cannot cancel an already committed request.
- Every receipt read still requires current ingress authentication and
  revocation checks plus exact negative confinement and ownership. Read-first
  idempotency bypasses only current capability-lease reevaluation.
- ChatGPT Web / Mobile alone owns progress-before-escalation sequencing and any
  minimum incremental escalation choice. Harness evaluates only the submitted
  operation, returns its exact minimal missing enforceable grants, and never
  plans, selects, queues, retries, continues work, or initiates a grant.
- Future E4 task creation requires a separately typed, one-use
  `ProjectTaskCreateGrant` from the same Harness authority, consumed atomically
  with the durable create receipt. Both bind a domain-separated canonical
  create-request digest; same-ID/different-bytes conflicts, and current project-
  level receipt access checks remain mandatory. It grants no descendant task or
  tool authority and is unavailable in E1.
- Do not add an LLM provider, model adapter, prompt loop, autonomous planner, or
  tool-call continuation loop.
- Do not copy Pi's Agent loop, model layer, unrestricted Bash/file tools, TUI,
  or Web UI into this repository.
- Do not add Hermes Agent runtime or its autonomous loop.
- Do not reimplement `read_file`, `apply_patch`, `exec_command`, Git, PTY, or
  command sandboxing. Those remain owned by Coding Tools MCP.
- Delegation remains disabled until V4 and must never become an implicit
  fallback.
- Do not modify, restart, redeploy, or reconfigure the production Coding Tools
  MCP service.
- Do not use root, modify systemd/firewall/SSH, or deploy a service as part of a
  coding task.
- Do not read, print, copy, or commit secrets, tokens, keys, `.env` files,
  browser credentials, or production configuration.

## Narrow-waist rule

Modules communicate through stable contracts defined under
`core/contracts.py`. Business modules must not depend directly on another
module's SQLite tables, private classes, or transport implementation.

The intended stable concepts include:

- Task and TaskStatus
- HarnessEvent
- ContextPacket
- TaskCapabilityLease, TaskAuthorizationDecision, and DispatchClaim
- ProjectTaskCreateGrant (future E4 only)
- ToolInvocation and ToolResult
- ArtifactReference
- CheckpointReference

Create only the contracts required by the current execution plan. Do not invent
future APIs speculatively.

## Repository roles

- `main`: reviewed integration history; not a scratch branch.
- `stable`: verified stable baseline.
- `bootstrap/codex`: reviewed base for desktop Codex task branches.
- `research/chatgpt`: ChatGPT-led research and experiment preparation.
- `rescue/main`: Harness repair only.
- `task/*`: short-lived candidate implementation branches.
- `experiment/*`: frozen measured versions created only after review.

Desktop Codex must create a `task/*` branch from the complete SHA returned by a
fresh `git ls-remote origin refs/heads/bootstrap/codex` verification, push only
that task branch, and never merge or force-push. A local `bootstrap/codex` or
`origin/bootstrap/codex` name is not a trusted base unless its full SHA was
explicitly synchronized to that same remotely verified value.

A permanent-ref fast-forward is a separate closeout operation, not part of the
task implementation workflow. It requires explicit user authorization and must
be atomic and fast-forward-only.

## Engineering requirements

- Python 3.11+.
- Accepted V1.0 uses only the standard library; any later dependency requires
  explicit permission in its accepted execution plan.
- SQLite state must use explicit migrations, foreign keys, bounded data,
  transactions, busy timeout, and WAL when supported.
- Applied migrations are immutable. Fixes use a new migration.
- Event history is append-only.
- State transitions are explicit and tested.
- Paths are normalized and validated.
- Persisted JSON and text fields have documented size limits.
- Tests must be deterministic, offline, and fast.
- Separate environment limitations from source regressions.
- Avoid dependencies unless the active execution plan explicitly permits one.

## Required task workflow

1. Confirm branch and working-tree state.
2. Read required project files and relevant implementation/tests.
3. Implement only the active plan.
4. Run focused tests, then the documented broader tests.
5. Update `research/DEVLOG.md` and `research/PROJECT_STATE.md` factually.
6. Review `git diff --check`, complete diff, and status.
7. Keep intermediate work local through E4. Create and push the verified task
   history only at the E4 completion/delivery gate.

Every new task-branch handoff reports:

- branch, base commit, and candidate commit
- files changed and purpose
- exact tests and results
- known failures and untested paths
- storage and security impact
- remaining work
- `change_origin: codex-bootstrap`
- `review_status: local-development-continuing-to-e4`
- `implementation_review_status: local-development-continuing-to-e4`
- `experiment_eligible: false`
