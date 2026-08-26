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
- Established the stable Git receive path with a dedicated desktop Ed25519 key
  and SSH identity `harnessgit`.
- Configured `harnessgit` and `coding-mcp` to share numeric GID `992`; the bare
  repository uses setgid directories and group-writable permissions.
- Limited Git's system `safe.directory` configuration to the single Harness
  Gateway bare repository. Root pushes and post-push loose-object ownership
  repairs are no longer part of the workflow.
- At the preparation checkpoint, no Gateway runtime, MCP transport, external
  dependency, production change, or deployment had been introduced.
- Implemented the V1 candidate's frozen task, event, and health contracts using
  only the Python standard library.
- Added ordered SQLite migration discovery, normalized SHA-256 applied-file
  checksums, foreign keys, a 5,000 ms busy timeout, WAL with explicit DELETE
  fallback, explicit write transactions, and idempotent cleanup.
- Added the optimistic Task Store lifecycle and append-only Event Log. Task
  creation and successful status changes write their audit events atomically
  with the task mutation.
- Added canonical bounded JSON payload validation, UUID/UTF-8/path validation,
  event sequence filtering, append-only database triggers, restart recovery,
  and the offline JSON health command.
- Added V1 architecture, limits, local verification, Tokyo VPS verification,
  storage, and known-limitation documentation.
- Ran `python -m unittest discover -s tests -p 'test_*.py' -v`: 17 tests
  passed with exit code 0. Ran `python -m compileall -q src tests`: exit code 0.
- The candidate adds no MCP transport, Coding Tools MCP integration, context,
  memory, skills, artifacts, checkpoints, delegation, model provider, Agent
  loop, network listener, telemetry, external dependency, deployment, or
  production-service change.
- Tightened UUID input validation during final review so task IDs, parent task
  IDs, and parent event IDs must exactly match canonical lowercase UUID text.
- Ran the final-review suite with
  `python -m unittest discover -s tests -p "test_*.py" -v`: 19 tests passed
  with exit code 0. Ran `python -m compileall -q src tests`: exit code 0.
- ChatGPT accepted the V1.0 persistent core skeleton at
  `76ce55a65522a8adf75304de76404394ae784bca` after code review and successful
  authoritative Tokyo VPS verification.
- Fast-forwarded `main`, `stable`, and `bootstrap/codex` to the accepted commit,
  retained `task/v1-core-skeleton` at that commit, and froze `experiment/v1` at
  the same commit.
- Closed the V1.0 execution plan with 19 passing offline tests,
  `review_status: accepted`, and `experiment_eligible: true`.
- V1.0 was not deployed as a production service and still contains no MCP
  transport, Tool Broker, Context Service, Memory Service, Skill Registry,
  delegation, or second model loop.

## 2026-08-02

- Started the documentation-only V2 capability-layer planning candidate from
  reviewed baseline `51ebd38485d28a98ac00973b7ff96ebc30554c36` on
  `task/v2-capability-plan`.
- Divided proposed V2 work into separately reviewable V2.0 deterministic
  context, V2.1 Memory Service, V2.2 Skill Registry, and V2.3 cross-session
  recovery slices.
- Specified proposed narrow-waist contracts, fixed context/memory/skill bounds,
  deterministic ordering, SQLite/FTS5 CJK-compatible lexical search, immutable
  memory revisions and skill snapshots, exact-reference recovery, structured
  fail-closed behavior, additive migrations, compatibility, rollback, tests,
  and per-slice review checkpoints.
- Preserved the frozen single-Agent/model-free architecture and kept MCP
  transport, Coding Tools MCP client, Tool Broker, code indexing, embeddings,
  automatic compression, delegation, model calls, network skill installation,
  plugin execution, deployment, and security-policy changes outside V2.
- At initial candidate handoff, ChatGPT review was pending,
  `implementation_authorized` was `false`, and no runtime code, test, migration,
  dependency, service, or permanent branch was changed.
- ChatGPT subsequently reviewed and accepted the substantive V2 capability-layer
  plan. No V2 capability is implemented and V2.0 implementation remains
  unauthorized.
- Permanent-branch merge and implementation authorization remain separate user
  decisions. This review closeout changes documentation only and does not begin
  V2.0.
- The user then explicitly authorized V2.0 implementation only. Created
  `task/v2-context-foundation` from reviewed baseline
  `51baa86eeae4056835e0053cda34bcaae5d28ff8` without moving a permanent ref.
- Added frozen, immutable V2.0 context source/content/omission contracts,
  provenance digests, canonical packet serialization, packet integrity digest,
  structured context failures, and the read-only `ContextService`.
- Added one deferred SQLite read transaction that returns the task, exact
  task-specific event count/watermark, and first 1,001 ordered task events
  without exposing a raw connection or changing the schema.
- Implemented task-first deterministic assembly, validation of all first 1,000
  event candidates, the 256-item and 262,144-byte limits, nonoverlapping
  `item_limit`/`byte_limit` omissions, and exact `candidate_limit` metadata for
  events beyond 1,000.
- Added 15 focused deterministic V2.0 tests. The focused suite and complete
  34-test offline suite pass; bytecode compilation and final repository checks
  are recorded in the candidate handoff.
- The database remains at schema version 1 with only `0001_core.sql`. No
  migration, dependency, model call, MCP transport/client, Tool Broker, memory,
  skill, recovery, artifact, checkpoint, index, delegation, network path, or
  deployment was added.
- V2.0 remains a candidate pending ChatGPT review. V2.1 through V2.3 remain
  unauthorized, `experiment_eligible` remains `false`, and permanent-branch
  merge remains a separate user decision.
- Closed the merge-blocking public-constructor gap found during V2.0 review:
  packet validation now binds the complete canonical task/event content schemas
  to packet/provenance identity and version fields, requires unique event and
  omission references, and rejects uncovered watermarks or overlapping
  examined/candidate omission ranges.
- Added 19 focused regression tests, including all 16 requested contradictory
  packet cases, duplicate omission IDs, a complete direct-construction positive
  packet, and the byte-plus-candidate service path. The focused suite now has
  34 tests and the complete deterministic offline suite has 53 tests.
- Added necessary sequence-space arithmetic to every omission range and to the
  examined-to-candidate boundary, so impossible counts cannot be authenticated
  by an otherwise valid packet digest.
- Strengthened partial snapshot validation with `total_event_count <=
  event_watermark` and an explicit lower bound for fitting all unreturned events
  after the final returned sequence. Legitimate global-sequence gaps remain
  accepted.
- Added 10 focused packet/snapshot regression tests for impossible counts,
  exact boundaries, and valid gapped ranges. The focused suite now has 44 tests
  and the complete deterministic offline suite has 63 tests.
- Bound a single-event final omission to the task-specific event watermark for
  `item_limit`, `byte_limit`, and `candidate_limit`, while preserving valid
  multi-event ranges with global sequence gaps.
- Added five direct-construction endpoint tests and strengthened the existing
  service-generated candidate assertion. The focused suite now has 49 tests and
  the complete deterministic offline suite has 68 tests.
- ChatGPT accepted the completed V2.0 Context Foundation at
  `1b5a089b4395dee4d04f9dbe50f89f2e8dcdf732`. `main`, `stable`, and
  `bootstrap/codex` now point to that accepted baseline. The historical
  `task/v2-context-foundation` branch was deleted after the accepted
  fast-forward; the commit remains reachable from those permanent refs. V2.0
  remains undeployed, schema version stays `1`, `0001_core.sql` remains the
  only migration, and no dependency was added.
- Started the documentation-only V2.1 Memory Service planning task from the
  accepted V2.0 baseline on `task/v2-memory-plan`. V2.1 implementation remains
  unauthorized.
- Inspected the official Hermes repository at fixed revision
  `0a62610f10cc34d696b2239b2c69fa1ba0f1ca63`, including its bounded curated
  memory tool, memory manager, SQLite state/schema/search, session search, and
  memory/session-storage documentation. Adopted or adapted only explicit
  bounds, durable SQLite, atomic/fail-closed writes, snapshot consistency, and
  FTS synchronization patterns.
- Explicitly rejected Hermes Agent/provider loops, automatic extraction and
  prompt injection, LLM summarization/reflection, external semantic/vector
  services, tool injection, delegation, LIKE fallback, and automatic FTS
  repair. No Hermes source or dependency was copied.
- Proposed exact V2.1 public contracts, project/task isolation, immutable
  creator provenance, initial revision version `1`, optimistic append-only
  updates, canonical tag/content/revision digests, additive
  `0002_memory.sql`, external-content FTS5, standard-library CJK unigram/
  bigram lexical search, atomic audit events, structured failures, migration/
  rollback tests, and explicit schema-2 memory context selection while
  preserving schema-1 task/event builds.
- The plan remains `review_status: pending-chatgpt-review`,
  `implementation_authorized: false`, `implementation_scope: planning-only`,
  and `experiment_eligible: false`. No runtime, test, migration, dependency,
  service, experiment ref, or permanent branch was changed by planning.
- Resolved the first V2.1 review correction by preserving
  `CONTEXT_PACKET_SCHEMA_VERSION = 1` and the existing schema-1 factory/service
  semantics, while assigning memory-aware packets explicit schema-2,
  supported-version, latest-version, factory, and service paths.
- Resolved the create/trigger ordering contradiction with an identity-first
  `BEGIN IMMEDIATE` transaction, a deferred current-revision foreign key,
  identity-only INSERT triggers, a bounded precommit child/projection integrity
  query, and a later pointer-UPDATE trigger after new child rows exist.
- Froze complete schema-2 fitting from the raw immutable snapshot: validate all
  selected sources, include the event prefix before memory, treat exact omission
  metadata and positions as mandatory packet bytes, back off memory tails before
  event tails, recompute all omissions/digests each time, and fail when required
  metadata cannot be represented.
- Corrected current-state documentation so every remaining
  `task/v2-context-foundation` reference is explicitly historical; branch
  creation remains preserved above as a development-log event.
- These review corrections are documentation-only. V2.1 implementation remains
  unauthorized and the plan remains pending ChatGPT review.
- Closed the remaining schema-2 fitting ambiguity by replacing the one-way
  memory-tail/event-tail loop with a lexicographic prefix search over
  `(included_event_count, included_memory_count)`, with event count as the
  strict first priority.
- For each event count, the plan now tests memory prefixes from the remaining
  item-slot maximum down to zero using complete canonical packet bytes. If no
  prefix fits and an event must be removed, memory selection restarts from the
  new maximum so newly representable memories are not silently omitted.
- Froze event and memory omission reasons against the final returned pair and
  added worked/future-test cases for event priority, memory recovery after
  required event backoff, partial memory recovery, and true item/byte reasons.
- This final fitting correction remains documentation-only; V2.1 implementation
  is still unauthorized and pending ChatGPT review.
- Closed the remaining FTS5 integrity gap by requiring the external-content
  `integrity-check` command with `rank = 1` at migration, fresh/repeated
  initialization, and close/reopen readiness boundaries.
- Kept the bounded no-result MATCH as a separate capability smoke test; it no
  longer serves as proof that every `memory_search_documents` row has a matching
  FTS index entry.
- Froze `MemorySearchStateError(fts_integrity_failed)` for any SQLite failure at
  the rank-1 call site, with bounded public errors, diagnostic exception chaining,
  failed readiness, no returned result, no mutation, and no rebuild or fallback.
- Recorded the owned `SQLiteStorage` write assumption: direct external database
  mutation is unsupported and persisted damage is detected at the next
  initialization/reopen, with no continuous monitor or repair daemon.
- Added future corruption coverage for valid, missing, stale, orphan, and
  internally corrupt FTS states, state immutability on failure, and separation
  of MATCH smoke testing from the external-content integrity proof.
- This FTS integrity correction is documentation-only; V2.1 implementation
  remains unauthorized and pending ChatGPT review.
- ChatGPT completed final review and accepted the substantive V2.1 Memory
  Service plan at `9bae07eb4dc91a7722b0d17ce50a26484b4b4dd4`.
- Closed the plan review state as `accepted` through documentation only. V2.1
  implementation remains unauthorized; `0002_memory.sql`, the Memory Service,
  an FTS table, runtime code, V2.1 tests, dependencies, generated files, and
  copied Hermes source remain absent.
- Permanent-branch merge and V2.1 implementation authorization remain separate
  user decisions. V2.2, V2.3, experiment creation, and deployment remain
  unauthorized.

## 2026-08-03

- The user separately authorized V2.1-only Memory Service implementation.
  Created `task/v2-memory-service` directly from exact accepted plan-closeout
  base `176fb0df34d743370b39af41bca9e4bed99c4b19` without moving a permanent ref.
- Implemented the accepted immutable Memory contracts, finite errors, canonical
  tags/content/revision digests, fixed CJK/general tokenization, and the exact
  five-operation `MemoryService` public surface.
- Added additive `0002_memory.sql` with immutable identities, append-only
  revisions/tags, deferred current-revision identity-first creation, guarded
  pointer updates, a current search projection, and external-content FTS5.
  `0001_core.sql` remains byte-identical to the exact base.
- Added atomic create/update transactions with bounded `memory.created` and
  `memory.updated` events, exact project/task isolation, optimistic conflicts,
  historical revision lookup, no-change rejection, close/reopen persistence,
  and defensive recomputation of every caller-prepared derived value.
- Added quoted-AND literal FTS5 search with exact scope/tag filters, a 1,000-row
  candidate ceiling, task/project and timestamp/ID ordering, mandatory rank-1
  external-content integrity verification, finite fail-closed errors, and no
  LIKE, scan, repair, network, embedding, vector, or empty-result fallback.
- Added an explicit schema-2 memory context factory/service/parser while
  preserving `CONTEXT_PACKET_SCHEMA_VERSION = 1`,
  `ContextPacket.create(...)`, `ContextService.build_context(task_id)`, and the
  accepted schema-1 canonical bytes. Exact selection supports historical
  revisions; lexical selection validates every bounded current candidate.
- Implemented one-transaction task/event/memory snapshots and lexicographically
  maximal event/memory prefix fitting, including exact positions, final-state
  omissions, memory restart after required event backoff, partial recovery, and
  explicit failure when mandatory metadata cannot fit.
- Closed independent review findings around private write derivation, update
  transaction ordering, public exports, full-scan removal, direct schema-2
  invariants, candidates beyond `result_limit`, and exception-chain retention
  of malformed or surrogate-bearing memory content.
- The five Memory-focused modules passed 82/82 deterministic tests. The complete
  offline suite passed 150/150 in 21.458 seconds; schema-1 compatibility remains
  covered by its accepted 49-test suite. No package dependency was added.
- The candidate remains unmerged, undeployed, and not frozen as an experiment.
  No MCP transport/client, Tool Broker, model call, delegation, V2.2, V2.3,
  background worker, automatic repair, or copied Hermes source was added.

## 2026-08-03 V2.1 closeout

- ChatGPT accepted the V2.1 Memory Service implementation at
  `3684f5176fa48fed7bc3a4b91db6f1e6cd120887`.
- `main`, `stable`, and `bootstrap/codex` were fast-forwarded to the accepted
  V2.1 baseline; historical `task/v2-memory-service` was deleted after the
  accepted fast-forward.
- The accepted runtime uses schema version `2`, with immutable `0001_core.sql`
  and additive `0002_memory.sql`.
- The complete deterministic offline suite passed 150/150, compileall passed,
  `git diff --check` passed, the `0001_core.sql` identity check passed, and
  `git fsck --full` completed with exit code 0.
- No dependency, model, network, V2.2, V2.3, experiment, or deployment work
  was introduced. This closeout change is documentation-only.

```text
change_origin: codex-bootstrap
plan_review_status: accepted
accepted_plan_candidate: 9bae07eb4dc91a7722b0d17ce50a26484b4b4dd4
implementation_authorized: v2.1-only
implementation_review_status: accepted
accepted_implementation_commit: 3684f5176fa48fed7bc3a4b91db6f1e6cd120887
merge_status: merged
implementation_scope: v2.1-only
experiment_eligible: false
deployed: false
```

## 2026-08-03 V2.2 Skill Registry planning

- Started the documentation-only V2.2 Skill Registry planning candidate on
  `task/v2-skill-registry-plan` from exact accepted V2.1 closeout base
  `939c689cd71e072ff6e11e7a39582c1d511b4c51`.
- Corrected the initial planning task to use the accepted
  `ContextPacket.create_memory_context(...)` API, remote-first branch tracking,
  an OS-appropriate active Python 3.11+ interpreter, an optional Desktop
  worktree, and a fail-closed platform filesystem capability gate.
- Froze explicit repository and administrator root configuration, a restricted
  front-matter grammar, strict SemVer, finite declarative permissions, bounded
  breadth-first discovery, immutable snapshots, source bindings/observations,
  exact registry builds, duplicate/conflict rules, and the accepted six-key
  public ordering.
- Froze Linux and Windows handle-relative/no-follow traversal requirements,
  two complete bounded manifest passes, mount/volume and alias rejection,
  component-wise project-root reopening, and no string-path security fallback.
- Planned additive `0003_skill_snapshots.sql` with eight immutable tables for
  snapshots, ordered permissions, configured-root reservations, source
  bindings, observations, builds, ordered build-root manifests, and ordered
  entries. Empty roots participate in the persisted configuration identity.
- Planned explicit schema-3 skill context through separately named factory and
  service operations while preserving schema-1 and schema-2 APIs, canonical
  bytes, and digests. Skill provenance uses source-observation IDs, and fitting
  maximizes event/memory/skill prefixes lexicographically with frozen omission
  reason precedence.
- Independent design, storage, security-feasibility, exact-base, and final-plan
  audits found no remaining P0 or P1 issue after corrections.
- This candidate changes documentation only. It adds no runtime, migration,
  test, dependency, service, experiment reference, deployment, V2.3 work, or
  production Coding Tools MCP/sandbox change.
- ChatGPT Web substantively reviewed initial candidate
  `635c1ad2bad5f43aec21493a7d67f6a38ad6cf68`, reported no P0 and two P1
  documentation issues, and requested a new SHA-bound review candidate.
- The review correction distinguishes authorized V2.2 documentation-only
  planning from unauthorized V2.2 implementation, freezes unique Linux and
  Windows administrator-path bytes plus task-workspace compatibility, binds
  configured-root hashes to only that representation, expands path/digest/
  root-ID tests, and preserves a linear history from the exact accepted base.
- ChatGPT Web completed the SHA-bound re-review and accepted the substantive
  V2.2 Skill Registry plan at
  `0f751bbdd972a9921f2d41485be7e0ce3325eba1` with no P0 or P1 findings.
- Closed the plan review state as `accepted` through documentation only. V2.2
  runtime code, `0003_skill_snapshots.sql`, tests, dependencies, deployment,
  an experiment reference, and V2.3 remain absent and unauthorized.

```text
change_origin: codex-bootstrap
required_base: 939c689cd71e072ff6e11e7a39582c1d511b4c51
branch: task/v2-skill-registry-plan
plan_scope: v2.2-skill-registry-only
review_status: accepted
plan_review_status: accepted
accepted_plan_candidate: 0f751bbdd972a9921f2d41485be7e0ce3325eba1
implementation_authorized: false
implementation_present: false
implementation_review_status: pending-chatgpt-review
implementation_scope: planning-only
experiment_eligible: false
deployed: false
v2_3_authorized: false
runtime_impact: none
storage_impact: planning-only
security_impact: planning-only
dependency_impact: none
migration_impact: none
production_impact: none
```

## 2026-08-04 V2.2 Skill Registry implementation candidate

- The user separately authorized V2.2-only implementation after ChatGPT Web
  accepted the substantive plan at
  `0f751bbdd972a9921f2d41485be7e0ce3325eba1` and its documentation closeout at
  `985b3e0f51d679f3de00734f15037f8f14a6cb5b`.
- Created and pushed only `task/v2-skill-registry` from exact closeout base
  `985b3e0f51d679f3de00734f15037f8f14a6cb5b`. The pre-implementation baseline
  passed 150/150 tests and compileall; no permanent ref moved.
- Added frozen Skill scopes, declarative permissions, finite failures, strict
  SemVer, immutable descriptors/observations/builds, exact requests/results,
  canonical source/snapshot/binding/observation/build identities, and explicit
  schema-3 context contracts while preserving schema-1/schema-2 APIs and bytes.
- Added trusted configured-root validation for canonical repository, Linux, and
  Windows path profiles with frozen non-plaintext root/configuration digests.
  Administrator absolute paths remain construction-private and are neither
  persisted in plaintext nor exposed through public results, packets, events,
  or errors.
- Added the restricted inert `SKILL.md` parser and deterministic bounded BFS
  loader. Supported Linux uses directory FDs, no-follow opens, and `statx`
  mount IDs; supported Windows uses parent-handle `NtCreateFile`, exact
  directory enumeration, reparse/file identity, and local non-aliased drive
  proof. Both paths use two complete manifest passes, same-pass namespace
  reopening, global bounds, alias/hard-link/mount rejection, and exhaustive
  handle cleanup. There is no string-path fallback.
- Added the explicit `SkillRegistry` refresh/list/snapshot/version facade. A
  refresh now proves the operation task's persisted project root before its
  first filesystem pass and revalidates that fact again inside the write
  transaction after the one-shot source callback. Storage-only reads never
  touch live sources.
- Added immutable `0003_skill_snapshots.sql` with exactly eight tables, 18
  named indexes, and 23 triggers. Persistence reserves empty configured roots,
  enforces persistent same-version conflicts, writes one bounded build event,
  is idempotent/concurrency-safe under `BEGIN IMMEDIATE`, verifies canonical
  reachability/readiness, and never updates or deletes historical Skill rows.
- Closed schema-2 upgrade atomicity by checking existing Memory/FTS readiness
  inside the same transaction before applying `0003`; an injected failure
  leaves migration version 2 and creates no Skill table. `0001_core.sql` and
  `0002_memory.sql` remain unchanged.
- Added one-transaction schema-3 task/event/optional-memory/exact-skill reads
  and an exact-size oracle for lexicographically maximal event/memory/skill
  prefixes. Property tests compare skill-only, memory/skill, and full
  event/memory/skill fitting against brute force at exact byte boundaries.
- Expanded failure injection across every revalidation/preflight/insert/event/
  precommit boundary. All fragments and the build event roll back together.
- Final focused Skill suite: 79 tests run, 78 passed, and one native Windows
  directory-link fixture skipped with `winerror=1314`. The ten pre-existing
  task/event/context/memory/storage modules still pass 150/150. The complete
  suite runs 229 tests: 228 pass and the same one fixture is skipped. Native
  Windows traversal and hard-link rejection pass; fake adapters cover the
  unavailable link/reparse/mount failures.
- The candidate adds no dependency, model/provider, Agent loop, MCP transport/
  client, Tool Broker, command execution, network installation, plugin import,
  automatic selection/refresh, delegation, V2.3, experiment, deployment, or
  production Coding Tools MCP/sandbox/system change.

```text
change_origin: codex-bootstrap
required_base: 985b3e0f51d679f3de00734f15037f8f14a6cb5b
branch: task/v2-skill-registry
plan_review_status: accepted
accepted_plan_candidate: 0f751bbdd972a9921f2d41485be7e0ce3325eba1
implementation_authorized: v2.2-only
implementation_present: true
implementation_review_status: pending-chatgpt-review
merge_status: unmerged
implementation_scope: v2.2-only
experiment_eligible: false
deployed: false
v2_3_authorized: false
```

## 2026-08-04 V2.2 implementation review follow-up

- ChatGPT Web completed substantive review of exact implementation candidate
  `7ad012f71e926307ab694f504fd28e3a74185fa2`. The result was
  `changes_required`, with no P0 and two P1 findings; no merge, permanent-ref
  movement, experiment, deployment, or V2.3 action followed.
- Reproduced the trusted-mode Linux issue: both the capability probe and the
  absolute traversal anchor opened `/` read-only and attempted directory
  enumeration before reaching an allowed project root. Reworked Linux absolute
  traversal to retain component-wise O_PATH/no-follow directory FDs, compare
  pre/post stable identity and exact kernel-reported dentry spelling, and
  upgrade only the proven final root to a readable directory FD. Discovery
  below that root retains exact enumeration, mount-ID, link, alias, bounds, and
  two-pass namespace checks.
- Made schema-3 context/service roots host-native, mocked the isolated Windows
  ctypes last-error primitive on non-Windows hosts, and moved native filesystem
  fixtures under the checked-out workspace so trusted-mode allowlists can
  exercise the real source traversal.
- Reproduced the write-bound issue: normal refresh called the repository-wide
  relational verifier under `BEGIN IMMEDIATE`, including integrity/FK pragmas
  and full task/event/Skill history scans. Replaced that call with exact
  reconstruction of only the current build: at most 32 roots, 256 entries, and
  8,192 permission rows. Full repository corruption/readiness verification is
  unchanged at initialization/reopen.
- Added a regression with 24 unrelated task/event/build histories. It patches
  the global verifier as a failure sentinel and traces every write-path SQL
  statement, proving normal persistence executes neither integrity/FK pragmas
  nor an unscoped historical table read.
- The updated Skill-focused suite executes 82 tests: 81 pass and the existing
  Windows directory-link privilege fixture skips. The full deterministic suite
  executes 232 tests: 231 pass and the same fixture skips under both the default
  CPython 3.14.6 and the minimum-version CPython 3.11.15 runtime. CPython 3.11
  compileall, diff checks, dependency/migration identity, and the negative-
  capability scan pass. `git fsck --full` reports only the same four existing
  dangling blobs. The local Windows host has neither WSL nor Docker, so real
  Linux trusted-mode evidence remains pending the exact-SHA Web re-review.
- This linear candidate remains V2.2-only, unmerged, undeployed, not an
  experiment, and pending ChatGPT Web implementation re-review.

```text
change_origin: codex-bootstrap
required_base: 985b3e0f51d679f3de00734f15037f8f14a6cb5b
reviewed_candidate_commit: 7ad012f71e926307ab694f504fd28e3a74185fa2
reviewed_candidate_decision: changes_required
branch: task/v2-skill-registry
plan_review_status: accepted
accepted_plan_candidate: 0f751bbdd972a9921f2d41485be7e0ce3325eba1
implementation_authorized: v2.2-only
implementation_present: true
implementation_review_status: pending-chatgpt-review
merge_status: unmerged
implementation_scope: v2.2-only
experiment_eligible: false
deployed: false
v2_3_authorized: false
```

## 2026-08-04 V2.2 implementation review and closeout

- ChatGPT Web accepted exact linear implementation
  `79c832388e0cc13bf71db0828d980eaf8a529993` after re-review, with no remaining
  P0, P1, or required-change findings.
- The authoritative trusted-mode Linux environment used Python 3.12.3 and
  Landlock ABI 4. Its complete suite passed 232/232 with zero skips; all three
  real native loader/link cases and the targeted 5/5 security/write checks ran
  and passed.
- Local Windows validation executed all 232 tests under CPython 3.11.15 and
  3.14.6: 231 passed and the same native directory-link fixture skipped because
  the account lacks link-creation privilege. Native traversal and hard-link
  rejection passed. Compileall, diff checks, migration/dependency identity,
  negative-capability scans, and `git fsck --full` passed; fsck reported only
  four pre-existing dangling blobs.
- The user separately authorized the V2.2 documentation closeout and
  fast-forward of only `main`, `stable`, and `bootstrap/codex`. After exact
  closeout acceptance those three server refs were atomically fast-forwarded to
  the accepted history. The review branch remains because central repository
  policy prohibits branch deletion.
- The accepted baseline is database schema version `3` with immutable
  `0001_core.sql`, `0002_memory.sql`, and `0003_skill_snapshots.sql`. No
  dependency, deployment, experiment ref, V2.3, production MCP/sandbox/system
  change, model/Agent loop, or delegation was introduced by closeout.

```text
change_origin: codex-bootstrap
required_base: 985b3e0f51d679f3de00734f15037f8f14a6cb5b
branch: task/v2-skill-registry
plan_review_status: accepted
accepted_plan_candidate: 0f751bbdd972a9921f2d41485be7e0ce3325eba1
implementation_authorized: v2.2-only
implementation_present: true
implementation_review_status: accepted
accepted_implementation_commit: 79c832388e0cc13bf71db0828d980eaf8a529993
merge_status: merged
implementation_scope: v2.2-only
experiment_eligible: false
deployed: false
v2_3_authorized: false
```

## 2026-08-04 V2.3 Cross-session Recovery planning (historical checkpoint; superseded)

- The user explicitly authorized both V2.3 planning and V2.3-only
  implementation. The accepted V2 review sequence still requires substantive
  ChatGPT Web acceptance of a dedicated design before runtime coding.
- Created and pushed only `task/v2-cross-session-recovery-plan` from exact
  accepted V2.2 closeout
  `6b2c0e97e2acb1352542551ebfde02a1fdaa5ab3`; no permanent or experiment ref
  moved.
- Reran the accepted CPython 3.14.6 baseline before tracked planning changes:
  232 tests executed in 24.604 seconds, 231 passed, and the known Windows
  account-privilege directory-link fixture skipped. Compileall and diff checks
  passed.
- The tracked provenance record (`THIRD_PARTY_NOTICES.md`, ADRs, and the V2.1
  fixed-revision mapping) classifies V2.0-V2.2 concrete code as local: Pi
  informed the narrow-waist architecture and Hermes informed durable capability
  direction, with only V2.1 carrying a formal adopt/adapt/reject comparison.
  The Codex planning audit found no contradictory source-derived record; this is
  attributed repository/process evidence, not an independent negative proof by
  this documentation candidate.
- Audited accepted exact-reference/storage surfaces. Historical Memory
  revisions, Skill observations/snapshots, append-only events, and one-read
  schema-3 snapshots are suitable foundations, but sequential public facade
  calls cannot provide one recovery snapshot.
- Closed two underspecified umbrella-plan gaps before coding: a manifest must
  record original packet schema 1/2/3 and the complete exact omission tuple.
  Included-item references plus a packet digest cannot reconstruct a bounded
  packet by themselves.
- Planned an immutable task-item snapshot keyed by task/version because the V1
  task table stores only current status/version. Event, Memory, and Skill
  content remains in existing immutable tables and is not duplicated.
- Planned additive `0004_recovery.sql` with exactly four append-only tables for
  task snapshots, manifests, ordered included-item references, and ordered
  omissions; accepted migrations 0001-0003 remain immutable.
- Planned explicit capture, keyset-paginated recoverable-task/manifest lists,
  and explicit manifest-ID recovery. Capture revalidates at most 256 references
  plus four anchors under one write transaction, with only indexed task-scoped
  event `COUNT`/`MAX` allowed to scale with event history; recovery resolves one
  consistent read and reconstructs the original existing packet factory.
- Planned later-event compatibility using recorded event count/watermark: audit
  and other events after that horizon are allowed, while missing rows, count
  drift, and event omission-anchor identity/rank mismatches within it fail as
  `event_horizon_mismatch`. Memory/Skill omission-anchor failures remain
  distinct. Content of nonincluded omitted items is outside packet-integrity
  claims.
- The Codex planning report records parallel read-only contract, storage, and
  consistency subreviews with no reported P0. Their findings were resolved by
  freezing all public fields, duplicate-capture behavior, task-integrity
  precedence, bounded pagination, six named indexes, twelve triggers, six exact
  restrictive foreign keys, and complete audit-event invariants. Those
  subreviews are process reports rather than artifacts independently reproduced
  by this commit.
- Resolved audit-sequence/digest construction order after adding the returned
  event sequence to manifest identity: the audit payload binds the manifest ID,
  packet identity, versions, horizon, and counts without the final manifest
  digest; after insertion, the canonical manifest digest binds the immutable
  audit ID and returned sequence.
- This candidate is documentation-only. No runtime, test, migration,
  dependency, deployment, experiment, production MCP/sandbox/system change,
  model/Agent loop, V3, or V4 work is present.

```text
change_origin: codex-bootstrap
required_base: 6b2c0e97e2acb1352542551ebfde02a1fdaa5ab3
branch: task/v2-cross-session-recovery-plan
plan_scope: v2.3-cross-session-recovery-only
plan_review_status: pending-chatgpt-review
implementation_authorized: v2.3-only-after-plan-acceptance
implementation_present: false
implementation_review_status: pending-chatgpt-review
merge_status: unmerged
implementation_scope: planning-only
experiment_eligible: false
deployed: false
runtime_impact: none
storage_impact: planning-only
security_impact: planning-only
dependency_impact: none
migration_impact: none
production_impact: none
```

## 2026-08-04 V2.3 plan review correction (historical checkpoint; superseded)

- ChatGPT Web reviewed exact documentation candidate
  `9808357be2007ddb2144f739acc392fd7a5ce19e` against required base
  `6b2c0e97e2acb1352542551ebfde02a1fdaa5ab3`. It confirmed synchronized refs,
  a direct single parent, the exact eight-document diff, zero runtime diff, and
  an independent trusted-mode Linux 232/232 baseline, then returned
  `decision: changes_requested` with no P0 and three P1 findings.
- P1-01 demonstrated that global event sequences can contain other-task gaps,
  so packet arithmetic plus COUNT/MAX and one anchor did not prove included
  task-event prefix rank. The correction requires one indexed, bounded
  at-most-1,001-row task-event prefix and exact included/examined/candidate
  boundary comparisons in capture, precommit, recovery, and readiness.
- P1-02 found that prior cursors were unscoped key tuples. Task cursors now bind
  workspace digest/time/task; manifest cursors bind operation task/event
  sequence. Both require durable anchor validation, finite missing/scope/key
  failures, and explicit terminalized-anchor behavior.
- P1-03 found no finite mapping for an absent operation task. The correction
  adds `operation_task_not_found` and freezes its precedence for capture,
  list-manifests, and recover-context.
- The P2 provenance correction attributes no-copy and subreview statements to
  tracked repository/process records and labels historical fsck object counts
  as checkpoint facts, not current independently reproduced state.
- This is one linear documentation-only correction. Runtime, tests,
  dependencies, migrations 0001-0003, permanent/experiment refs, deployment,
  MCP/system state, V3, and V4 remain unchanged.

```text
change_origin: codex-bootstrap
predecessor_candidate: 9808357be2007ddb2144f739acc392fd7a5ce19e
predecessor_decision: changes_requested
branch: task/v2-cross-session-recovery-plan
plan_scope: v2.3-cross-session-recovery-only
plan_review_status: pending-chatgpt-review
implementation_authorized: v2.3-only-after-plan-acceptance
implementation_present: false
implementation_review_status: pending-chatgpt-review
merge_status: unmerged
implementation_scope: planning-only
experiment_eligible: false
deployed: false
runtime_impact: none
storage_impact: planning-only
security_impact: planning-only
dependency_impact: none
migration_impact: none
production_impact: none
```

## 2026-08-05 V2.3 event-horizon classification correction (historical checkpoint; superseded)

- ChatGPT Web reviewed exact candidate
  `511c7b3a92f874718fae231bcae001833f9ce9d0` as the single direct child of
  `9808357be2007ddb2144f739acc392fd7a5ce19e`. It confirmed synchronized refs,
  the four-document correction diff, zero runtime/test/migration changes, and
  trusted-mode Linux `232/232`, then returned one P1 and no P0/P2.
- The P1 found two required codes for one durable state: the event-prefix proof
  could classify a missing or misplaced event first anchor as
  `event_horizon_mismatch`, while another paragraph retained
  `omission_anchor_missing`/`omission_anchor_mismatch` and placed those codes
  after the horizon failure. The correction chooses one rule: event-row and
  event-omission anchor failures inside the captured horizon are always
  `event_horizon_mismatch`; the omission-anchor codes apply only to Memory/Skill
  anchors after the event proof succeeds.
- Recovery read steps, readiness scope, precedence, scenario mapping, and
  corruption tests are synchronized to that rule. This remains a linear
  documentation-only correction; runtime, tests, dependencies, migrations,
  permanent/experiment refs, deployment, MCP/system state, V3, and V4 remain
  unchanged.

```text
change_origin: codex-bootstrap
predecessor_candidate: 511c7b3a92f874718fae231bcae001833f9ce9d0
predecessor_decision: changes_requested
branch: task/v2-cross-session-recovery-plan
plan_scope: v2.3-cross-session-recovery-only
plan_review_status: pending-chatgpt-review
implementation_authorized: v2.3-only-after-plan-acceptance
implementation_present: false
implementation_review_status: pending-chatgpt-review
merge_status: unmerged
implementation_scope: planning-only
experiment_eligible: false
deployed: false
runtime_impact: none
storage_impact: planning-only
security_impact: planning-only
dependency_impact: none
migration_impact: none
production_impact: none
```

## 2026-08-05 V2.3 event-content-digest precedence correction (historical checkpoint; superseded)

- ChatGPT Web reviewed exact candidate
  `c050aa4450d57e64d631c0b084796a39104ee639` as the single direct child of
  `511c7b3a92f874718fae231bcae001833f9ce9d0`. It confirmed synchronized refs,
  the established documentation-only allowlists, zero runtime/test/migration
  changes, and trusted-mode Linux `232/232`, then returned one P1 and no P0/P2.
- The P1 found that event content-digest drift had a scenario code
  (`reference_digest_mismatch`) and a post-horizon recovery step, but no
  unambiguous global precedence relative to persisted manifest/reference
  corruption or audit/horizon corruption. The correction narrows the earlier
  structural/canonical-digest category to `manifest_corruption`, places
  included event content-digest failure after successful event-horizon
  validation and before Memory/Skill reference failures, and freezes compound
  audit/content and horizon/content outcomes.
- This remains a linear documentation-only correction. Runtime, tests,
  dependencies, migrations, permanent/experiment refs, deployment,
  MCP/system state, V3, and V4 remain unchanged.

```text
change_origin: codex-bootstrap
predecessor_candidate: c050aa4450d57e64d631c0b084796a39104ee639
predecessor_decision: changes_requested
branch: task/v2-cross-session-recovery-plan
plan_scope: v2.3-cross-session-recovery-only
plan_review_status: pending-chatgpt-review
implementation_authorized: v2.3-only-after-plan-acceptance
implementation_present: false
implementation_review_status: pending-chatgpt-review
merge_status: unmerged
implementation_scope: planning-only
experiment_eligible: false
deployed: false
runtime_impact: none
storage_impact: planning-only
security_impact: planning-only
dependency_impact: none
migration_impact: none
production_impact: none
```

## 2026-08-05 V2.3 substantive plan acceptance (historical checkpoint; superseded)

- ChatGPT Web accepted exact candidate
  `650c4906fad66efd2bfd9dab457f475a684e31d9` as the single direct child of
  `c050aa4450d57e64d631c0b084796a39104ee639`, with synchronized refs and no
  P0/P1/P2 findings.
- The review confirmed the four-document planning allowlist, zero runtime,
  test, dependency, and migration changes, trusted-mode Linux `232/232`,
  compile validation, migration identities, and fsck integrity. It accepted
  the event-horizon-only classification for event rows/anchors, the explicit
  event content-digest precedence, `manifest_corruption` boundaries, and the
  audit/horizon compound outcomes.
- The substantive V2.3 plan is accepted. This next linear commit is a
  documentation-only closeout; implementation remains gated on closeout
  acceptance, and no runtime, implementation branch, permanent/experiment
  ref, deployment, MCP/system, V3, or V4 change is introduced.

```text
change_origin: codex-bootstrap
predecessor_candidate: 650c4906fad66efd2bfd9dab457f475a684e31d9
predecessor_decision: accepted
branch: task/v2-cross-session-recovery-plan
plan_scope: v2.3-cross-session-recovery-only
review_status: pending-chatgpt-review
plan_review_status: accepted
accepted_plan_candidate: 650c4906fad66efd2bfd9dab457f475a684e31d9
implementation_authorized: v2.3-only-after-plan-acceptance
implementation_present: false
implementation_review_status: pending-chatgpt-review
merge_status: unmerged
implementation_scope: planning-only
experiment_eligible: false
deployed: false
runtime_impact: none
storage_impact: planning-only
security_impact: planning-only
dependency_impact: none
migration_impact: none
production_impact: none
```

## 2026-08-05 V2.3 implementation candidate (historical checkpoint; superseded)

- After the documentation-only V2.3 closeout was accepted at
  `23653056b053c76496fbff68824c13fdb0d48300`, Desktop Codex created
  `task/v2-cross-session-recovery` from that exact SHA under the user's
  V2.3-only authorization.
- The candidate implements the frozen recovery boundary: immutable task/event/
  memory/skill source references, bounded omission records, scoped durable
  cursors, exact manifest and audit digests, additive schema 4 storage, and
  explicit manifest-UUID recovery. It does not add ContextPacket schema 4,
  MCP transport, a model loop, live Skill reads, FTS, automatic continuation,
  delegation, or deployment.
- The focused recovery tests pass 7/7. The complete deterministic suite passes
  239 tests with the one existing Windows directory-link privilege skip;
  compileall and diff checks pass. The candidate remains unmerged,
  undeployed, and pending ChatGPT Web implementation review.

```text
change_origin: codex-bootstrap
branch: task/v2-cross-session-recovery
base_commit: 23653056b053c76496fbff68824c13fdb0d48300
plan_candidate: 650c4906fad66efd2bfd9dab457f475a684e31d9
implementation_authorized: v2.3-only
implementation_present: true
implementation_review_status: pending-chatgpt-review
implementation_scope: v2.3-only
merge_status: unmerged
experiment_eligible: false
deployed: false
runtime_impact: additive schema-4 recovery only
storage_impact: four recovery tables, six named indexes, twelve immutable triggers
security_impact: exact-source and bounded fail-closed validation
dependency_impact: none
production_impact: none
```

## 2026-08-05 V2.3 implementation review fixes (historical checkpoint; superseded)

- ChatGPT Web reviewed the exact candidate
  `aa7f65ed9f70adcee1ce9fe67283b8f6721e2829` with synchronized ancestry and no
  P0 findings. It returned six P1 findings: schema-4 migration atomicity,
  incomplete recovery trigger invariants, repeated task references, a task
  cursor that skipped the first unreturned manifest, missing snapshot capture
  timestamp monotonicity, and an uncaught event-omission `NameError`. It also
  returned P2-01 for insufficient recovery regression coverage.
- The linear fix candidate keeps the exact V2.3-only boundary. It performs
  Memory/Skill prerequisites and schema/history readiness inside the migration
  transaction, compares exact recovery object definitions and rejects extra
  recovery-owned objects, enforces task-first/category/kind/version and
  omission schema/position guards, rejects later task references, advances a
  task cursor from the last returned item when a page overflows, enforces
  `created_at >= first_captured_at` on snapshot reuse, and imports the schema-1
  packet constant used by event omission validation.
- Deterministic recovery coverage now includes 19 focused tests: schema-2/3
  byte-preserving roundtrips, 1,001-event omission boundaries, skipped-prefix
  rejection, cursor continuation and cross-task misuse, schema-3-to-4 rollback,
  extra-object rollback, trigger guards, audit/reference corruption, snapshot
  timestamp drift, repeated recovery, and finite task errors. The complete
  offline suite passes 251 tests with one existing Windows directory-link
  privilege skip; compileall and diff checks pass.

```text
change_origin: codex-bootstrap
branch: task/v2-cross-session-recovery
base_commit: aa7f65ed9f70adcee1ce9fe67283b8f6721e2829
plan_candidate: 650c4906fad66efd2bfd9dab457f475a684e31d9
implementation_authorized: v2.3-only
implementation_present: true
implementation_review_status: changes-requested
implementation_scope: v2.3-only
merge_status: unmerged
experiment_eligible: false
deployed: false
runtime_impact: additive schema-4 recovery only
storage_impact: atomic schema-4 migration/readiness and exact recovery guards
security_impact: bounded, exact-source, fail-closed recovery validation
dependency_impact: none
production_impact: none
next_action: push one linear fix candidate and submit its exact SHA for Web re-review
```

## 2026-08-05 V2.3 watermark and readiness boundary fixes (historical checkpoint; superseded)

- Web re-reviewed exact candidate
  `43e42e459934b5eb31194a17c41695b4ed687065` with synchronized ancestry,
  251-test verification, schema-2/schema-3 byte-preserving roundtrip evidence,
  and no P0 findings. It identified four additional P1 boundaries: event
  references beyond the manifest watermark, missing workspace-root digest
  parity in direct `RecoverySnapshot` construction, orphan task snapshots not
  checked at readiness, and recovery-prefixed indexes on existing core tables.
- The current linear fix adds contract checks for event horizon membership and
  current-task workspace digest parity, scans and rejects orphan/malformed task
  snapshots during recovery history readiness, and rejects any unexpected
  recovery-namespaced schema object including indexes on non-recovery tables.
- Recovery coverage now has 23 focused tests and the complete offline suite
  passes 255 tests with one existing Windows directory-link privilege skip;
  compileall and diff checks remain passing. The candidate remains unmerged,
  undeployed, and pending another exact-SHA Web implementation review.

```text
change_origin: codex-bootstrap
branch: task/v2-cross-session-recovery
base_commit: 43e42e459934b5eb31194a17c41695b4ed687065
plan_candidate: 650c4906fad66efd2bfd9dab457f475a684e31d9
implementation_authorized: v2.3-only
implementation_present: true
implementation_review_status: changes-requested
implementation_scope: v2.3-only
merge_status: unmerged
experiment_eligible: false
deployed: false
runtime_impact: additive schema-4 recovery only
storage_impact: exact watermark/digest contracts and recovery namespace readiness
security_impact: bounded, exact-source, fail-closed recovery validation
dependency_impact: none
production_impact: none
next_action: push one linear fix candidate and submit its exact SHA for Web re-review
```

## Historical 2026-08-05 V2.3 implementation review and closeout candidate (superseded)

This checkpoint is superseded by the accepted closeout
`aa78b7104adc117a4e2852aab3509093daa0c07f` and is retained only as review
history.

- ChatGPT Web accepted exact implementation candidate
  `b4166d30e9190f98c9210266c007f0f0e37e045b` after synchronized ancestry and
  verification of the P1-07 through P1-10 boundary fixes. The final review
  returned no P0, P1, or P2 findings.
- The accepted V2.3 slice remains limited to exact-reference cross-session
  recovery: schema-4 `0004_recovery.sql`, immutable task snapshots, bounded
  omissions, durable scoped cursors, exact event/Memory/Skill references,
  manifest/audit digests, and explicit manifest-UUID reconstruction.
- The focused recovery suite passed 23/23. The complete deterministic suite
  executed 255 tests: 254 passed and one existing Windows directory-link
  fixture skipped for account privilege. Compileall, diff checks, exact schema
  inventory/FK/readiness, schema-3-to-4 rollback, and fsck checks passed.
- The user authorized the V2.3 documentation closeout and atomic fast-forward of
  only `main`, `stable`, and `bootstrap/codex`. This exact documentation-only
  candidate is under final Web closeout review; after acceptance those refs will
  be fast-forwarded atomically. The review branch remains under central
  no-delete policy; no experiment reference or deployment was created.

```text
change_origin: codex-bootstrap
required_base: 23653056b053c76496fbff68824c13fdb0d48300
branch: task/v2-cross-session-recovery
plan_review_status: accepted
accepted_plan_candidate: 650c4906fad66efd2bfd9dab457f475a684e31d9
implementation_authorized: v2.3-only
implementation_present: true
implementation_review_status: accepted
accepted_implementation_commit: b4166d30e9190f98c9210266c007f0f0e37e045b
closeout_review_status: pending-chatgpt-review
merge_status: accepted-closeout
implementation_scope: v2.3-only
experiment_eligible: false
deployed: false
runtime_impact: additive schema-4 exact-reference recovery
storage_impact: four recovery tables, six named indexes, twelve triggers
security_impact: bounded, exact-source, fail-closed recovery validation
dependency_impact: none
production_impact: none
next_action: await exact closeout review, then atomically fast-forward only main, stable, and bootstrap/codex
```

## 2026-08-05 V2.3 post-closeout state synchronization candidate

- ChatGPT Web accepted the exact documentation-only V2.3 closeout at
  `aa78b7104adc117a4e2852aab3509093daa0c07f` with no P0, P1, or P2 findings.
- The supported bare-repository compare-and-swap update-ref path atomically
  fast-forwarded `main`, `stable`, and `bootstrap/codex` from
  `6b2c0e97e2acb1352542551ebfde02a1fdaa5ab3` to that closeout SHA. The normal
  receive-pack attempt was rejected only because `bootstrap/codex` was checked
  out; no repository or system configuration was changed.
- Remote verification reports all three permanent refs at
  `aa78b7104adc117a4e2852aab3509093daa0c07f`; experiment refs and deployment
  state are unchanged.
- A documentation-only synchronization candidate was created from exact
  `bootstrap/codex` at that SHA on `task/v2-closeout-state-sync`. It updates
  current-state wording in the project instructions, README, project state,
  architecture records, and active execution plans while preserving historical
  review checkpoints. No runtime, test, migration, dependency, MCP, system,
  deployment, experiment, V3, or V4 change is included.

```text
change_origin: codex-bootstrap
branch: task/v2-closeout-state-sync
base_commit: aa78b7104adc117a4e2852aab3509093daa0c07f
scope: documentation-only post-closeout state synchronization
review_status: pending-chatgpt-review
implementation_review_status: accepted
closeout_review_status: pending-chatgpt-review
merge_status: unmerged
experiment_eligible: false
deployed: false
```

## 2026-08-05 V2.3 post-closeout state synchronization accepted

- ChatGPT Web accepted the documentation-only state synchronization after
  verifying the exact V2.3 closeout ancestry and the current permanent-ref
  state. `main`, `stable`, and `bootstrap/codex` now agree at
  `9e55d3ba9503e4e2531c0e3514191632dcb5fc62`.
- The original accepted V2.3 implementation remains
  `b4166d30e9190f98c9210266c007f0f0e37e045b`; the original documentation-only
  closeout remains `aa78b7104adc117a4e2852aab3509093daa0c07f` for historical
  provenance. No experiment reference or deployment was created.

## 2026-08-05 V3 Code Intelligence documentation-only plan candidate

- The original roadmap has no V2.4 slice. Desktop Codex created
  `task/v3-capability-plan` from exact baseline
  `9e55d3ba9503e4e2531c0e3514191632dcb5fc62` and is preparing only the
  documentation candidate `docs/exec-plans/active/v3-capability-layer.md`.
- The plan freezes four independently reviewable slices: V3.0 explicit bounded
  source snapshots and immutable file/build facts; V3.1 one exact CPython 3.11
  standard-library AST profile with deterministic symbols and syntactic graph;
  V3.2 exact-build bounded impact BFS; and V3.3 mechanical code-context
  fitting. V3.0 and V3.1 use separate additive schema-5/schema-6 gates. No V3
  runtime, tests, dependency, MCP/system change, model loop, delegation,
  deployment, or experiment reference is included.
- The plan explicitly keeps ChatGPT Web / Mobile as the sole primary reasoning
  agent, Coding Tools MCP as the only coding execution backend, and all source
  bytes ephemeral. Unsupported languages, parser failures, digest drift,
  graph corruption, cursor misuse, and context limits have finite fail-closed
  outcomes.

```text
change_origin: codex-bootstrap
required_base: 9e55d3ba9503e4e2531c0e3514191632dcb5fc62
branch: task/v3-capability-plan
plan_scope: v3-code-intelligence-only
plan_review_status: pending-chatgpt-review
implementation_authorized: false
implementation_present: false
implementation_review_status: pending-chatgpt-review
experiment_eligible: false
deployed: false
runtime_impact: none
storage_impact: planning-only; proposed additive schema 5/schema 6 gates remain unimplemented
security_impact: planning-only; explicit bounded source snapshots and no live reads
dependency_impact: none
migration_impact: planning-only; migrations 0001-0004 immutable
production_impact: none
next_action: run baseline checks, commit once, push only the task branch, and submit the exact SHA for Web plan review
```

## 2026-08-05 V3 plan review correction (linear documentation candidate)

- ChatGPT Web reviewed exact candidate
  `f1d6dbee813a8b338ce9ae4e232a262130e82d8d` against required base
  `9e55d3ba9503e4e2531c0e3514191632dcb5fc62` and returned `changes_requested`
  with P0=0, seven P1 boundary findings, and two P2 coverage findings.
- The correction keeps the task documentation-only and closes the findings by
  separating V3.0 schema-5 snapshot/file facts from V3.1 schema-6 AST/graph
  facts; requiring task-linked nonterminal audit events; freezing one exact
  CPython 3.11 AST profile and span normalization; specifying exact contracts,
  columns, triggers, digests, graph nodes/endpoints/omissions, global/result
  bounds, parse-before-write order, and prefix-only context fitting.
- The Web review environment reported seven dangling blobs as repository
  metadata; the local Desktop Codex `git fsck --full` reports four dangling
  blobs. Both runs exit successfully and neither indicates candidate
  corruption; the next handoff records both environment observations.

```text
change_origin: codex-bootstrap
required_base: f1d6dbee813a8b338ce9ae4e232a262130e82d8d
branch: task/v3-capability-plan
plan_scope: v3-code-intelligence-only
plan_review_status: pending-chatgpt-review
implementation_authorized: false
implementation_present: false
implementation_review_status: pending-chatgpt-review
experiment_eligible: false
deployed: false
runtime_impact: none
storage_impact: planning-only; schema-5 snapshot and schema-6 graph gates
security_impact: planning-only; explicit task-bound snapshots and no live reads
dependency_impact: none
migration_impact: planning-only; no migration files added
production_impact: none
next_action: rerun baseline verification, commit one linear documentation correction, push only task/v3-capability-plan, and resubmit the exact SHA
```

## 2026-08-05 V3 plan review correction 2 (linear documentation candidate)

- ChatGPT Web reviewed exact candidate
  `192270abce351cf7014ed58eff1687798993d497` against required base
  `9e55d3ba9503e4e2531c0e3514191632dcb5fc62` and returned `changes_requested`
  with P0=0, seven additional P1 contract/determinism findings, and two P2
  coverage findings. The review specifically required an exact parser patch
  boundary, unambiguous snapshot/manifest/provenance digests, closed public
  request/result and schema/index/trigger contracts, deterministic duplicate
  behavior, a closed AST/graph extraction model, compound impact omission
  precedence, and deterministic context candidate construction/root overflow.
- This linear correction freezes CPython 3.11.15 as the only V3.1 parser
  runtime, binds its profile/runtime identity into graph IDs, defines normalized
  provenance and exact digest envelopes, closes pagination and audit guards,
  makes V3.0 duplicate builds idempotent, defines one-symbol method and
  async-method normalization plus lexical/omission rules, and specifies exact
  impact/context candidate keys, precedence, deduplication, and mandatory-root
  failure semantics. It also extends the verification matrix for every review
  boundary, including patch mismatch, digest parity, ID fixtures, cursors,
  compound limits, and adversarial context fitting.
- Source bytes are explicitly released before `BEGIN IMMEDIATE`; they remain
  ephemeral and no runtime, test, migration, dependency, MCP/system,
  deployment, experiment, V4, or permanent-ref change is included.

```text
change_origin: codex-bootstrap
predecessor_candidate: 192270abce351cf7014ed58eff1687798993d497
predecessor_decision: changes_requested
branch: task/v3-capability-plan
plan_scope: v3-code-intelligence-only
plan_review_status: pending-chatgpt-review
implementation_authorized: false
implementation_present: false
implementation_review_status: pending-chatgpt-review
experiment_eligible: false
deployed: false
runtime_impact: none
storage_impact: planning-only; schema-5/schema-6 gates remain unimplemented
security_impact: planning-only; exact parser/runtime and no-live-read bounds
dependency_impact: none
migration_impact: planning-only; migrations 0001-0004 immutable
production_impact: none
next_action: run the accepted 255-test baseline, compileall, diff/allowlist/identity/fsck checks, create one linear documentation-only commit, push only task/v3-capability-plan, and resubmit the exact SHA
```

## 2026-08-05 V3 plan review correction 3 (linear documentation candidate)

- ChatGPT Web reviewed exact candidate
  `8641f788105147e1a3f500ea083406813f0252c5` against required base
  `9e55d3ba9503e4e2531c0e3514191632dcb5fc62` and returned `changes_requested`
  with P0=0, five additional P1 identity/read/audit findings, and two P2
  findings. It required content-bound file/edge/omission IDs and graph digest
  projections, exact typed anchors and omission pagination, a normative reverse
  traversal, a tagged context-item union, and canonical audit event payloads.
- This linear correction makes file, edge, and omission IDs independent of
  generated graph UUIDs; excludes generated graph identity from child and graph
  digests; enumerates every snapshot/file/symbol/edge/omission cursor and its
  typed digest anchor; adds omission listing; defines incoming-edge reverse BFS
  and rejected-edge expansion; closes file-node, relationship, span, and
  cross-category context typing; and freezes schema-1 audit payloads, parent
  event chains, payload digests, actor/trace storage, and readiness comparisons.
  It also makes graph idempotence branches explicit and extends the verification
  matrix for fresh-database parity, reverse traversal, item typing, cursors, and
  audit corruption.
- Runtime, tests, dependencies, migrations, MCP/system state, deployment,
  experiments, permanent refs, V4, and implementation authorization remain
  unchanged; source bytes remain ephemeral and are released before the write
  transaction.

```text
change_origin: codex-bootstrap
predecessor_candidate: 8641f788105147e1a3f500ea083406813f0252c5
predecessor_decision: changes_requested
branch: task/v3-capability-plan
plan_scope: v3-code-intelligence-only
plan_review_status: pending-chatgpt-review
implementation_authorized: false
implementation_present: false
implementation_review_status: pending-chatgpt-review
experiment_eligible: false
deployed: false
runtime_impact: none
storage_impact: planning-only; schema-5/schema-6 gates remain unimplemented
security_impact: planning-only; stable IDs, exact cursors, bounded reverse traversal, and task-linked audit payloads
dependency_impact: none
migration_impact: planning-only; migrations 0001-0004 immutable
production_impact: none
next_action: run the accepted 255-test baseline, compileall, diff/allowlist/identity/fsck checks, create one linear documentation-only commit, push only task/v3-capability-plan, and resubmit the exact SHA
```

## 2026-08-05 V3 plan review correction 4 (linear documentation candidate)

- ChatGPT Web reviewed exact candidate
  `d0dd3ea6fad17f8009673bddf92680382c694309` against required base
  `9e55d3ba9503e4e2531c0e3514191632dcb5fc62` and returned `changes_requested`
  with P0=0, five additional P1 ordering/span/depth/context/audit findings and
  two P2 findings. It required identical path/ID pagination keys, module and
  empty-file spans plus relation-span rules, explicit edge depth/counting
  surface, complete context fact bytes and nullability, and exact HarnessEvent
  row/function enforcement. It also asked that correction 2 be historical.
- This linear correction makes all graph public orders, SQL indexes, cursors,
  continuation predicates, and anchors file-ID-first; freezes synthetic module
  spans, empty-file spans, top-level containment, and every edge relation span;
  defines neighbor-depth impact candidates and admitted-frontier counting;
  fixes every context fact payload, digest, tag, nullability, and reverse-edge
  orientation; and pins HarnessEvent row schema/timestamp parity plus a named
  deterministic `harness_sha256_utf8` SQLite function and byte-for-byte trigger
  checks. Correction 2 and correction 3 are now explicitly historical.
- Runtime, tests, dependencies, migrations, MCP/system state, deployment,
  experiments, permanent refs, V4, and implementation authorization remain
  unchanged.

```text
change_origin: codex-bootstrap
predecessor_candidate: d0dd3ea6fad17f8009673bddf92680382c694309
predecessor_decision: changes_requested
branch: task/v3-capability-plan
plan_scope: v3-code-intelligence-only
plan_review_status: pending-chatgpt-review
implementation_authorized: false
implementation_present: false
implementation_review_status: pending-chatgpt-review
experiment_eligible: false
deployed: false
runtime_impact: none
storage_impact: planning-only; schema-5/schema-6 gates remain unimplemented
security_impact: planning-only; stable pagination, closed spans, bounded impact, typed facts, and auditable payloads
dependency_impact: none
migration_impact: planning-only; migrations 0001-0004 immutable
production_impact: none
next_action: run the accepted 255-test baseline, compileall, diff/allowlist/identity/fsck checks, create one linear documentation-only commit, push only task/v3-capability-plan, and resubmit the exact SHA
```

## 2026-08-05 V3 plan review correction 5 (superseded historical checkpoint)

- ChatGPT Web reviewed exact candidate
  `acaf5bd4a2e9d9ee5fdf7ecc1837e27aca50f2ce` as the single direct child of
  `d0dd3ea6fad17f8009673bddf92680382c694309` against required base
  `9e55d3ba9503e4e2531c0e3514191632dcb5fc62`. It returned `changes_requested`
  with P0=0, three P1, and three P2 findings.
- P1-25 requires a representable no-span `unsupported_syntax` omission;
  P1-26 requires one null-first rule for missing `target_sha256` across row
  projections, indexes, cursors, continuation, and anchors; and P1-27 requires
  finite context candidate/omission tags plus an explicit persisted-versus-
  traversal orientation for outer relationship items.
- P2-09 corrects graph-digest parity to mean identical complete build identity,
  not merely equal raw snapshot bytes; P2-10 restores correction chronology and
  the schema-5/schema-6 current-state summary; and P2-11 extends coverage for
  nullable omissions, null-target ordering, finite tags, omission bytes, and
  relationship orientation parity.
- This linear correction remains documentation-only. Runtime, tests,
  dependencies, migrations, MCP/system state, deployment, experiments,
  permanent refs, V4, and implementation authorization remain unchanged; source
  bytes remain ephemeral and are released before the write transaction.

```text
change_origin: codex-bootstrap
predecessor_candidate: acaf5bd4a2e9d9ee5fdf7ecc1837e27aca50f2ce
predecessor_decision: changes_requested
required_base: 9e55d3ba9503e4e2531c0e3514191632dcb5fc62
branch: task/v3-capability-plan
plan_scope: v3-code-intelligence-only
plan_review_status: pending-chatgpt-review
implementation_authorized: false
implementation_present: false
implementation_review_status: pending-chatgpt-review
experiment_eligible: false
deployed: false
runtime_impact: none
storage_impact: planning-only; schema-5/schema-6 gates remain unimplemented
security_impact: planning-only; nullable omission encoding, null-first pagination, finite context tags, and fixed relationship orientation
dependency_impact: none
migration_impact: planning-only; migrations 0001-0004 immutable
production_impact: none
next_action: run the accepted 255-test baseline, compileall, diff/allowlist/identity/fsck checks, create one linear documentation-only commit, push only task/v3-capability-plan, and resubmit the exact SHA to ChatGPT Web
```

## 2026-08-05 V3 plan review correction 6 (superseded historical checkpoint)

- ChatGPT Web reviewed exact candidate
  `05b781dc8fe29b450ab1cf762050a4a38809973e` as the single direct child of
  `acaf5bd4a2e9d9ee5fdf7ecc1837e27aca50f2ce` against required base
  `9e55d3ba9503e4e2531c0e3514191632dcb5fc62`. It returned `changes_requested`
  with P0=0, one P1, and two P2 findings.
- P1-28 requires an exact per-file AST omission-inspection set and order,
  collision-free stable identity for repeated no-span nodes, and a frozen
  `target_sha256` rule for `unsupported_syntax`. P2-12 changes correction 4's
  state prose to historical wording, and P2-13 extends the verification matrix
  for repeated no-span nodes, inspection order/target fixtures, and
  persistence/count/digest parity.
- This linear correction remains documentation-only. Runtime, tests,
  dependencies, migrations, MCP/system state, deployment, experiments,
  permanent refs, V4, and implementation authorization remain unchanged; source
  bytes remain ephemeral and are released before the write transaction.

```text
change_origin: codex-bootstrap
predecessor_candidate: 05b781dc8fe29b450ab1cf762050a4a38809973e
predecessor_decision: changes_requested
required_base: 9e55d3ba9503e4e2531c0e3514191632dcb5fc62
branch: task/v3-capability-plan
plan_scope: v3-code-intelligence-only
plan_review_status: pending-chatgpt-review
implementation_authorized: false
implementation_present: false
implementation_review_status: pending-chatgpt-review
experiment_eligible: false
deployed: false
runtime_impact: none
storage_impact: planning-only; schema-5/schema-6 gates remain unimplemented
security_impact: planning-only; deterministic AST omission ordinals and collision-free nullable omission persistence
dependency_impact: none
migration_impact: planning-only; migrations 0001-0004 immutable
production_impact: none
next_action: run the accepted 255-test baseline, compileall, diff/allowlist/identity/fsck checks, create one linear documentation-only commit, push only task/v3-capability-plan, and resubmit the exact SHA to ChatGPT Web
```

## 2026-08-05 V3 substantive plan acceptance (documentation-only closeout candidate)

- ChatGPT Web accepted exact plan candidate
  `81f50823c29e98c388e52d007897f5f09dc17b55` as the direct child of
  `05b781dc8fe29b450ab1cf762050a4a38809973e`, with no P0, P1, or P2 findings.
- The accepted plan remains documentation-only. This linear closeout records
  the accepted plan SHA and preserves the separate gates for V3.0/V3.1,
  no-runtime/no-deployment/no-experiment boundaries, and
  `implementation_authorized: false`; V3.0 implementation requires a later
  explicit user authorization after closeout acceptance.
- The closeout candidate changes only the plan and factual state/log
  documentation. The accepted 255-test suite, compileall, diff, allowlist,
  source/test/migration/dependency identity, and fsck checks are rerun before
  the exact closeout SHA is submitted for Web review.

```text
change_origin: codex-bootstrap
required_base: 9e55d3ba9503e4e2531c0e3514191632dcb5fc62
branch: task/v3-capability-plan
plan_scope: v3-code-intelligence-only
plan_review_status: accepted
accepted_plan_candidate: 81f50823c29e98c388e52d007897f5f09dc17b55
implementation_authorized: false
implementation_present: false
implementation_review_status: pending-chatgpt-review
closeout_review_status: pending-chatgpt-review
experiment_eligible: false
deployed: false
runtime_impact: none
storage_impact: planning-only; proposed schema 5/schema 6 gates remain unimplemented
security_impact: planning-only; bounded snapshots, deterministic AST graph, exact impact/context contracts, and no live reads
dependency_impact: none
migration_impact: planning-only; migrations 0001-0004 immutable
production_impact: none
next_action: submit the exact documentation-only closeout SHA for ChatGPT Web review; do not begin V3 implementation
```

## 2026-08-06 V3.0 bounded code snapshots implementation candidate

- The user explicitly authorized `V3.0-only implementation` after the accepted
  V3 plan closeout. Permanent refs `main`, `stable`, and `bootstrap/codex` were
  already atomically fast-forwarded to `075699ac42a5c138f68415589a65845839f8a1c8`;
  this implementation branch was created from that exact base and did not move
  any permanent or experiment ref.
- Implemented only the bounded explicit source-snapshot slice: strict
  canonical path/UTF-8/BOM/NUL/provenance validation, deterministic snapshot,
  file, and build identities, ephemeral source bytes, task/workspace scope,
  immutable schema-5 `0005_code_snapshots.sql` rows and triggers, linked
  `code.snapshot_built` audit events, reopen/readiness reachability and digest
  checks, exact keyset cursors/result digests, bounded list/get operations, and
  idempotent collision handling. Added no parser, AST, symbols, edges, impact,
  context compression, model, delegation, MCP/system, deployment, dependency,
  or experiment behavior.
- Added migration/readiness regression coverage for schema-4-to-5 atomic
  rollback/retry, V3.1 object rejection, orphan audit events, immutable rows,
  cursor/result binding, source-byte non-persistence, and the exact SQLite
  autoindex inventory. The focused V3.0 suite passed 12/12. The complete
  deterministic offline suite ran 267 tests: 266 passed and one existing
  Windows directory-link fixture skipped because the account lacks the native
  link privilege.
- `python -m compileall -q src tests` and `git diff --check` passed. `git fsck
  --full --no-reflogs` exited 0 and reported only the four pre-existing dangling
  blobs (`c3b37cc1`, `e69de29b`, `44979249`, `d10f9151`).
- The accepted plan contains a contradictory capture-provenance bound (512 in
  the bounds table versus 128 for the NFC ASCII identifier contract). V3.0
  treats `capture_provenance` as the specified identifier and consistently
  enforces 128 bytes in contracts, SQL, and state documentation; no broader
  raw capture value is persisted.

```text
change_origin: codex-bootstrap
required_base: 075699ac42a5c138f68415589a65845839f8a1c8
branch: task/v3-code-snapshot
plan_scope: v3-code-intelligence-only
plan_review_status: accepted
accepted_plan_candidate: 81f50823c29e98c388e52d007897f5f09dc17b55
implementation_authorized: v3.0-only
implementation_present: true
implementation_review_status: pending-chatgpt-review
merge_status: unmerged
implementation_scope: v3.0-only
experiment_eligible: false
deployed: false
runtime_impact: additive schema-5 bounded code snapshots only
storage_impact: three immutable code snapshot tables, eight named indexes, eight triggers
security_impact: explicit bounded input, no-follow/no-live-read boundary, no raw-source persistence, fail-closed audit/readiness checks
dependency_impact: none
migration_impact: additive 0005_code_snapshots.sql; 0001-0004 immutable; schema-4 rollback verified
production_impact: none
known_environment_skip: one existing Windows directory-link privilege fixture
next_action: commit and push only task/v3-code-snapshot, then submit the exact candidate SHA for ChatGPT Web implementation review
```

## 2026-08-07 V3.0 implementation correction after Web review (superseded)

- ChatGPT Web reviewed predecessor implementation candidate
  `8433130b7f7f90aa436821cb0743572283489f5a` and returned `changes_requested`
  with no P0 findings and P1 findings covering persisted SQLite storage types,
  duplicate-create TOCTOU, the public factory/cursor surface, scoped-read
  precedence, and finite input-failure mapping.
- The separately scoped capture-provenance amendment was accepted at exact SHA
  `36e50ec0aa6c045af1aece5c9e84948ae904ef83`: V3.0 now normatively freezes
  `MAX_CAPTURE_PROVENANCE_BYTES = 128`; the prior 512-byte table value is
  superseded only for `capture_provenance`, while source provenance remains 512.
- The correction candidate is based exactly on that accepted amendment. Runtime
  and schema fixes add fail-closed `typeof(...)` checks and non-coercive row
  decoding, repeat complete build/file/event/link verification inside the
  idempotent write transaction, keep test factories and cursor dictionaries
  private, check raw task scope before decoding foreign rows, and map V3 input
  failures to finite `INVALID_PATH`, `INVALID_SNAPSHOT`, or `BOUND_EXCEEDED`
  codes. No V3.1/V3.2/V3.3/V4, model, delegation, MCP/system, deployment,
  dependency, experiment, or permanent-ref change was introduced.
- The focused V3.0 suite now passes 18/18, including REAL/BLOB storage-class
  rejection, duplicate-child injection, wrong-scope precedence, finite-code
  boundaries, the accepted 128/129 capture boundary, cursor continuation, and
  transactional rollback hooks. The complete deterministic suite runs 273
  tests: 272 passed and one existing Windows directory-link fixture skipped
  because the account lacks native link privilege.
- `python -m compileall -q src tests`, `git diff --check`, the scoped
  allowlist/dependency/immutable-migration checks, and the negative-capability
  scan passed. `git fsck --full --no-reflogs` exited 0 with only the same four
  pre-existing dangling blobs (`c3b37cc1`, `e69de29b`, `44979249`,
  `d10f9151`).

```text
change_origin: codex-bootstrap
predecessor_candidate: 8433130b7f7f90aa436821cb0743572283489f5a
required_base: 36e50ec0aa6c045af1aece5c9e84948ae904ef83
branch: task/v3-code-snapshot
plan_scope: v3-code-intelligence-only
plan_review_status: accepted
accepted_plan_candidate: 81f50823c29e98c388e52d007897f5f09dc17b55
amendment_review_status: accepted
amendment_sha: 36e50ec0aa6c045af1aece5c9e84948ae904ef83
implementation_authorized: v3.0-only
implementation_present: true
implementation_review_status: pending-chatgpt-review
predecessor_review_status: changes-requested
merge_status: unmerged
implementation_scope: v3.0-only
experiment_eligible: false
deployed: false
runtime_impact: additive schema-5 bounded code snapshots with fail-closed persistence checks
storage_impact: strict V3-owned SQLite storage classes and complete duplicate identity revalidation
security_impact: bounded finite failures, raw-scope precedence, no coercive persisted-fact reconstruction
dependency_impact: none
migration_impact: amended pre-acceptance 0005 schema identity; 0001-0004 immutable
production_impact: none
known_environment_skip: one existing Windows directory-link privilege fixture
next_action: create one scoped correction commit descending from the accepted amendment, push only task/v3-code-snapshot, and submit its exact full SHA for ChatGPT Web implementation review
```

## Historical 2026-08-07 V3.0 implementation accepted; documentation closeout candidate (superseded)

This checkpoint is superseded by the accepted closeout and permanent-ref state
recorded below; its pending review fields are retained as chronology only.

- ChatGPT Web accepted the exact V3.0 correction candidate
  `fe72aee0823d773f2af3110e9f8b816187f97e9d` as the direct child of the
  accepted capture-provenance amendment
  `36e50ec0aa6c045af1aece5c9e84948ae904ef83`. The review returned no P0, P1,
  or P2 findings and confirmed the candidate is limited to V3.0.
- The accepted implementation closes the strict SQLite storage-type,
  duplicate-write transaction, public-surface, scope-precedence, finite-error,
  and 128-byte capture-provenance requirements. It adds no V3.1/V3.2/V3.3/V4,
  model, delegation, MCP/system, deployment, dependency, experiment, or
  permanent-ref behavior.
- Verification remains: focused V3.0 `18/18`; complete deterministic suite
  `273` tests with `272` passed and one existing Windows directory-link
  privilege skip; compileall, diff/allowlist, immutable-migration,
  dependency/negative-capability, and fsck checks passed. Fsck reports only the
  four pre-existing dangling blobs.
- This linear documentation-only child records the accepted implementation and
  prepares the closeout review. Permanent refs remain unchanged at
  `075699ac42a5c138f68415589a65845839f8a1c8` until the exact closeout is
  accepted.

```text
change_origin: codex-bootstrap
required_base: fe72aee0823d773f2af3110e9f8b816187f97e9d
branch: task/v3-code-snapshot
plan_scope: v3-code-intelligence-only
plan_review_status: accepted
accepted_plan_candidate: 81f50823c29e98c388e52d007897f5f09dc17b55
amendment_review_status: accepted
amendment_sha: 36e50ec0aa6c045af1aece5c9e84948ae904ef83
implementation_authorized: v3.0-only
implementation_present: true
implementation_review_status: accepted
accepted_implementation_commit: fe72aee0823d773f2af3110e9f8b816187f97e9d
closeout_review_status: pending-chatgpt-review
merge_status: unmerged
implementation_scope: v3.0-only
experiment_eligible: false
deployed: false
runtime_impact: additive schema-5 bounded code snapshots with fail-closed checks
storage_impact: strict V3-owned types and immutable build/file/audit linkage
security_impact: bounded finite failures, raw-scope precedence, no source persistence
dependency_impact: none
migration_impact: additive 0005_code_snapshots.sql; 0001-0004 immutable
production_impact: none
known_environment_skip: one existing Windows directory-link privilege fixture
next_action: submit the exact documentation-only closeout SHA for ChatGPT Web review; do not move permanent refs until closeout acceptance
```

## 2026-08-07 V3.0 documentation closeout accepted and permanent-ref synchronization

- ChatGPT Web accepted the exact documentation-only closeout
  `87592cad2c68288ff546972d4850a31542a9c583` with no P0, P1, or P2 findings.
  The accepted implementation remains
  `fe72aee0823d773f2af3110e9f8b816187f97e9d`; the closeout is documentation-only
  and preserves the V3.0-only boundary.
- The bare-repository compare-and-swap operation atomically fast-forwarded
  `main`, `stable`, and `bootstrap/codex` from
  `075699ac42a5c138f68415589a65845839f8a1c8` to
  `87592cad2c68288ff546972d4850a31542a9c583`. Remote verification confirmed
  the three permanent refs and `task/v3-code-snapshot` at the target. The
  `experiment/v1` ref remains frozen; no additional ref, worktree/index,
  deployment, or MCP/system state changed.
- The focused V3.0 suite remains `18/18`; the complete deterministic suite is
  `273` tests with `272` passed and one existing Windows directory-link
  privilege skip. Compileall, diff/allowlist, immutable-migration, and
  dependency/negative-capability checks remain passed. The historical V3.0
  implementation verification recorded four pre-existing dangling blobs. The
  current state-sync candidate's local `git fsck --full --no-reflogs` also exits
  0 with those four objects; Web's read-only review observed seven pre-existing
  dangling blobs in its object store. Both are object-store metadata
  observations, not runtime or candidate corruption.

```text
change_origin: codex-bootstrap
closeout_sha: 87592cad2c68288ff546972d4850a31542a9c583
implementation_authorized: v3.0-only
implementation_review_status: accepted
closeout_review_status: accepted
merge_status: merged
permanent_ref_state_sha: 87592cad2c68288ff546972d4850a31542a9c583
implementation_scope: v3.0-only
experiment_eligible: false
deployed: false
next_action: preserve the accepted V3.0 state; V3.1 remains unauthorized and may begin only after separate user authorization under the accepted V3 plan, followed by separate implementation review
```

## 2026-08-09 V3.1 deterministic code graph implementation candidate (historical pre-review state)

- Continued only the separately authorized V3.1 slice from exact
  `origin/bootstrap/codex` base
  `b07a1e023c6f39167fb691a8adafbc73d4cbf48d` on
  `task/v3-code-graph`. Permanent refs and `experiment/v1` were not moved.
- Added frozen V3.1 contracts and a private exact-runtime CPython 3.11.15 AST
  extractor. It derives deterministic module/class/function/method/parameter/
  import/assignment symbols, closed `contains`/`defines`/`imports`/
  `references`/`inherits` edges, and finite omission facts from caller-supplied
  snapshot bytes only. Source bytes are normalized and parsed in memory, then
  released before SQLite write work; no live path read or raw-source row exists.
- Added immutable `0006_code_graph.sql` and schema-6 storage/readiness support:
  four graph tables, eleven indexes, exact task/audit linkage, child and graph
  digests, one graph per immutable snapshot, idempotent duplicate reads,
  file-ID-first keyset pagination, bounded result bytes, reopen verification,
  rollback checks, and fail-closed endpoint/parent/span/count guards.
- Closed the final multi-review findings: foreign persisted snapshot scope now
  precedes parser failures while a missing build preserves parser-before-
  `BUILD_NOT_FOUND`; every persisted symbol is proven representable by the
  exact bounded cursor before commit and again on reopen; the 20,000-symbol
  per-file bound is enforced by parsing, SQLite trigger, and readiness; deep
  malformed cursors map source-free to `CURSOR_SCOPE_MISMATCH`; and an import
  alias without a representable span produces `unsupported_syntax` rather than
  a successful import edge.
- The last read-only audit also made foreign graph IDs precede runtime drift,
  bounded all graph spans/cursor coordinates to SQLite signed-int64, rejected
  impossible or keyword qualified-name components at the narrow waist and
  cursor boundary while retaining import-binding `*`, and mapped deeply
  recursive persisted audit JSON to finite graph corruption / `MigrationError`
  with the failed initialize connection closed.
- The accepted plan lists eleven exact V3.1 trigger names, but SQLite cannot use
  one trigger for inserts on both the symbol and omission tables. The candidate
  therefore adds the minimal twelfth `trg_code_graph_omission_guard` while
  retaining `trg_code_graph_child_guard` for symbols. This executable-safety
  correction is called out for explicit ChatGPT Web review rather than being
  hidden as plan conformance.
- Expanded deterministic coverage to 31 focused V3.1 tests, including CRLF/CR
  normalization, UTF-8 byte columns, empty/module spans, sync/async method
  normalization, exact IDs and aggregate digests, fresh-database parity,
  nullable omission cursors, source/provenance mismatch, insertion/verification/
  precommit rollback, trigger loss, child corruption, foreign-scope precedence,
  cursor capacity, per-file bounds, and missing alias spans.
- Final exact CPython 3.11.15 verification passed focused `31/31` and complete
  `304` tests with one existing Windows directory-link privilege skip. CPython
  3.14.6 passed the 31-test focused suite with 22 exact-runtime positive-path
  skips and the complete 304-test suite with 23 skips including the existing
  privilege fixture. `compileall` passed on both runtimes.
- Fresh schema-6 initialization and reopen reported four tables, eleven indexes,
  twelve triggers, empty `foreign_key_check`, and `integrity_check: ok`.
  `git diff --check`, schema-1-through-5 blob identity, dependency identity,
  negative-capability scans, and `git fsck --full --no-reflogs` passed. Fsck
  reports only the same four pre-existing dangling blobs (`c3b37cc1`,
  `e69de29b`, `44979249`, `d10f9151`).
- The fail-closed symbol/edge/omission insert guards use per-row `count(*)` to
  prevent post-completion appends. An exact-runtime local probe showed
  quadratic growth and took about 25.5 seconds at 10,000 symbols / 20,000
  edges; the legal 200,000-edge maximum was not timed. This is disclosed for
  Web review as an upper-bound performance risk rather than hidden behind the
  ordinary fast test matrix.

```text
change_origin: codex-bootstrap
required_base: b07a1e023c6f39167fb691a8adafbc73d4cbf48d
branch: task/v3-code-graph
plan_scope: v3-code-intelligence-only
plan_review_status: accepted
accepted_plan_candidate: 81f50823c29e98c388e52d007897f5f09dc17b55
implementation_authorized: v3.1-only
implementation_present: true
implementation_review_status: pending-chatgpt-review
review_status: pending-chatgpt-review
merge_status: unmerged
implementation_scope: v3.1-only
experiment_eligible: false
deployed: false
runtime_impact: exact CPython 3.11.15 AST graph facts and bounded exact reads
storage_impact: additive schema 6 with four immutable tables, eleven indexes, and twelve triggers
security_impact: ephemeral source, parser-before-write, finite source-free failures, foreign-scope precedence, fail-closed persistence and reopen checks
dependency_impact: none
migration_impact: additive 0006_code_graph.sql; 0001-0005 immutable
production_impact: none
known_environment_skip: one existing Windows directory-link privilege fixture; exact parser positive paths intentionally skip on other runtimes
known_untested_path: authoritative trusted-mode Linux review has not yet run for this candidate
known_review_gate: accepted plan lists eleven triggers; executable safety requires separate twelfth omission insert guard
known_performance_path: immutable child count triggers are O(n^2); 10k-symbol/20k-edge probe was about 25.5s and the maximum bound is untested
candidate_commit: exact scoped commit SHA supplied in the implementation-review handoff
next_action: create one scoped commit, push only task/v3-code-graph, and submit its exact SHA to ChatGPT Web; do not close out, move permanent refs, or start V3.2 before acceptance
```

## 2026-08-09 V3.1 implementation accepted; documentation closeout candidate

- ChatGPT Web completed substantive read-only review of exact implementation
  `7047fd5d583da528d393f0f8398d67b874454303`, the only direct child of base
  `b07a1e023c6f39167fb691a8adafbc73d4cbf48d`. ChatGPT Web consumed the final
  acceptance under request `implementation-v3.1-finalize-7047fd5d583d-4`,
  using the trusted Linux runtime evidence returned under
  `implementation-v3.1-linux-portable-7047fd5d583d-3`.
- The review returned no P0 or P1 findings. It explicitly accepted
  `trg_code_graph_omission_guard` as the necessary minimal twelfth trigger:
  SQLite binds each trigger to one target table, so symbol and omission insert
  reachability/count checks cannot share one physical trigger.
- The accepted review retains one non-blocking P2 performance finding. The
  immutable symbol/edge/omission count guards use growing per-row `count(*)`
  checks and are quadratic at large legal bounds. The disclosed
  10,000-symbol / 20,000-edge probe is about 25.5 seconds; the 200,000-edge
  ceiling remains untimed and no experiment/deployment performance claim is
  authorized.
- The Coding Tools MCP trusted Linux environment initially lacked CPython
  3.11.15. Review therefore provisioned a pinned
  `astral-sh/python-build-standalone` runtime only in scratch outside the
  repository, verified x86_64 architecture, exact 49,071,794-byte size,
  SHA-256 `b9fff092374acebc451bb881156afe6a58991213d25386358742fee296128909`,
  ordinary non-setuid/non-setgid mode, and exact CPython 3.11.15 identity.
- The exact candidate Git object was archived to separate scratch. Trusted
  Linux focused verification ran 31 tests in 5.393 seconds with zero skips and
  passed; the complete suite ran 304 tests in 67.058 seconds with zero skips
  and passed; `compileall` passed. Review also confirmed schema-6 inventory,
  row/aggregate/graph digest recomputation, readiness/reopen checks, cursor
  ordering and anchors, failure precedence, no live workspace scan, no raw
  source persistence, and no V3.2+ runtime scope.
- Web review made no repository, worktree, index, ref, source, migration,
  dependency, deployment, experiment, or MCP/system change. Permanent refs
  remain at `b07a1e023c6f39167fb691a8adafbc73d4cbf48d`, the task ref remains at
  the accepted implementation, and `experiment/v1` remains frozen.
- This linear documentation-only child records the accepted implementation and
  prepares exact closeout review. It does not move a permanent ref or authorize
  V3.2, V3.3, V4, deployment, or experiments.

```text
change_origin: codex-bootstrap
closeout_scope: documentation-only
required_base: 7047fd5d583da528d393f0f8398d67b874454303
branch: task/v3-code-graph
plan_scope: v3-code-intelligence-only
plan_review_status: accepted
accepted_plan_candidate: 81f50823c29e98c388e52d007897f5f09dc17b55
implementation_authorized: v3.1-only
implementation_present: true
implementation_review_status: accepted
accepted_implementation_commit: 7047fd5d583da528d393f0f8398d67b874454303
implementation_review_request: implementation-v3.1-finalize-7047fd5d583d-4
implementation_runtime_verification_request: implementation-v3.1-linux-portable-7047fd5d583d-3
closeout_review_status: pending-chatgpt-review
review_status: pending-chatgpt-review
merge_status: unmerged
permanent_ref_state_sha: b07a1e023c6f39167fb691a8adafbc73d4cbf48d
implementation_scope: v3.1-only
experiment_eligible: false
deployed: false
runtime_impact: exact CPython 3.11.15 AST graph facts and bounded exact reads
storage_impact: additive schema 6 with four immutable tables, eleven indexes, and twelve triggers
security_impact: ephemeral source, parser-before-write, finite source-free failures, foreign-scope precedence, fail-closed persistence and reopen checks
dependency_impact: none
migration_impact: additive 0006_code_graph.sql; 0001-0005 immutable
production_impact: none
known_environment_skip: one existing Windows directory-link privilege fixture; trusted Linux exact-runtime review passed with zero skips
known_untested_path: 200,000-edge maximum-capacity performance remains untimed
known_performance_path: immutable child count triggers are O(n^2); 10k-symbol/20k-edge probe was about 25.5s
remaining_work: exact closeout Web review and a separately user-authorized permanent-ref operation
next_action: submit the exact documentation-only closeout SHA for ChatGPT Web review; do not move permanent refs or begin V3.2 before exact closeout acceptance and separate authorization
```

## 2026-08-09 V3.1 documentation closeout correction candidate

- ChatGPT Web reviewed exact first closeout candidate
  `33802063a1d992a92ba83d056cc047f329683374`, verified its direct parent
  `7047fd5d583da528d393f0f8398d67b874454303`, exact six-file documentation
  allowlist, unchanged runtime/source/tests/migrations/dependencies, schema-6
  DDL semantics, and unchanged permanent/experiment refs.
- Review request `closeout-v3.1-33802063a1d9-1` returned
  `changes_requested` with no P0 finding. Its P1 requires the current accepted
  implementation state to name final consumed review request
  `implementation-v3.1-finalize-7047fd5d583d-4`; the earlier
  `implementation-v3.1-linux-portable-7047fd5d583d-3` remains the trusted
  Linux runtime-evidence request rather than the canonical state transition.
- Its P2 requires explicit object-store attribution: local Desktop Codex fsck
  observed four pre-existing dangling blobs, while Web/MCP read-only fsck
  observed seven. Both checks exited successfully and neither observation
  indicates candidate corruption.
- This linear documentation-only child corrects only those state/provenance
  records. It keeps the accepted implementation, runtime, migrations,
  dependencies, permanent refs, experiment ref, deployment state, and all
  V3.2/V3.3/V4 gates unchanged.

```text
change_origin: codex-bootstrap
closeout_scope: documentation-only-correction
required_base: 33802063a1d992a92ba83d056cc047f329683374
branch: task/v3-code-graph
implementation_authorized: v3.1-only
implementation_review_status: accepted
accepted_implementation_commit: 7047fd5d583da528d393f0f8398d67b874454303
implementation_review_request: implementation-v3.1-finalize-7047fd5d583d-4
implementation_runtime_verification_request: implementation-v3.1-linux-portable-7047fd5d583d-3
prior_closeout_candidate: 33802063a1d992a92ba83d056cc047f329683374
prior_closeout_review_request: closeout-v3.1-33802063a1d9-1
prior_closeout_review_status: changes-requested
closeout_review_status: pending-chatgpt-review
review_status: pending-chatgpt-review
merge_status: unmerged
permanent_ref_state_sha: b07a1e023c6f39167fb691a8adafbc73d4cbf48d
implementation_scope: v3.1-only
experiment_eligible: false
deployed: false
storage_impact: none; documentation-only correction over accepted schema 6
security_impact: none
dependency_impact: none
migration_impact: none; 0001-0006 immutable
production_impact: none
fsck_local_result: exit 0; four pre-existing dangling blobs
fsck_web_mcp_result: exit 0; seven pre-existing dangling blobs
remaining_work: exact corrected-closeout Web review and a separately user-authorized permanent-ref operation
next_action: create and submit one documentation-only correction child of 33802063a1d992a92ba83d056cc047f329683374; do not move permanent refs or begin V3.2 before exact closeout acceptance and separate authorization
```

## 2026-08-09 V3.2 bounded impact-analysis implementation candidate

- Consumed the user's explicit `V3.2-only implementation` authorization after
  the accepted V3.1 closeout and permanent-ref synchronization. Verified
  `origin/bootstrap/codex` at exact base
  `bfe277e28c94d1c94854c3be65811d0f8b0dd045`, then created
  `task/v3-impact-analysis` directly from that full SHA.
- Added frozen slot-based V3.2 contracts for `ImpactAnalysisRequest`,
  `ImpactCandidate`, `ImpactEdgeVisit`, `ImpactOmission`, and `ImpactResult`,
  plus finite direction/candidate/omission enums, `IMPACT_LIMIT`, canonical
  omission/result digests, and exact hard bounds of depth `256`, nodes `10,000`,
  edges `20,000`, and roots `256`.
- Added a private deterministic traversal that uses canonical root/frontier and
  direction-specific adjacency ordering, edge-before-node candidate admission,
  root/cycle/candidate deduplication, fixed `depth_limit` then `edge_limit` then
  `node_limit` precedence, exact omission counts, persisted-versus-traversal
  orientation, and stable result bytes.
- Added `SQLiteStorage.analyze_code_impact(...)` as a read-only exact-build
  operation. It validates the operation task before build-not-found handling,
  resolves only the snapshot linked by the requested graph ID, reuses full
  V3.1 corruption/readiness verification, checks root membership, and performs
  no database mutation or latest-build lookup.
- Added fourteen focused V3.2 tests covering public boundaries and hard limits,
  tagged candidate identity, file/symbol and multiple roots, forward/reverse
  cycles, incoming-edge order and reversed orientation, edge allowlists,
  rejected-edge non-expansion, exact depth boundaries, node/edge/depth and
  compound omission precedence, candidate deduplication/counts, repeated and
  manual digest parity, exact-build/no-latest behavior, finite scope/digest/
  absent-build/root failures, graph corruption, database read-only parity,
  count-first hostile tuple ceilings, result source-depth/reachability and
  omission-saturation invariants, and runtime-before-missing-graph precedence.
- Updated the historical V3.1 public-boundary fixture so V3.2 presence is now
  required while V3.3 `CodeContextPacket` remains absent.
- A pre-review audit of initial pushed candidate
  `3d55b5d1d76451e99abfd18701daf469163aff50` identified three V3.2-only
  hardening gaps. The linear correction checks root and edge-kind counts before
  inspecting their elements, applies raw foreign scope then exact runtime then
  missing-graph precedence, and rejects `ImpactResult` values whose frontier
  sources are noncanonical or at the wrong admitted depth, whose visited nodes
  lack an admitted incoming visit, or whose limit omissions are unsaturated or
  use an impossible depth. Edge-kind-aware result verification still requires
  the exact persisted graph and is an explicit future V3.3 consumer duty; the
  digest is deterministic integrity metadata, not graph authorization.
- Exact CPython 3.11.15 verification passed focused `45/45`, complete `318`
  tests with one existing Windows directory-link privilege skip, and
  `compileall`. CPython 3.14.6 passed focused `45` tests with `29` exact-runtime
  skips and complete `318` tests with `30` skips including the privilege
  fixture. No migration, dependency, deployment, experiment, MCP/system,
  model, Agent-loop, delegation, V3.3, or V4 behavior was added.

```text
change_origin: codex-bootstrap
required_base: bfe277e28c94d1c94854c3be65811d0f8b0dd045
branch: task/v3-impact-analysis
plan_scope: v3-code-intelligence-only
plan_review_status: accepted
accepted_plan_candidate: 81f50823c29e98c388e52d007897f5f09dc17b55
implementation_authorized: v3.2-only
implementation_present: true
implementation_review_status: pending-chatgpt-review
review_status: pending-chatgpt-review
merge_status: unmerged
permanent_ref_state_sha: bfe277e28c94d1c94854c3be65811d0f8b0dd045
implementation_scope: v3.2-only
experiment_eligible: false
deployed: false
runtime_impact: deterministic read-only exact-build bounded impact traversal
storage_impact: none; accepted schema 6 is read and verified without new rows or objects
security_impact: exact task/build/digest/root binding, finite bounded failures, no source read/latest fallback/execution/recommendation
dependency_impact: none
migration_impact: none; 0001-0006 immutable
production_impact: none
known_environment_skip: one existing Windows directory-link privilege fixture; exact graph positive paths skip outside CPython 3.11.15
known_untested_path: trusted Linux review and maximum legal graph traversal timing remain pending
known_consumer_requirement: any future V3.3 use of a supplied ImpactResult must verify edge-kind-aware visits and referenced facts against the exact persisted graph; digest parity alone is insufficient
prior_candidate_commit: 3d55b5d1d76451e99abfd18701daf469163aff50
candidate_commit: exact scoped commit SHA supplied in the implementation-review handoff
next_action: push only task/v3-impact-analysis and submit its exact candidate SHA for ChatGPT review; do not start V3.3/V4, deploy, experiment, or move permanent refs
```

## 2026-08-10 V3.2 hard-bound and result-closure correction candidate

- Consumed the complete matching Web response for
  `implementation-v3.2-fix1-98fa14518123-2`. The exact reviewed candidate was
  `98fa145181232648a218c97a17164abc1cc86730`, with direct parent
  `3d55b5d1d76451e99abfd18701daf469163aff50` and permanent-ref base
  `bfe277e28c94d1c94854c3be65811d0f8b0dd045`. The review found no P0 or P2,
  but returned `changes-requested` for one P1 tuple-subclass hard-bound bypass.
- The review reproduced 257 actual roots behind an overridden `len()` value of
  one. The Web-required correction uses base tuple cardinality and iteration
  for request roots and edge kinds, so the frozen ceilings cannot be falsified
  and overflow still fails before any hostile iterator is invoked with the
  established finite result code.
- A separate Desktop follow-on audit applied the same count-first boundary to
  `ImpactResult` and `impact_result_sha256` visited-node, traversed-edge, and
  omission tuples. It also strengthened the public result invariants so every
  non-root traversal destination of an admitted edge must be visited at its
  minimum admitted depth or be represented by an exact canonical `node_limit`
  omission.
- Added two focused contract tests covering lying `len()` plus exploding
  iteration across request/result tuples, and impossible destination closure,
  depth, omission-count, and first-candidate values. The combined focused suite
  increased from `45` to `47` tests and the complete suite from `318` to `320`.
- The reviewed `98fa145...` archive passed trusted Linux CPython 3.11.15
  focused `45/45`, complete `318/318` with zero skips, and `compileall`. Review
  performed no repository write or ref movement; the task ref remained
  `98fa145...`, permanent refs remained `bfe277e...`, and `experiment/v1`
  remained `76ce55a...`.
- Exact local CPython 3.11.15 passed focused `47/47`, complete `320` with one existing
  Windows directory-link privilege skip, and `compileall`. CPython 3.14.6
  passed focused `47` with `29` exact-runtime skips, complete `320` with `30`
  skips including the privilege fixture, and `compileall`.
- The correction remains V3.2-only. It adds no migration, dependency, schema
  object, storage mutation, event type, model, Agent loop, MCP/system behavior,
  delegation, deployment, experiment, V3.3, or V4 behavior. Full edge-kind-
  aware supplied-result verification remains a mandatory V3.3 exact-graph
  replay gate.

```text
change_origin: codex-bootstrap
required_base: 98fa145181232648a218c97a17164abc1cc86730
implementation_base: bfe277e28c94d1c94854c3be65811d0f8b0dd045
correction_required_parent: 98fa145181232648a218c97a17164abc1cc86730
branch: task/v3-impact-analysis
plan_scope: v3-code-intelligence-only
plan_review_status: accepted
accepted_plan_candidate: 81f50823c29e98c388e52d007897f5f09dc17b55
implementation_authorized: v3.2-only
implementation_present: true
implementation_review_status: pending-chatgpt-review
review_status: pending-chatgpt-review
merge_status: unmerged
permanent_ref_state_sha: bfe277e28c94d1c94854c3be65811d0f8b0dd045
implementation_scope: v3.2-only
experiment_eligible: false
deployed: false
runtime_impact: deterministic read-only exact-build bounded impact traversal with non-overridable public bounds
storage_impact: none; schema-6 facts are read and verified without new rows or objects
security_impact: hostile tuple subclasses cannot bypass root, edge-kind, or supplied-result count ceilings
migration_impact: none; 0001-0006 immutable
dependency_impact: none
production_impact: none
known_environment_skip: one existing Windows directory-link privilege fixture; exact graph positive paths skip outside CPython 3.11.15
known_untested_path: trusted Linux review of the new correction SHA and maximum legal graph traversal timing remain pending
known_consumer_requirement: future V3.3 must recompute and compare supplied ImpactResult against the exact persisted graph
prior_reviewed_candidate: 98fa145181232648a218c97a17164abc1cc86730
prior_implementation_review_request: implementation-v3.2-fix1-98fa14518123-2
prior_implementation_review_status: changes-requested
prior_accepted_implementation_commit: none
prior_review_findings: P0=0; P1=1; P2=0
prior_review_finding_id: P1-impact-root-hard-bound-bypass
prior_review_trusted_linux: CPython 3.11.15 focused 45/45; complete 318/318; zero skips; compileall passed
prior_review_repository_write_performed: false
prior_review_ref_movement_performed: false
prior_review_task_ref_sha: 98fa145181232648a218c97a17164abc1cc86730
prior_review_permanent_ref_state_sha: bfe277e28c94d1c94854c3be65811d0f8b0dd045
prior_review_experiment_v1_sha: 76ce55a65522a8adf75304de76404394ae784bca
candidate_commit: exact scoped commit SHA supplied in the implementation-review handoff
next_action: finish rollback evidence, commit and push only task/v3-impact-analysis, and submit the new exact SHA for read-only review
```

## 2026-08-10 V3.2 implementation accepted; documentation closeout candidate

- Consumed the complete matching Web response for
  `implementation-v3.2-fix2-06e7329764db-3`. ChatGPT Web reviewed exact
  candidate `06e7329764dbdcb7616bda311bc411bb8c03d7a7`, verified exact parent
  `98fa145181232648a218c97a17164abc1cc86730`, and returned
  `implementation_review_status: accepted` with no P0, P1, or P2 findings.
- Trusted Linux CPython 3.11.15 passed focused `47/47`, complete `320/320` with
  zero skips, and `compileall`. The review performed no repository write or ref
  movement. This final fix2 request is the canonical acceptance transition; the
  prior fix1 request remains historical `changes-requested` evidence only.
- The accepted V3.2 implementation is the read-only exact-build bounded impact
  slice. It provides canonical forward/reverse traversal, typed candidates and
  edge visits, exact omission precedence/counts and digests, non-overridable
  public tuple bounds, and graph-independent destination/minimum-depth/
  `node_limit` result closure.
- Local CPython 3.11.15 passed focused `47/47`, complete `320` with the one
  existing Windows directory-link privilege skip, and `compileall`. CPython
  3.14.6 passed focused `47` with `29` exact-runtime skips, complete `320` with
  `30` skips including the privilege fixture, and `compileall`.
- The fix2 transaction fixture passed baseline `45/45`, modified `47/47`, and
  rollback `45/45`, with exact tracked-byte restoration. Diff/allowlist,
  migration/dependency identity, negative-capability, and local fsck checks
  passed. The local fsck output retained only four pre-existing dangling blobs;
  that object-store count is not candidate corruption and is not attributed to
  the Web environment.
- This linear child prepares documentation-only closeout from exact accepted
  implementation `06e7329764dbdcb7616bda311bc411bb8c03d7a7`. It changes only
  state/architecture documents and deliberately does not embed its own future
  commit SHA. The exact closeout candidate identity will be supplied only in
  the external review handoff after commit creation.
- No runtime, source, test, schema, migration, dependency, storage write,
  persisted impact result, event, MCP transport, Tool Broker, model, Agent
  loop, delegation, deployment, experiment, V3.3, V4, merge, or permanent-ref
  movement is part of this closeout. Any later permanent-ref operation remains
  separately authorized, atomic, and fast-forward-only.

```text
change_origin: codex-bootstrap
closeout_scope: documentation-only
required_base: 06e7329764dbdcb7616bda311bc411bb8c03d7a7
implementation_base: bfe277e28c94d1c94854c3be65811d0f8b0dd045
branch: task/v3-impact-analysis
plan_scope: v3-code-intelligence-only
plan_review_status: accepted
accepted_plan_candidate: 81f50823c29e98c388e52d007897f5f09dc17b55
implementation_authorized: v3.2-only
implementation_present: true
implementation_review_status: accepted
accepted_implementation_commit: 06e7329764dbdcb7616bda311bc411bb8c03d7a7
implementation_review_request: implementation-v3.2-fix2-06e7329764db-3
implementation_review_findings: P0=0; P1=0; P2=0
implementation_review_trusted_linux: CPython 3.11.15 focused 47/47; complete 320/320; zero skips; compileall passed
implementation_review_repository_write_performed: false
implementation_review_ref_movement_performed: false
closeout_review_status: pending-chatgpt-review
review_status: pending-chatgpt-review
merge_status: unmerged
permanent_ref_state_sha: bfe277e28c94d1c94854c3be65811d0f8b0dd045
implementation_scope: v3.2-only
experiment_eligible: false
deployed: false
runtime_impact: deterministic read-only exact-build bounded forward/reverse impact traversal
storage_impact: none; accepted schema-6 facts remain read-only and no impact result is persisted
security_impact: non-overridable count-first tuple bounds, exact task/build/digest/root binding, finite failures, no latest/source/execution/recommendation
dependency_impact: none
migration_impact: none; 0001-0006 immutable
production_impact: none
known_environment_skip: one existing Windows directory-link privilege fixture; exact graph positive paths skip outside CPython 3.11.15
known_untested_path: maximum legal graph traversal timing remains unmeasured
known_performance_path: accepted V3.1 immutable child-count triggers remain O(n^2) during graph build; V3.2 adds no write-path cost
known_consumer_requirement: V3.3 must recompute and compare any supplied ImpactResult against the exact persisted graph; digest parity alone is insufficient
remaining_work: exact documentation-only closeout review and a separately authorized permanent-ref operation
next_action: submit the externally reported exact closeout candidate SHA for ChatGPT Web review; do not move refs or begin V3.3/V4, MCP or Tool Broker work, deployment, or experiments
```

## 2026-08-10 V3.3 mechanical bounded code-context implementation candidate

- Consumed the user's continuing staged-development authorization only for the
  next accepted V3.3 slice. Verified exact base
  `8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1` as the synchronized remote
  `main`, `stable`, and `bootstrap/codex` state, then created
  `task/v3-code-context` directly from that full SHA.
- Added frozen schema-1 V3.3 contracts for `CodeContextRequest`, candidate,
  exact node/relationship/file-span item variants, omission, and packet;
  exported the frozen `10,000` candidate, `256` item, and `262,144` complete
  wrapper byte bounds without changing V2 packet schemas or bytes.
- Added exact canonical fact JSON for roots, file nodes, symbols,
  relationships, and file spans; exact fact/omission/packet digests; fixed-point
  complete-wrapper `byte_count`; count-first tuple bounds; mandatory-root
  failures; and item-before-byte suffix omissions.
- Added private deterministic candidate construction. Impact input preserves
  visited/edge traversal order after a complete exact-graph replay; explicit
  symbols use persisted graph order and incident edges only. Roots keep caller
  rank and win node deduplication, relationships retain persisted outer
  orientation, and spans deduplicate and sort by file ID, coordinates, and
  span digest.
- Added `SQLiteStorage.build_code_context(...)` as one read-only transaction
  over an exact verified graph. It performs no latest lookup or nested public
  read, and compares every supplied `ImpactResult` field against a fresh V3.2
  replay rather than trusting its digest.
- Added fifteen focused V3.3 tests covering public constants and fields, XOR
  and count-first bounds, candidate tag/nullability and span identity,
  synthetic `MAX_CONTEXT_CANDIDATES` overflow, exact wire keys and digests,
  repeated packet bytes, explicit graph ordering and no root inference,
  root-wins deduplication, forward/reverse persisted-versus-traversal
  orientation, valid-but-forged impact rejection, every item/byte prefix,
  mandatory-root failures, packet-factory tuple subclasses, scope/digest/
  runtime/missing/corruption failures, absent symbols, and database read-only
  parity. Updated the two historical public-boundary fixtures for V3.3
  presence.
- Independent pre-candidate audits found a packet-factory tuple-subclass path
  that serialized before count-first normalization and a symbol/file-node tag
  invariant gap shared by candidates and omissions. Both were corrected with
  explicit regression coverage; the final contract and algorithm audits
  report P0/P1/P2 all zero.
- Exact CPython 3.11.15 passes focused `62/62`, complete `335` with the one
  existing Windows directory-link privilege skip, and `compileall`. CPython
  3.14.6 passes focused `62` and complete `335` with the expected exact-runtime
  skips. No migration, schema object, dependency, storage write, event, source
  scan, latest-build fallback, MCP/Tool Broker behavior, model, Agent loop,
  delegation, deployment, experiment, post-V3 slice, or V4 behavior was added.

```text
change_origin: codex-bootstrap
required_base: 8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1
branch: task/v3-code-context
plan_scope: v3-code-intelligence-only
plan_review_status: accepted
accepted_plan_candidate: 81f50823c29e98c388e52d007897f5f09dc17b55
implementation_authorized: v3.3-only-under-accepted-staged-development
implementation_present: true
implementation_review_status: pending-chatgpt-review
review_status: pending-chatgpt-review
merge_status: unmerged
permanent_ref_state_sha: 8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1
implementation_scope: v3.3-only
experiment_eligible: false
deployed: false
runtime_impact: deterministic read-only exact-graph mechanical bounded code-context packets
storage_impact: none; no packet/result/event is persisted and schema remains 6
security_impact: exact replay, non-overridable tuple bounds, closed candidates, finite prefix failures, no source/latest/execution/model behavior
dependency_impact: none
migration_impact: none; 0001-0006 immutable
production_impact: none
known_environment_skip: one existing Windows directory-link privilege fixture; exact graph positive paths skip outside CPython 3.11.15
known_untested_path: trusted Linux review and maximum legal candidate/packet timing remain pending
known_performance_path: accepted V3.1 immutable child-count triggers remain O(n^2); V3.3 prefix selection is O(candidate-count)
candidate_commit: exact scoped commit SHA supplied in the implementation-review handoff
remaining_work: transaction artifacts, exact commit/push, and ChatGPT Web review
next_action: push only task/v3-code-context and submit the exact candidate through Coding Tools MCP VPS; do not begin post-V3 MCP/Tool Broker implementation, V4, deployment, or experiments
```
## 2026-08-10 V3.3 implementation accepted; documentation closeout candidate

- Consumed the complete matching Web response for `implementation-v3.3-fd9489e6c689-1`. ChatGPT Web reviewed
  exact candidate `fd9489e6c689bea04e3c143680ff01f53a583d94`, verified exact
  parent `8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1`, and returned
  `implementation_review_status: accepted` with no P0, P1, or P2 findings.
- Trusted Linux CPython 3.11.15 passed focused `62/62`; bounded full partitions
  totalled `404/404` with zero skips, and `compileall` passed. The Web
  environment explicitly reported that the local handoff's single `335`-test
  full-suite shape was not reproducible there. Review was read-only and changed
  no repository, ref, system/MCP, deployment, or experiment state.
- The accepted implementation provides the independent schema-1
  `CodeContextPacket`, exact tagged fact/item/omission contracts, canonical
  digests, complete-wrapper byte counting, mandatory roots, exact V3.2 replay,
  closed candidate construction, and deterministic item-before-byte prefix
  selection over one exact verified graph.
- Local CPython 3.11.15 passed focused `62/62`, complete `335` with the one
  existing Windows directory-link privilege skip, and `compileall`. CPython
  3.14.6 passed focused `62` with `39` skips, complete `335` with `40` skips,
  and `compileall`.
- The implementation transaction fixture passed baseline `47/47`, modified
  `62/62`, rollback `47/47`, exact restoration of all `74` original tracked
  paths, and removal of both new V3.3 files. Exact allowlist, schema/FK,
  migration/dependency/server identity, negative-capability, independent
  contract/algorithm audits, and local fsck checks passed.
- The V3.2 closeout `8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1` was accepted
  under `closeout-v3.2-8a25c83c6104-1`, and the three
  permanent refs were atomically normalized to it under `permanent-ref-v3.2-normalize-8a25c83-1`. They
  remain at `8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1` while this V3.3 closeout is pending.
- This linear child prepares documentation-only closeout from exact accepted
  implementation `fd9489e6c689bea04e3c143680ff01f53a583d94`. It changes only
  the six state/architecture documents
  and deliberately omits its own future commit SHA; the exact closeout identity
  will be supplied externally after commit creation.
- No runtime, source, test, schema, migration, dependency, storage write,
  persisted packet/result, event, MCP transport, Tool Broker, model, Agent loop,
  delegation, deployment, experiment, post-V3 implementation, V4, merge, or
  permanent-ref movement is part of this closeout.

```text
change_origin: codex-bootstrap
closeout_scope: documentation-only
required_base: fd9489e6c689bea04e3c143680ff01f53a583d94
implementation_base: 8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1
exact_implementation_parent: 8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1
branch: task/v3-code-context
plan_scope: v3-code-intelligence-only
plan_review_status: accepted
accepted_plan_candidate: 81f50823c29e98c388e52d007897f5f09dc17b55
implementation_authorized: v3.3-only-under-accepted-staged-development
implementation_present: true
implementation_review_status: accepted
accepted_implementation_commit: fd9489e6c689bea04e3c143680ff01f53a583d94
implementation_review_request: implementation-v3.3-fd9489e6c689-1
implementation_review_findings: P0=0; P1=0; P2=0
implementation_review_trusted_linux: CPython 3.11.15 focused 62/62; bounded full partitions 404/404; zero skips; compileall passed; local handoff 335-test full-suite shape not reproducible in that environment
implementation_review_repository_write_performed: false
implementation_review_ref_movement_performed: false
implementation_review_system_or_mcp_change_performed: false
implementation_review_deployment_performed: false
implementation_review_experiment_performed: false
closeout_review_status: pending-chatgpt-review
review_status: pending-chatgpt-review
merge_status: unmerged
permanent_ref_state_sha: 8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1
implementation_scope: v3.3-only
experiment_eligible: false
deployed: false
runtime_impact: deterministic read-only exact-graph mechanical bounded code-context packets
storage_impact: none; schema-6 graph facts are read in one consistent transaction and no context packet/result/event is persisted
security_impact: exact impact replay, non-overridable count-first tuple bounds, closed candidates, mandatory roots, canonical prefix limits, no source/latest/execution/model behavior
dependency_impact: none
migration_impact: none; 0001-0006 immutable
production_impact: none
known_environment_skip: one existing Windows directory-link privilege fixture; exact graph positive paths skip outside CPython 3.11.15
known_untested_path: maximum legal 10,000-candidate/262,144-byte timing remains unmeasured
known_performance_path: accepted V3.1 immutable child-count triggers remain O(n^2) during graph build; V3.3 prefix selection is O(candidate-count)
remaining_work: exact documentation-only closeout review and a separately authorized permanent-ref operation
next_action: submit the externally reported exact closeout candidate SHA through Coding Tools MCP VPS; do not move refs or begin post-V3 MCP/Tool Broker implementation, V4, deployment, or experiments before exact closeout acceptance and separate gating
```

## 2026-08-10 V3.3 closeout accepted and post-V3 execution-plane planning

- Consumed the matching ChatGPT Web closeout response for
  'closeout-v3.3-3a5cb39c2d7c-1'. Exact closeout
  '3a5cb39c2d7cd72272a10ce06079eb3d65146eb6' was accepted with no P0, P1, or
  P2 findings. Trusted Linux CPython 3.11.15 passed focused 62/62, exact unique
  full 335/335 with zero skips, and compilation of 50 Python files.
- Coding Tools MCP VPS atomically fast-forwarded 'main', 'stable', and
  'bootstrap/codex' to that exact closeout under
  'permanent-ref-v3.3-normalize-3a5cb39-1'. The V3.3 task ref is retained at
  the closeout; earlier task and experiment refs remain frozen. Desktop
  'git ls-remote' independently verified the remote state.
- Consumed the user's delegated staged-development authorization toward the
  first usable release. Created 'task/post-v3-execution-plane-plan' directly
  from the accepted V3.3 closeout and began E0 documentation-only planning.
- Verified the current schema-6 repository has no Tool Broker, outbound MCP
  client, inbound MCP transport, runtime dependency, or deployment path.
- Verified official MCP '2026-07-28' and Python SDK 'mcp==2.0.0' primary-source
  behavior. The live Coding Tools MCP VPS reports protocol '2025-11-25', so the
  plan uses explicit legacy/modern profiles with no opportunistic fallback.
- Connector discovery exposed 20 Coding Tools MCP VPS names/descriptions and
  projection digest
  '419d0ea2096c8f2650ce76ea5694c9f841f8d9ba3de6b189b9d86a3e1ebb8f25'.
  The candidate explicitly rejects that projection as a raw catalog authority.
- Independent execution-security review froze credential separation, exact
  fixed endpoint, no redirect/proxy/caller URL, raw payload non-persistence,
  durable dispatch fencing, no automatic retry/replay, catalog drift fail-close,
  explicit wrapper allowlists, one-use mutation approval, and compatible
  no-down-migration rollback.
- Added 'docs/exec-plans/active/post-v3-execution-plane.md'. It stages E1
  transport-free Tool Broker/schema 7, E2 fixed VPS adapter/catalog lock, E3
  inbound read-only Gateway MCP, E4 schema-8 durable local-write receipts and
  approved mutation alpha, and E5 isolated canary/first restricted release. V4
  remains separate.
- Baseline CPython 3.11.15 complete suite passed 335 tests with the one existing
  Windows directory-link privilege skip; 'compileall' passed.
- The first independent contract/storage audit found no P0 and seven P1/four
  P2 plan-closure issues. The candidate was amended to close the state/proof
  matrix, trusted tool binding, repository Protocol, canonical idempotency
  identity, digest/event ordering, atomic dispatch quota checks, stale-lease
  reason, exact result variants, result-version metadata, repeat-result
  availability, and E1/E4 fence terminology.
- Subsequent independent contract/SQLite/recovery, MCP/OAuth/protocol/release,
  and repository/state audits converged on execution-plan SHA-256
  `50290899b89273ccd23eb0cc2ba8d892277e805261786887e5c7e4331a428e54`.
  Each final audit reported `P0=0`, `P1=0`, and `P2=0`; the exact
  seven-document allowlist, strict UTF-8/fence checks, and
  `git diff --check` also passed.
- Built baseline, modified, and rollback copies from exact Git archives. Each
  exact CPython 3.11.15 copy passed the complete `335`-test suite with the one
  existing Windows directory-link privilege skip and passed `compileall`.
  The executable rollback restored all `76` baseline tracked paths
  byte-for-byte, removed the newly added execution-plane plan, and retained the
  separate modified artifact. Runtime/source/tests, migrations,
  `pyproject.toml`, and `server.py` remained identical to the accepted base;
  `git fsck --full` exited zero with only four pre-existing dangling blobs.
- ChatGPT Web reviewed exact candidate
  `3fbf56ea3ad0896d9c246f75c209652a6a039408` under
  `plan-review-post-v3-e0-3fbf56ea3ad0-1`. It verified the exact branch,
  parent, tree, plan/diff digests, seven-file documentation-only scope, and all
  contract/SQLite/recovery/E4/E5 gates. Trusted Linux exact CPython 3.11.15
  passed four disjoint partitions totalling `335/335` with zero skips and
  passed `compileall`.
- The response was `changes_requested` with `P0=0`, `P1=1`, and `P2=0`.
  Finding `modern-cache-hints-must-be-required` identified that the modern
  profile accepted absent `ttlMs`/`cacheScope` as zero-cache. The linear
  correction now requires nonnegative-integer `ttlMs` plus exact
  `public`/`private` `cacheScope`, maps missing fields to `catalog_malformed`,
  preserves explicit `ttlMs=0`, leaves legacy behavior unchanged, and adds all
  three missing-field rejection cases to the E2 verification matrix.
- The fix1 transaction then passed exact CPython 3.11.15 baseline, modified,
  and rollback copies at `335` tests each with the one existing Windows
  privilege skip; all three passed `compileall`. The hardened rollback restored
  `77/77` baseline paths byte-for-byte and left the modified artifact changed.
- E0 changes documentation only. No runtime, test, migration, dependency,
  network tool call, deployment, experiment, model, Agent loop, delegation, or
  Coding Tools MCP service change was made.

~~~text
change_origin: codex-bootstrap
required_base: 3a5cb39c2d7cd72272a10ce06079eb3d65146eb6
branch: task/post-v3-execution-plane-plan
plan_scope: post-v3-execution-plane-e0-through-e5
implementation_authorized: staged-e1-through-e5-under-exact-review-gates
plan_review_status: pending-chatgpt-review
implementation_present: false
implementation_review_status: not-started
review_status: pending-chatgpt-review
merge_status: unmerged
permanent_ref_state_sha: 3a5cb39c2d7cd72272a10ce06079eb3d65146eb6
permanent_ref_operation_authorized: false
live_canary_deployment_authorized: false
experiment_eligible: false
deployed: false
runtime_impact: none; documentation-only planning candidate
storage_impact: none; schema remains 6 and migrations 0001-0006 are immutable
dependency_impact: none in E0
migration_impact: none in E0
known_environment_skip: one existing Windows directory-link privilege fixture
prior_plan_review_request: plan-review-post-v3-e0-3fbf56ea3ad0-1
prior_plan_review_status: changes_requested
prior_plan_review_findings: P0=0; P1=1; P2=0
prior_plan_review_finding_id: modern-cache-hints-must-be-required
remaining_work: verify and commit the narrow protocol correction, push only this task branch, and request exact-SHA ChatGPT Web rereview
next_action: complete the correction transaction and exact-SHA rereview
~~~

## 2026-08-10 E0 execution-plane plan accepted; documentation closeout candidate

- Consumed the complete matching ChatGPT Web response for
  `plan-review-post-v3-e0-fix1-3e7c03438962-1`. Web reviewed exact linear
  correction `3e7c03438962ff6299b7a4f2f3d978619e0a74a8`, verified its parent,
  tree `51d227a02bbfb95134c765c97fafc86188e5d314`, three-file correction,
  full-index diff SHA-256
  `b36f6d9c79a3a5cf21c35a50d36da12e7fdd33448311c40441647c768e392d8b`,
  corrected plan SHA-256
  `57d871b59e4de189587a457b062210d041402a315e0bdf9f184eb7dbf68ed969`,
  and plan blob `87f25a81a0ce557f84c2aed670d64fc40ed6dd72`. It returned
  `plan_review_status: accepted` with `P0=0`, `P1=0`, and `P2=0`.
- The prior `modern-cache-hints-must-be-required` finding is closed. The
  accepted plan now requires every modern `2026-07-28` `tools/list` page to
  contain nonnegative-integer `ttlMs` and exact `public` or `private`
  `cacheScope`; explicit `ttlMs=0` remains valid, while legacy
  `2025-11-25` continues to relist for every dispatch.
- Web did not rerun the suite because its temporary archive command was blocked
  before execution. It requested no elevated permission and independently
  verified Git-object identity for runtime source, tests, migrations,
  dependency metadata, and the server entry point. The initial review's exact
  trusted Linux CPython 3.11.15 evidence remains `335/335` with zero skips and
  passing `compileall`; Desktop fix1 baseline, modified, and rollback copies
  each passed `335` tests with the one existing Windows privilege skip and
  passing `compileall`.
- The accepted Web review was read-only. It performed no repository write, ref
  movement, system/MCP change, deployment, experiment, or E1 implementation.
- This linear closeout candidate changes only the active plan and factual
  `DEVLOG`/`PROJECT_STATE` records. It deliberately omits its own future commit
  SHA; that exact identity will be supplied externally after commit creation.
  No runtime, source, test, migration, dependency, network, deployment,
  experiment, model, Agent loop, delegation, V4, or production Coding Tools
  MCP change is included.

~~~text
change_origin: codex-bootstrap
closeout_scope: documentation-only
required_planning_base: 3a5cb39c2d7cd72272a10ce06079eb3d65146eb6
closeout_required_parent: 3e7c03438962ff6299b7a4f2f3d978619e0a74a8
branch: task/post-v3-execution-plane-plan
plan_scope: post-v3-execution-plane-e0-through-e5
implementation_authorized: staged-e1-through-e5-under-exact-review-gates
plan_review_status: accepted
accepted_plan_candidate: 3e7c03438962ff6299b7a4f2f3d978619e0a74a8
accepted_plan_sha256: 57d871b59e4de189587a457b062210d041402a315e0bdf9f184eb7dbf68ed969
plan_review_request: plan-review-post-v3-e0-fix1-3e7c03438962-1
plan_review_findings: P0=0; P1=0; P2=0
plan_review_permanent_ref_move_authorized: false
plan_review_e1_implementation_authorized: false
plan_review_canary_or_deployment_authorized: false
plan_review_experiment_authorized: false
plan_review_v4_authorized: false
prior_plan_review_request: plan-review-post-v3-e0-3fbf56ea3ad0-1
prior_plan_review_status: changes_requested
prior_plan_review_findings: P0=0; P1=1; P2=0
prior_plan_review_finding_id: modern-cache-hints-must-be-required
prior_finding_status: closed
implementation_present: false
implementation_review_status: not-started
closeout_review_status: pending-chatgpt-review
review_status: pending-chatgpt-review
merge_status: unmerged
permanent_ref_state_sha: 3a5cb39c2d7cd72272a10ce06079eb3d65146eb6
permanent_ref_operation_authorized: false
live_canary_deployment_authorized: false
experiment_eligible: false
deployed: false
runtime_impact: none; documentation-only closeout candidate
storage_impact: none; schema remains 6 and migrations 0001-0006 are immutable
dependency_impact: none
migration_impact: none
production_impact: none
known_environment_skip: one existing Windows directory-link privilege fixture
remaining_work: exact closeout review and a separately authorized permanent-ref operation
next_slice_after_closeout: e1-transport-free-tool-broker
next_action: verify, commit, and push the closeout candidate, then submit its external exact SHA for ChatGPT Web review; do not move refs or begin E1 before accepted closeout normalization
~~~

## 2026-08-11 E0-R authority rebaseline authorized; plan candidate pending review

- The prior E0 documentation closeout is exact
  `5c347341fdbfd70d731de1e1c2598368f38a16d3`. The separately authorized
  `permanent-ref-post-v3-e0-normalize-5c34734-1` operation completed, and a fresh
  remote query reconfirmed `main`, `stable`, `bootstrap/codex`, and
  `task/post-v3-execution-plane-plan` at that SHA. `experiment/v1` remains
  frozen.
- The user paused the local uncommitted E1 implementation for an authority-model
  difference review. It was never committed or pushed. Its finite execution
  core is retained locally as a read-only salvage source; its old authority
  semantics and outstanding audit findings are not an implementation candidate.
- ChatGPT Web's read-only architecture review concluded that an E0-R authority
  rebaseline must precede E1. The user then authorized E0-R documentation only.
- Created `task/post-v3-authority-rebaseline` in the separate clean worktree
  `C:\Users\28294\Documents\harness-gateway-e0r` directly from a fresh remote
  `bootstrap/codex` full-SHA query. The dirty E1 worktree was rechecked and not
  modified.
- Added proposed `ADR-0003: Single Policy Authority and Task Capability Leases`
  and the active E0-R plan. The candidate separates Agent intent,
  authentication identity, Harness runtime authority, tool requirements,
  Coding Tools enforcement, and operating-system possibility.
- The user is the authority source. Harness is the only component that may
  produce a positive runtime authorization. Each `TaskCapabilityLease` is an
  immutable grant/version in a stable family; finite append-only lifecycle
  transitions and one exact-head-CAS selector determine current effectiveness.
  OAuth scopes/task claims, caller/model text, catalog data, adapter output,
  backend permission mode, and OS privilege cannot mint or enlarge authority.
- Authority is a bounded tuple of exact capability/resource-digest grants at
  only the coarse task/target/whole-root granularity Coding Tools can enforce.
  The candidate freezes the complete head-successor matrix, trusted evidence
  receipts, authority-change denial audit, stable principal identity across key
  rotation, monotonic high-water-clamped authority time, and an acyclic digest
  order. Completed receipts remain immutable; later duplicate/conflict/replay
  observations are separate append-only facts. A never-issued family has zero
  head rows and uses only a nonpersisted expected-absence sentinel. Harness
  derives new-version `issued_at`/`not_before` from the exact effective time;
  nonempty and bounded-future-expiry validation precedes the total disjoint
  action classifier, while typed revoke writes no version. Receipts separately
  bind selected history and effective authority so expiry/revoke races remain
  canonical. Conflict/replay observations and their linked denial facts commit
  atomically after the failed authority transaction rolls back.
- Request, tool binding, lease grant, prepare/dispatch authorization, and
  operational admission use distinct evidence. Current authentication and exact
  negative confinement/ownership precede receipt or missing-grant disclosure.
  ChatGPT Web/Mobile alone sequences progress-before-escalation; Harness only
  evaluates the submitted operation.
- `DispatchClaim` is at-most-once worker fencing, while session ownership and
  lifetime use `SessionOwnerClaim` and `SessionRootFence`; none grants
  authority. A committed dispatch covers only its already-claimed call and
  terminal persistence. Deterministic containment is an exact-bound internal
  stop/narrow action, never a caller grant path. Its authority-loss trigger
  compares resulting effective grants with each active operation's exact
  requirements after any head change or trusted-time expiry, including a
  grant-removing mixed `replace`; restoring reissue cannot cancel a committed
  request. Future E4 task creation uses a
  one-use `ProjectTaskCreateGrant` bound to the canonical create request and
  grants no descendant/tool authority.
- The accepted E0 execution reliability design remains: finite invocation
  states, read-first idempotency, at-most-once dispatch, append-only audit,
  `outcome_unknown`, fencing, recovery, fixed adapter endpoint, wrapper
  allowlists, mutation fences, sessions, canary, and rollback.
- Exact CPython 3.11.15 baseline ran `335` tests in `42.199s`, returned
  `OK (skipped=1)`, and exited `0`. The skip is the existing Windows
  directory-link privilege fixture. Baseline `compileall -q src tests` exited
  `0`, with cache output redirected to ignored planning storage.
- Initial independent contract, security, and provenance audits returned
  `P0=0` with `P1/P2=7/3`, `8/4`, and `0/1`, respectively. The candidate was
  rewritten to close their authority, resource, receipt, lifecycle, disclosure,
  enforcement, task-bootstrap, and provenance findings. Main integration also
  removed two cyclic lease/receipt and authorization/transition digest graphs.
- Round-two provenance audit returned `P0=0, P1=0, P2=0`. Contract and security
  round two found no P0 but exposed monotonic-time, finite successor/CAS,
  operational-name, immutable replay-fact, HMAC observation, authority-change
  denial, containment, and create-request precision gaps. Those gaps were
  corrected before a required third independent audit round.
- Security and provenance round three returned `P0=0, P1=0, P2=0`. Contract
  round three found one classifier overlap over past `not_before` values and one
  selected-versus-effective late-revoke receipt ambiguity. Exact derived
  `not_before`, a total disjoint classifier, and separate selected/effective
  receipt fields closed those findings.
- The next frozen-snapshot contract and security audits returned
  `P0=0, P1=0, P2=0`. Provenance returned only `P0=0, P1=0, P2=1` because two
  prose sites used `observed-expired` instead of the frozen head-kind identifier
  `expired_observed`. Both sites now use the exact identifier.
- The first post-record commit-snapshot audits then returned provenance
  `P0=0, P1=0, P2=0`, contract `P0=0, P1=1, P2=3`, and security
  `P0=0, P1=1, P2=0`. They found that the printed classifier still admitted
  empty/already-expired active versions, `empty` was ambiguous as stored head
  versus sentinel, the ADR omitted `grant`/`reissue` from its receipt list,
  conflict/replay observation-denial atomicity was unspecified, and a grant-
  removing mixed `replace` bypassed containment. The candidate now closes all
  five: new active versions have one strict nonempty/time-valid domain,
  expected absence is not persisted, all seven user actions share one receipt
  contract, conflict/replay facts commit as one post-rollback pair, and
  containment is triggered by resulting authority coverage rather than action
  label. The final post-correction six-hash contract, security, and provenance
  audits are zero-finding; their reports remain in ignored planning storage so
  this tracked snapshot does not become self-referential.
- The verification transaction materialized independent baseline, modified,
  and rollback copies. Exact CPython 3.11.15 ran all `335` tests in each copy;
  each returned `OK (skipped=1)` and exit `0`, and each
  `compileall -q src tests` invocation exited `0`. The executable rollback
  returned `ROLLBACK_APPLIED`, restored all `77` accepted-base tracked paths
  byte-for-byte with zero missing or mismatched paths, removed both candidate-
  added documents, and left the separate modified artifact changed. Final
  artifacts record the exact commands, literal outputs, statuses, and hashes.
- E0-R changes documentation only. It adds no runtime source, test, migration,
  dependency, server, MCP/network behavior, deployment, experiment, model,
  Agent loop, delegation, production Coding Tools change, or permanent-ref
  movement.

~~~text
change_origin: codex-bootstrap
change_scope: documentation-only-authority-rebaseline
required_base: 5c347341fdbfd70d731de1e1c2598368f38a16d3
branch: task/post-v3-authority-rebaseline
authorization_scope: e0r-documentation-only
plan_review_status: pending-chatgpt-review
implementation_present: false
implementation_review_status: not-started
review_status: pending-chatgpt-review
merge_status: unmerged
permanent_ref_state_sha: 5c347341fdbfd70d731de1e1c2598368f38a16d3
permanent_ref_operation_authorized: false
e1_status: paused-pending-e0r-review
salvage_source: task/post-v3-tool-broker-read-only-local-wip
experiment_eligible: false
deployed: false
runtime_impact: none; documentation-only authority rebaseline candidate
storage_impact: none; accepted schema remains 6 and migrations 0001-0006 remain immutable
security_impact: one positive Harness authority; immutable grant/head evidence; monotonic authority time; atomic conflict/denial facts; result-based containment; no automatic escalation; enforcement-only Coding Tools
dependency_impact: none
migration_impact: none
production_impact: none
known_environment_skip: one existing Windows directory-link privilege fixture
remaining_work: one documentation-only commit, push only this task branch, and exact-SHA ChatGPT Web review
next_action: commit and push only this E0-R branch, then submit its exact SHA; do not modify the old E1 WIP or resume E1 before accepted E0-R closeout, separate permanent-ref normalization, and separate replacement-E1 authorization
~~~

## 2026-08-12 E0-R plan accepted; documentation closeout candidate

- ChatGPT Web independently reviewed the exact pushed commit
  `0d1aa2b6239485ccc28ffaaba344ee0a2cd9879f` under request
  `plan-review-e0r-0d1aa2b62394-1`. It verified the exact parent
  `5c347341fdbfd70d731de1e1c2598368f38a16d3`, tree
  `58b187143a45ccd32c64e42c714cc5050aee9665`, task ref, six-file allowlist,
  `git diff --check`, and zero runtime/test/migration/dependency/server diff.
  It accepted the authority model and returned `P0=0`, `P1=0`, and `P2=0`.
- The accepted response confirms the user as authority source, Harness as sole
  positive runtime Policy Authority, Coding Tools MCP as enforcement-only,
  immutable TaskCapabilityLease versions with append-only lifecycle/head CAS,
  separated request/tool-binding/authorization/admission identities,
  resumable `capability_required` blocks, post-dispatch historical immutability,
  and result-based containment. It accepts the KEEP/ADAPT/REMOVE/ADD salvage
  sequence, keeps the dirty E1 worktree read-only, and requires a clean
  replacement E1 branch after closeout and separately authorized normalization.
- The Web acceptance does not authorize permanent-ref movement, E1 recovery,
  E2+, deployment, experiment, V4, or Coding Tools MCP changes. The next gate is
  this documentation-only closeout and its exact-SHA closeout review.
- The closeout candidate records the accepted plan in the active plan and
  synchronizes the factual AGENTS, architecture, DEVLOG, and PROJECT_STATE
  status wording. It deliberately contains no runtime, test, migration,
  dependency, server, network, MCP, production, model, Agent-loop,
  delegation, deployment, experiment, or permanent-ref change. Its own future
  commit SHA is intentionally omitted until commit creation.

~~~text
change_origin: codex-bootstrap
closeout_scope: documentation-only
required_planning_base: 5c347341fdbfd70d731de1e1c2598368f38a16d3
closeout_required_parent: 0d1aa2b6239485ccc28ffaaba344ee0a2cd9879f
branch: task/post-v3-authority-rebaseline
plan_scope: e0r-single-policy-authority-documentation-only
authorization_scope: e0r-documentation-only
plan_review_status: accepted
accepted_plan_candidate: 0d1aa2b6239485ccc28ffaaba344ee0a2cd9879f
accepted_plan_sha256: 68cfeb7c7fef27c60a75df58d318503f976be0ff8b7a37496656a26f767aef6e
accepted_plan_git_blob: b3478a9f4ee160ab09b66ec9fd99758d10a87147
plan_review_request: plan-review-e0r-0d1aa2b62394-1
plan_review_findings: P0=0; P1=0; P2=0
plan_review_permanent_ref_move_authorized: false
plan_review_e1_implementation_authorized: false
plan_review_deployment_authorized: false
plan_review_experiment_authorized: false
plan_review_v4_authorized: false
implementation_present: false
implementation_review_status: not-started
closeout_review_status: pending-chatgpt-review
review_status: pending-chatgpt-review
merge_status: unmerged
permanent_ref_state_sha: 5c347341fdbfd70d731de1e1c2598368f38a16d3
permanent_ref_operation_authorized: false
e1_status: paused-pending-e0r-closeout-and-normalization
experiment_eligible: false
deployed: false
runtime_impact: none; documentation-only closeout candidate
storage_impact: none; accepted schema remains 6 and migrations 0001-0006 remain immutable
security_impact: freezes one positive Harness authority, immutable grant/head evidence, monotonic authority time, atomic conflict/denial facts, result-based containment, no automatic escalation, and enforcement-only Coding Tools
dependency_impact: none
migration_impact: none
production_impact: none
remaining_work: exact-SHA documentation closeout review, separately authorized permanent-ref normalization, and separate replacement-E1 authorization
next_action: verify, commit, and push this closeout candidate, then submit its exact SHA; do not move refs or resume E1
~~~

## 2026-08-12 replacement-E1 activating plan candidate

- The user authorized replacement-E1-only implementation preparation after the
  accepted E0-R single-policy-authority rebaseline. The old dirty
  `task/post-v3-tool-broker` tree remains read-only salvage.
- Created the clean `task/post-v3-tool-broker-authority` branch from the fresh
  remote `bootstrap/codex` SHA `b25cc7c476a76609b4051231a8da7a304d22c341`.
- Added the documentation-only activating plan
  `docs/exec-plans/active/post-v3-tool-broker-authority.md`. It freezes the
  closed capability/resource vocabulary, one offline read-only wrapper,
  immutable lease/head CAS lifecycle, trusted time, separate digest domains,
  seventeen schema-7 tables, bounded denial audit, claim recovery, readiness, and
  the full verification matrix. Web then returned `changes_requested` with
  P0=0, four P1 findings (resource preimages, independent evidence identity and
  nonce collision domains, containment request/attempt lifecycle, and exact DDL
  inventory) and one P2 finding (offline.echo minimum grant).
- Local CPython 3.11.15 baseline passed `335` tests with `OK (skipped=1)` and
  compileall exit `0`. `git diff --check` passed. No runtime, migration,
  dependency, server, MCP, deployment, experiment, permanent-ref, or
  production change was made.

~~~text
change_origin: codex-bootstrap
required_base: b25cc7c476a76609b4051231a8da7a304d22c341
branch: task/post-v3-tool-broker-authority
plan_scope: replacement-e1-activating-implementation-plan
implementation_authorized: replacement-e1-only-after-plan-acceptance
implementation_present: false
predecessor_plan_candidate: ca045b97202aea50acd60b33b0baa2f83195f047
predecessor_plan_review_request: plan-review-replacement-e1-ca045b97202a-1
predecessor_plan_review_status: changes_requested
predecessor_plan_review_findings: P0=0; P1=4; P2=1
plan_review_status: correction-pending-chatgpt-review
implementation_review_status: not-started
merge_status: unmerged
permanent_ref_state_sha: b25cc7c476a76609b4051231a8da7a304d22c341
experiment_eligible: false
deployed: false
runtime_impact: none; documentation-only activating plan candidate
storage_impact: none; accepted schema remains 6 and migrations 0001-0006 remain immutable
dependency_impact: none
production_impact: none
remaining_work: exact-SHA plan review, then replacement-E1 implementation
next_action: commit/push one linear documentation-only correction and resubmit exact SHA; do not create migration 7 before plan acceptance
~~~


## 2026-08-12 replacement-E1 plan rereview and second correction

- The first correction `e5153e5bc0abe64595306634b90d1381efceafd9` was pushed to
  `task/post-v3-tool-broker-authority` and submitted as
  `plan-review-replacement-e1-fix1-e5153e5bc0ab-1` in the fixed ChatGPT Web
  control conversation.
- Web rereview status was `changes_requested`: P0=0, P1=6, P2=1. The six P1
  findings were: initial-issue FK/transaction ordering; successful lifecycle
  event versus denial-only audit linkage; incomplete receipt/authorization
  restart evidence and nullability; incomplete PrincipalBindingObservation
  snapshot/provider/equality/event surface; containment-attempt/request binding
  parity; and the missing focused-test files in the implementation allowlist.
  P2 required one precise trusted-clock/high-water algorithm for terminal and
  claim-expiry recovery.
- The second linear documentation correction now freezes: a preallocated,
  no-placeholder initial-issue order with explicit `FKD` edges; one shared
  `authority.lifecycle_transitioned` Harness event for successful receipt/expiry
  facts; typed E0-R receipt, authorization, admission, principal-binding,
  evidence-comparison, and denial matrices; request-sequence containment with
  single attempt-ordinal/request digest parity; literal trigger names and
  index mappings; the three focused test files; one `BEGIN IMMEDIATE` clock/
  high-water/CAS algorithm for terminal/recovery; an independent
  selected-head-expiry proof digest (no self-reference); an explicit trigger
  attachment/child-before-parent map; and a closed evidence original-record
  kind/domain/XOR matrix.
- This correction remains documentation-only. The accepted schema is still 6;
  no E1 test files were added or modified; migration 7, runtime, dependencies,
  refs, deployment, experiment, E2+, and V4 have not started or moved. The
  baseline suite remains the only executed test surface, and the old dirty E1
  WIP remains untouched.

~~~text
change_origin: codex-bootstrap
required_base: b25cc7c476a76609b4051231a8da7a304d22c341
branch: task/post-v3-tool-broker-authority
plan_scope: replacement-e1-activating-implementation-plan
implementation_authorized: replacement-e1-only-after-plan-acceptance
implementation_present: false
predecessor_plan_candidate: e5153e5bc0abe64595306634b90d1381efceafd9
predecessor_plan_review_request: plan-review-replacement-e1-fix1-e5153e5bc0ab-1
predecessor_plan_review_status: changes_requested
predecessor_plan_review_findings: P0=0; P1=6; P2=1
plan_review_status: second-correction-pending-chatgpt-review
implementation_review_status: not-started
merge_status: unmerged
permanent_ref_state_sha: b25cc7c476a76609b4051231a8da7a304d22c341
experiment_eligible: false
deployed: false
runtime_impact: none; documentation-only activating plan candidate
storage_impact: none; accepted schema remains 6 and migrations 0001-0006 remain immutable
dependency_impact: none
production_impact: none
remaining_work: validate, commit/push, and submit the second correction for third exact-SHA Web plan review
next_action: do not create migration 7 or runtime code before plan acceptance
~~~

## 2026-08-13 replacement-E1 fix2 review and third correction

- The second documentation-only correction
  `8ecb25dd7317636dcae6007cc9126ba6e9495761` was submitted under
  `plan-review-replacement-e1-fix2-8ecb25dd7317-1`. ChatGPT Web returned
  `changes_requested`, P0=0, P1=2, P2=2.
- P1 required a complete local canonical digest registry plus exact payload
  members for all six reserved Harness events, and removal of raw
  `operation_task_id` from the E0-R digest-only `authority_block_audits` row.
  P2 required the exact DispatchClaim claimed/expiry equation and removal of the
  unsupported claim that a lease-version row stores task version.
- The third linear correction addresses those findings by freezing exact domain,
  schema, member, null, parsed-JSON, included/excluded, linked-child, and DAG
  rules for every schema-7 authority/Tool/containment semantic digest; freezing
  exact canonical payloads for the six reserved events; linking denial rows to a
  unique Harness event while checking event sequence and canonical task digest;
  setting `claimed_at` equal to dispatch authorization effective time and expiry
  to exactly 660 seconds later without another clock; and correcting the lease
  prose.
- The correction remains documentation-only. Accepted schema remains 6 and
  migrations 0001-0006 remain immutable. No migration 7, runtime, tests,
  dependency, server, MCP, permanent-ref, deployment, experiment, E2+, or V4
  behavior has been added or moved.

~~~text
change_origin: codex-bootstrap
required_base: b25cc7c476a76609b4051231a8da7a304d22c341
branch: task/post-v3-tool-broker-authority
plan_scope: replacement-e1-activating-implementation-plan
implementation_authorized: replacement-e1-only-after-plan-acceptance
implementation_present: false
predecessor_plan_candidate: 8ecb25dd7317636dcae6007cc9126ba6e9495761
predecessor_plan_parent: e5153e5bc0abe64595306634b90d1381efceafd9
predecessor_plan_review_request: plan-review-replacement-e1-fix2-8ecb25dd7317-1
predecessor_plan_review_status: changes_requested
predecessor_plan_review_findings: P0=0; P1=2; P2=2
plan_review_status: third-correction-pending-chatgpt-review
review_status: pending-chatgpt-review
implementation_review_status: not-started
merge_status: unmerged
permanent_ref_state_sha: b25cc7c476a76609b4051231a8da7a304d22c341
experiment_eligible: false
deployed: false
runtime_impact: none; documentation-only activating plan candidate
storage_impact: none; accepted schema remains 6 and migrations 0001-0006 remain immutable
dependency_impact: none
production_impact: none
remaining_work: validate, commit/push, and submit the third correction for the next exact-SHA Web plan review
next_action: do not create migration 7 or runtime code before exact plan acceptance
~~~

## 2026-08-13 replacement-E1 fix3 review and fourth correction

- The third documentation-only correction
  `2d920e57adb32eaab941b2d60ffb80b1d8770841` was submitted under
  `plan-review-replacement-e1-fix3-2d920e57adb3-2`. ChatGPT Web verified the
  exact commit object, parent, tree, and five-file allowlist, then returned
  `changes_requested`, P0=0, P1=1, P2=1.
- P1 required one coherent `authority_block_audits` full/delta/saturation chain
  identity. P2 identified that the handoff reported Windows working-tree bytes
  instead of the committed Git-blob plan bytes.
- The fourth linear documentation correction makes `occurrence_count` row-local,
  keeps the aggregation key/reason/typed commitments stable across delta and the
  one terminal saturation marker, and returns generic `authority_unavailable`
  without missing-grant disclosure for saturation. It also restores retained E0
  Tool-event parent chaining and freezes the complete local E1 Tool payload with
  explicit E0 replacements and closed nullability.
- The correction changes no runtime, migration, test, dependency, MCP, server,
  production configuration, permanent ref, experiment ref, deployment, E2+, or
  V4 behavior. The next handoff will report the committed Git-blob hash and byte
  count after creating one linear child of `2d920e57adb32eaab941b2d60ffb80b1d8770841`.

~~~text
change_origin: codex-bootstrap
required_base: b25cc7c476a76609b4051231a8da7a304d22c341
branch: task/post-v3-tool-broker-authority
plan_scope: replacement-e1-activating-implementation-plan
implementation_authorized: replacement-e1-only-after-plan-acceptance
implementation_present: false
predecessor_plan_candidate: 2d920e57adb32eaab941b2d60ffb80b1d8770841
predecessor_plan_parent: 8ecb25dd7317636dcae6007cc9126ba6e9495761
predecessor_plan_review_request: plan-review-replacement-e1-fix3-2d920e57adb3-2
predecessor_plan_review_status: changes_requested
predecessor_plan_review_findings: P0=0; P1=1; P2=1
plan_review_status: fourth-correction-pending-chatgpt-review
review_status: pending-chatgpt-review
implementation_review_status: not-started
merge_status: unmerged
permanent_ref_state_sha: b25cc7c476a76609b4051231a8da7a304d22c341
experiment_eligible: false
deployed: false
runtime_impact: none; documentation-only activating plan candidate
storage_impact: none; accepted schema remains 6 and migrations 0001-0006 remain immutable
dependency_impact: none
production_impact: none
remaining_work: validate, commit/push, and submit the fourth correction for exact-SHA Web plan review using committed Git-blob identity
next_action: do not create migration 7 or runtime code before exact plan acceptance
~~~

## 2026-08-16 replacement-E1 Slice D sealed; E2 starting (authoritative)

- The user cancelled ChatGPT Web review as a development gate and directed the
  established plan to continue locally through E4 without intermediate Web or
  user approval gates. Historical Web-review entries above remain unchanged
  audit history but no longer describe the current gate.
- Slice A completed the closed model-free authority and Tool contracts,
  canonical digest families, finite state/outcome matrices, and exact schema-7
  event payload contracts.
- Slice B completed additive `0007_tool_invocations.sql`, schema-7 SQLite
  readiness, immutable authority/denial/admission/Tool facts, one-clock
  prepare/dispatch/terminal ownership, exact 660-second runtime DispatchClaims,
  claim-expiry recovery, and containment projections. Migrations 0001-0006
  remain byte-immutable.
- Slice C completed the transport-free Tool Broker and deterministic offline
  fixtures. The real `offline.echo` vertical path executes AuthorityService ->
  SQLite prepare/claim -> committed dispatching state -> one post-commit fake
  adapter call -> terminal facts. It verifies the exact 45-key Tool events and
  parent chain, never retries the adapter after dispatch, and does not persist
  raw arguments or results.
- Slice D completed the factual documents, deterministic concurrency/crash
  verification, schema-7 lifecycle/observation/block/containment semantic
  reopen checks, trusted authority repository boundary, and transaction
  artifacts. The E1 candidate remains local and is not pushed.
- The same linear local development now continues immediately through E2, E3,
  and E4. Push and VPS
  delivery occur only after verified E4 completion. E5 and V4 remain inactive;
  no dependency, deployment, experiment, model/Agent loop, delegation,
  permanent-ref movement, or production-service change is included.

~~~text
change_origin: codex-bootstrap
required_base: b25cc7c476a76609b4051231a8da7a304d22c341
branch: task/post-v3-tool-broker-authority
implementation_scope: replacement-e1-only
implementation_authorized: replacement-e1-only
implementation_present: true
candidate_commit: pending-local-commit
slice_a_status: complete
slice_b_status: complete
slice_c_status: complete
slice_d_status: complete-local-verification
development_sequence: e1-slice-d -> e2 -> e3 -> e4
remote_push_status: not-started-until-e4-complete
intermediate_approval_gate: none
schema_status: local-candidate-schema-7; permanent-refs-schema-6
offline_vertical: real-offline.echo-authority-sqlite-broker-adapter-terminal
web_review_gate: cancelled-by-user
review_status: local-development-continuing-to-e4
implementation_review_status: local-e1-sealed-e2-starting
merge_status: unmerged
permanent_ref_state_sha: b25cc7c476a76609b4051231a8da7a304d22c341
experiment_eligible: false
deployed: false
dependency_impact: none
production_impact: none
e2_status: authorized-next-not-started
e3_status: authorized-after-e2-not-started
e4_status: authorized-after-e3-not-started
e5_v4_status: inactive
remaining_work: implement and verify E2, E3, and E4 locally, then push and perform VPS delivery once
next_action: begin E2 fixed Coding Tools MCP VPS adapter; keep all remote refs unchanged until E4
~~~

## 2026-08-16 E2 fixed Coding Tools MCP VPS adapter sealed locally

- Added the exact `mcp==2.0.0` direct pin, four supported-target
  hash-complete locks, and bounded dependency/license/artifact/import/offline-
  install/vulnerability evidence. A CPython 3.11 Windows offline environment
  imports the locked SDK closure successfully; native Linux import remains a
  release-host verification item.
- Implemented the fixed `https://mcp.oceanode.space/mcp` client boundary with
  explicit legacy/modern profiles, POST-only zero retry, no redirect/proxy/
  fallback/reconnect/continuation, validated-IP connection with original Host
  and TLS SNI, peer-IP checking, bounded raw JSON/SSE, and memory-only bearer
  injection.
- Added strict raw catalog parsing, complete pagination, canonical catalog and
  local policy digests, fail-closed packaged catalog lock, modern TTL/cacheScope
  handling, and schema-2 Coding Tools bindings. The fixed control-plane
  connection does not add workload-network authority.
- Added `CodingToolsDispatchPlan` so prepare and dispatch use one exact
  catalog-tool/binding/projected-argument proof. Projection fields, unprojected
  required fields, input schema, actual argument types, durable binding, and
  live catalog are rechecked before the single upstream call.
- Added normalized complete results, complete nonexecution protocol errors,
  bounded unknown outcomes, exact wire correlation validation, and durable
  HTTP/JSON-RPC/session facts. `input_required` never triggers continuation.
- Removed an unused second catalog observer implementation so tests and runtime
  exercise the same active-session traversal.
- Added deterministic legacy and modern adapter tests for every frozen content
  variant, all structured JSON classes, output-schema pass/fail, malformed and
  oversize results, timeout/cancel/session loss/redirect/5xx/ID mismatch,
  forged/stale correlation, Decimal preservation, and zero retry.
- Added a real scripted `CodingToolsMCPClient -> POST backend -> Catalog ->
  Binding -> Broker -> SQLite` vertical. It proves one `tools/call`, duplicate
  zero replay, restart receipt recovery, and absence of raw argument/result
  sentinels from SQLite.
- Added final credential-generation coverage: every POST reads the current
  bearer again, and the concrete validated-IP backend creates a fresh bounded
  client/transport rather than reusing a prior connection pool.
- Verification passed: focused E2 suite 130/130; complete suite 549 tests with
  one existing Windows directory-link privilege skip; compileall; diff check;
  close/reopen schema 7 with WAL and empty FK check; and wheel package-data
  inspection. The wheel SHA-256 for this working-tree build was
  `b161f182bb5fbde7b43fe13917d6978a0d64e2dd71e7f60bd2b7284fbaca1c06`.
- The packaged catalog lock remains `unobserved_fail_closed`; no real VPS tool
  call or deployment occurred. E3 begins after one local E2 commit. No remote
  ref moves before verified E4 completion.

## 2026-08-16 E3 and E4 execution plane sealed locally

- Implemented the inbound modern MCP Gateway with fixed RFC 7662 mTLS
  introspection, strict request bounds, fresh opaque-token verification, exact
  project/task/scope confinement, deterministic step-up challenges, and the
  frozen fifteen-tool read-only E3 registry.
- Added schema-8 atomic Gateway local-operation authorization facts. Task/event
  reads now commit their exact TaskCapabilityLease decision and monotonic
  authority-time high-water edge before returning data, so clock rollback
  cannot revive expired read authority.
- Added `harness_task_create` and `harness_task_transition` with one-use signed
  `ProjectTaskCreateGrant`, TaskCapabilityLease-authorized transitions,
  durable task/event-linked receipts, bounded denials, response-loss recovery,
  restart replay, and principal-HMAC key-rotation replay.
- Added immutable `0008_tool_mutation_authorization.sql`: seven tables,
  thirteen named indexes, and twenty-nine named triggers. Migrations 0001-0007
  remain unchanged.
- Activated only `coding_apply_patch` as the mutating alpha, behind explicit
  default-off switches in the wrapper registry, server composition,
  Gateway/Broker factory, Tool Broker, binding provider, and adapter. The real
  scripted Gateway -> Broker -> CodingToolsAdapter -> catalog -> SQLite
  vertical covers both success and ambiguous post-dispatch failure.
- Ambiguous apply-patch outcomes atomically create one durable mutation fence,
  never replay the adapter, and retain the original `outcome_unknown` after a
  separately signed human reconciliation. Reconciliation uses the authority
  high-water chain and an independent signature domain.
- Independent audit exposed and closed three P1 reopen gaps: fence
  reconstruction now checks the complete invocation binding/task version;
  reconciliation reconstruction recomputes the evidence ID from provider/fence/
  nonce/window; and readiness rejects provider/key/nonce replay across grant,
  revocation, and reconciliation evidence domains. Added duplicate-zero-clock,
  expiry, within/beyond-skew, insert rollback, signature-domain, all three
  cross-domain nonce pairings, and coherent-tamper regressions.
- Schema-8 readiness now rejects unexpected objects in its owned namespaces.
  Historical schema-7 inventory tests explicitly subtract the schema-8 names
  that share `idx_tool_*` and `trg_tool_*` prefixes, preserving the 41/71
  schema-7 invariants.
- Verification passed: focused E3/E4/Gateway 111/111; complete CPython 3.11.15
  suite 669 executed, 668 passed, one existing Windows directory-link
  privilege skip; compileall, diff check, strict UTF-8 over all 138
  version-controlled files, fresh/reopen schema 8, WAL, empty FK check, and
  `git fsck --full` all passed.
- Built working-tree wheel
  `harness_gateway-0.1.0-py3-none-any.whl`, SHA-256
  `a53a3d7107a93754bc6f515011b17da33955c17b4a724f52ab5c9d4da0aa584b`.
  Its 55 entries include all ingress modules, migration 0008, and both Coding
  Tools policy/catalog JSON files.
- No production Coding Tools call, deployment, experiment, permanent-ref move,
  E5, V4, delegation, model loop, `exec_command`, or session wrapper was added
  or activated. The packaged catalog lock remains `unobserved_fail_closed`.

~~~text
change_origin: codex-bootstrap
branch: task/post-v3-tool-broker-authority
implementation_scope: replacement-e1-through-e4-continuous-local-build
implementation_present: true
candidate_commit: pending-final-e3-e4-commit
e1_commit: 053f93d3b340c382e3830d99b22f4210dbd33538
e2_commit: 1dcd3b1a83eeb81c490460eca9cf05de9409d79e
e3_status: complete-local-verification
e4_status: complete-local-verification
schema_status: local-candidate-schema-8
focused_tests: 111 passed
complete_tests: 669 executed; 668 passed; 1 existing Windows privilege skip
remote_push_status: pending-final-commit
review_status: local-e1-through-e4-seal-complete
implementation_review_status: local-verification-complete
merge_status: unmerged
permanent_ref_state_sha: b25cc7c476a76609b4051231a8da7a304d22c341
experiment_eligible: false
deployed: false
remaining_work: final diff review, one scoped commit, and task-branch-only push
next_action: commit and push only task/post-v3-tool-broker-authority
~~~

## 2026-08-17 E3 read-only result projection bugfix

- Traced the successful Coding Tools return path through
  `CodingToolsAdapter`, `ProjectingToolAdapter`, `ToolBroker`,
  `GatewayService`, and `GatewayMCPFacade`. Durable terminal success and the
  ephemeral normalized `ToolResult` were intact.
- Fixed the single loss point in `GatewayResultProjector`: the already
  sanitized structured value is now placed in the Gateway schema-1 `data`
  field instead of being discarded as `null`. Raw upstream payloads still do
  not cross the reviewed projector.
- Updated only E3 read-only Coding Tools wrapper output schemas to admit the
  projected JSON value. The two closed summary wrappers retain their exact
  object schemas, and the E4 `coding_apply_patch` schema remains `data:null`.
- Added an MCP-facade regression for the real `coding_git_status` shape. It
  proves `branch`, `head`, `clean`, `ahead`, `behind`, and empty `entries`
  survive through final `structuredContent`, while auth, session, cwd, and
  upstream metadata fields remain absent.
- Verification passed: the new regression 1/1; focused Gateway/projection/
  wrapper/service/E3 integration matrix 39/39; complete suite 671/671 with the
  one existing Windows directory-link privilege skip; compileall and
  `git diff --check` passed.
- No authority, Broker, catalog lock, normalization, audit, bounded-result,
  migration, OAuth, Coding Tools MCP, E4/V4, deployment, or session behavior
  changed. The running Gateway must be restarted after this commit is rolled
  out; ChatGPT then needs only a connector refresh or reconnect.

~~~text
branch: task/post-v3-tool-broker-authority
implementation_scope: e3-read-only-result-projection-bugfix
candidate_commit: pending-scoped-commit
root_cause: sanitized structured result was appended to content but Gateway schema-1 data was hard-coded null
affected_wrappers: all E3 Coding Tools read-only wrappers sharing GatewayResultProjector
e4_v4_impact: none
focused_tests: 39 passed
complete_tests: 671 passed; 1 existing Windows privilege skip
compileall: passed
deployment_status: source-fix-not-yet-rolled-out; Gateway restart required after rollout
experiment_eligible: false
~~~

## 2026-08-17 E4 session-tool completion candidate

- Started clean branch `task/post-v3-e4-session-tools` from the user-accepted
  E3 exact commit `7aaea14fae40cd5e3287f07dc89e768896a3c91c` after fresh remote verification.
- Expanded the closed E4 registry from `coding_apply_patch` alone to include
  `coding_exec_command`, `coding_read_output`, and `coding_kill_session`, with
  exact mutate/session scopes, effects, local fields, catalog projections, and
  output schemas. E3's fifteen read-only wrappers remain unchanged.
- Reused the existing authority, Broker, real-catalog gate,
  `CodingToolsAdapter`, result normalizer, safe projector, schema validation,
  bounded-result policy, durable invocation receipts, and audit path. No shell,
  PTY, Git, session, or sandbox execution was reimplemented.
- Added the single-worker raw-session custody registry and opaque Gateway UUID
  projection. Raw upstream process IDs are replaced in both content and
  structured data before the public result and never enter SQLite.
- Added immutable schema-9 migration `0009_execution_sessions.sql`, durable
  session identity/digest/state, append-only lifecycle/access events, active and
  unknown mutation fences, child-claim serialization, authorization/owner/task
  validation, terminal/repeated-call behavior, and fail-closed restart loss.
- Added a real scripted Gateway -> Broker -> `CodingToolsAdapter` -> catalog ->
  SQLite exec/read/kill integration, restart-loss recovery, raw-ID absence,
  runtime cross-task isolation, wrapper/MCP descriptor coverage, and an MCP
  `structuredContent` regression for the public opaque handle.
- Baseline before the E4 changes passed 671 tests with the one existing Windows
  directory-link privilege skip. Focused E3/E4 tests, complete-suite reruns,
  compileall, and `git diff --check` pass; exact final counts are recorded in
  the task-branch handoff.
- The real owner-controlled Coding Tools catalog lock is
  `219c3546786964bdd68c1930fa9e0e2640c760e4303d314639350aa9889450cd`.
  Coding Tools MCP itself, OAuth design, permanent refs, E5/V4, deployment
  architecture, models, Agent loops, and delegation were not changed.

~~~text
change_origin: codex-bootstrap
branch: task/post-v3-e4-session-tools
base_commit: 7aaea14fae40cd5e3287f07dc89e768896a3c91c
scope: e4-session-tools-only
database_schema_version: 9
implementation_review_status: pending-chatgpt-review
review_status: pending-chatgpt-review
experiment_eligible: false
v4_enabled: false
~~~

## 2026-08-21 final bootstrap candidate integration

- Created `task/final-bootstrap-completion` from exact E4 commit
  `5f14ebc590efaf64189c25de2b4238902be5be48`.  The branch includes the
  exact-origin CORS source correction from `de749755d06f67cee14333462eed37e6d862632e`
  (integrated as `7b23a7d`) while retaining the documented fixed-domain
  browser behavior from `6fa5198aebda75ec07027a376b0946db4e7d0369`.
- Rebound the closed Harness-facing wrapper projections to the observed Coding
  Tools MCP 0.2.2 contract: path/glob file and search inputs, staged/unstaged
  Git diff inputs, ref/max_count and rev Git fields, bounded image input, and
  the opaque session-output reference translation.  The reviewed policy digest
  is `e90990495c17e7a460b42b03285baef6e1e5651181b5d44477df30a5d0cbf717`;
  the retained observed runtime catalog lock remains
  `219c3546786964bdd68c1930fa9e0e2640c760e4303d314639350aa9889450cd`.
- Added durable downstream OAuth client registration facts in an additive
  SQLite registry table.  Core gateway storage remains schema 9 and migration
  `0009_execution_sessions.sql` remains immutable.  Registration persists only
  fixed public client metadata; bearer material, authorization codes, refresh
  values, PKCE material, and secrets remain process-local.
- Enabled public metadata/challenges only for the E4 runtime scopes
  `coding.mutate`, `coding.read`, `coding.session`, and `harness.read`; the
  E4 registry still contains its closed 21-wrapper surface.
- Built an independent Coding Tools source candidate
  `task/harness-backend-mode` at `4fa87ec39a39363d6c638ce0e25978ed55eeffb6`.
  It adds opt-in Harness Backend Mode without changing its default standalone
  behavior or the deployed Coding Tools MCP process.  Its local branch is
  retained separately while final publication is verified.
- Final local verification at this integration point: focused Gateway/OAuth/
  wrapper/catalog matrices passed; complete deterministic suite passed
  `686` tests with one existing Windows directory-link privilege skip;
  `compileall`, `git diff --check`, and repository fsck passed.
- The thin VPS Candidate B remains isolated from stable A: it uses a copied
  candidate SQLite database, the preserved observed catalog lock, and a
  source overlay rooted in the exact E4 materialized source.  Canary health,
  fixed-origin CORS/discovery, invalid-bearer MCP, durable DCR restart, and
  failure isolation against stable A were exercised before fixed-domain
  promotion.  Public authenticated MCP verification is recorded only after
  the separate candidate promotion step.

~~~text
change_origin: codex-bootstrap
branch: task/final-bootstrap-completion
base_commit: 5f14ebc590efaf64189c25de2b4238902be5be48
implementation_scope: final-bootstrap-e4-cors-contract-oauth-candidate
database_schema_version: 9
catalog_policy_sha256: e90990495c17e7a460b42b03285baef6e1e5651181b5d44477df30a5d0cbf717
catalog_lock_sha256: 219c3546786964bdd68c1930fa9e0e2640c760e4303d314639350aa9889450cd
review_status: local-development-continuing-to-e4
implementation_review_status: local-development-continuing-to-e4
permanent_refs_moved: false
experiment_eligible: false
v4_enabled: false
~~~

## 2026-08-21 Candidate B temporary real-DCR capture checkpoint

- Kept the compatibility investigation strictly at the rejected downstream
  `POST /oauth/register` boundary.  No OAuth validation rule, redirect-host
  policy, durable-registration behavior, token flow, authority model, E4
  surface, catalog, Coding Tools MCP, or release architecture changed.
- Added a pure, bounded source formatter for an allowlisted rejection shape:
  top-level field names; relevant JSON types; redirect count plus
  scheme/hostname only; grant/response/auth-method literals; client-name UTF-8
  byte length; and a fixed executed-branch reason ID.  It never formats a raw
  body, URI path/query, client identifier, client-name content, headers,
  tokens, codes, PKCE material, secrets, or unknown-field values.
- Candidate B needs a deployment-only hook because the retained
  `OAuthBroker.register()` parser and its actual throw sites are in the
  preserved runtime glue, not in the source registry module.  The hook maps
  only the retained exception traceback's reviewed parser site to a fixed
  reason identifier; it does not reimplement or alter parser admission.
- The isolated public Candidate B was restarted against its existing
  schema-9 SQLite database.  Observed loopback health is `status=ok`,
  `authority_ready=true`, `enable_e4=true`, and the retained real catalog-lock
  digest.  Overlay import, fixed-origin CORS/discovery, and SQLite integrity
  checks passed without issuing a DCR request.
- No real ChatGPT DCR metadata has been captured and no compatibility rule has
  been changed.  The temporary hook is to be removed immediately after the
  first real rejection identifies the narrow regression fixture and fix.

~~~text
branch: task/final-bootstrap-completion
base_commit: 5f14ebc590efaf64189c25de2b4238902be5be48
scope: candidate-b-real-dcr-capture-diagnostic-only
validation_semantics_changed: false
real_dcr_capture: pending
candidate_b_status: loopback-healthy-awaiting-real-dcr
coding_tools_mcp_modified: false
permanent_refs_moved: false
experiment_eligible: false
~~~

## 2026-08-21 Candidate B real-DCR compatibility fix

- One real ChatGPT DCR rejection reached the temporary bounded diagnostic.  Its
  safe shape had the closed authorization-code/refresh-token, code-response,
  `none` token-auth profile, one HTTPS `chatgpt.com` redirect, and a nonempty
  seven-byte client-name value.  The executed reason was
  `durable_registration_profile_rejected`.
- Root cause: the durable fixed-client registry incorrectly treated
  `client_name` display metadata as immutable profile metadata.  The retained
  public parser already accepts a bounded nonempty client name, and that value
  has no effect on redirect admission, grants, response type, or token client
  authentication.
- The narrow correction preserves all authorization-profile comparisons and
  exact redirect-union bounds, while allowing a legal later registration to
  refresh and persist only the fixed client's bounded display name.  The
  stored creation timestamp and all security-relevant profile fields remain
  unchanged.
- Replaced the temporary diagnostic source/test with a deterministic
  seven-byte non-secret placeholder fixture.  It exercises the captured safe
  shape, returned metadata, restart persistence, exact registered redirect
  admission, unregistered redirect rejection, and malformed redirect
  rejection without retaining the real display label.

~~~text
branch: task/final-bootstrap-completion
scope: candidate-b-real-dcr-client-name-compatibility-only
root_cause: durable registry treated legal client_name display metadata as immutable
temporary_diagnostic: removed-from-final-source-and-runtime
validation_semantics_changed: client_name is refreshable display metadata only
real_dcr_capture: complete-safe-shape-only
coding_tools_mcp_modified: false
permanent_refs_moved: false
experiment_eligible: false
~~~

## 2026-08-21 Catalog-lock regeneration support

- Added a pure owner-operated conversion from a canonical `initialize` result
  plus ordered canonical `tools/list` result pages to a complete observed
  catalog lock.  The utility performs no network calls and accepts no bearer,
  header, cookie, request-ID, or session input.
- Moved the adapter's exact bounded connection-identity parser into the shared
  catalog boundary so the runtime and offline regeneration path parse the same
  legacy/modern server identity shape.
- Observed lock serialization now uses the exact complete catalog identity,
  including the current reviewed policy digest.  It reparses and verifies its
  own bytes before returning them; the packaged lock remains unobserved and
  fail-closed until an owner installs a separately verified observation.
- Added a no-overwrite command surface:
  `python -m harness_gateway.tools.catalog_lock_regeneration --capture CAPTURE.json --output LOCK.json`.
  It writes only a canonical lock file and reports digests/counts, never raw
  captured values.
- Baseline catalog/adapter matrix passed `46/46`; modified catalog/adapter/
  regeneration matrix passed `51/51`; `compileall` and `git diff --check`
  passed.  The complete deterministic suite passed `691/691` with one
  existing Windows directory-link privilege skip.  No policy, wrapper, OAuth,
  authority, schema, live Gateway, or Coding Tools MCP configuration changed.

~~~text
change_origin: codex-bootstrap
branch: task/catalog-lock-regeneration
base_commit: fcb164ef4b90ed1b9c884bed6046c9f5b65eaaf2
implementation_scope: offline-owner-observed-catalog-lock-regeneration-only
catalog_policy_sha256: e90990495c17e7a460b42b03285baef6e1e5651181b5d44477df30a5d0cbf717
runtime_wrapper_surface_changed: false
database_schema_changed: false
coding_tools_mcp_modified: false
deployment_changed: false
review_status: local-development-continuing-to-e4
implementation_review_status: local-development-continuing-to-e4
experiment_eligible: false
~~~

## 2026-08-22 Candidate-Final downstream OAuth route correction

- The direct first-hop probe correctly stopped redirect following and exposed a
  `404` from the old private request path `/authorize`.  The retained Gateway
  advertises and serves the canonical downstream authorization endpoint at
  `/oauth/authorize`.
- The restart verifier now sends only its bounded loopback request to
  `/oauth/authorize`.  Its regression pins the exact request path and keeps
  the first-hop `302`, 64 KiB body bound, and connection-close checks.
- This corrects only isolated verifier routing.  No public OAuth metadata,
  token behavior, redirect policy, authority, schema, catalog, Coding Tools
  MCP, public route, or V4 behavior changed.

~~~text
change_origin: codex-bootstrap
branch: task/final-bootstrap-completion
implementation_scope: candidate-final-dcr-downstream-authorize-route-verifier-correction-only
database_schema_changed: false
gateway_runtime_surface_changed: false
coding_tools_mcp_modified: false
deployment_changed: false
review_status: local-development-continuing-to-e4
implementation_review_status: local-development-continuing-to-e4
experiment_eligible: false
~~~

## 2026-08-22 Candidate-Final first-hop DCR response correction

- The Candidate-Final verifier's generic `urllib` helper follows a `302` by
  default.  A valid post-restart authorization therefore left the loopback
  Gateway before the verifier inspected its first-hop `Location`, causing the
  durable-DCR check to observe a later upstream response instead.
- The authorization probe now uses a direct bounded loopback HTTP connection
  for only `/authorize`, captures the first `302` response without following
  it, and retains the same 64 KiB response bound.  The expected first hop
  remains the exact fixed `mcp.oceanode.space/oauth/authorize` endpoint.
- Added focused coverage that asserts the direct loopback GET, first-hop `302`,
  bounded header projection, and connection closure.  No OAuth protocol,
  token, redirect-policy, authority, schema, catalog, Coding Tools MCP,
  public-route, or V4 behavior changed.

~~~text
change_origin: codex-bootstrap
branch: task/final-bootstrap-completion
implementation_scope: candidate-final-dcr-first-hop-response-verifier-correction-only
database_schema_changed: false
gateway_runtime_surface_changed: false
coding_tools_mcp_modified: false
deployment_changed: false
review_status: local-development-continuing-to-e4
implementation_review_status: local-development-continuing-to-e4
experiment_eligible: false
~~~

## 2026-08-22 Candidate-Final upstream-issuer continuation correction

- The preserved broker's fixed upstream issuer is
  `https://mcp.oceanode.space`; a successful downstream authorization therefore
  continues to its `/oauth/authorize` endpoint.  The restart verifier's first
  correction identified the necessary upstream-hop semantics but used the
  wrong fixed origin in its bounded prefix check.
- The verifier now accepts only
  `https://mcp.oceanode.space/oauth/authorize?` for the successful first hop.
  Its focused regression pins that exact literal rather than deriving its mock
  response from the production constant.  An unregistered downstream redirect
  remains required to return `400`.
- This changes only the isolated Candidate-Final verifier assertion; it does
  not alter OAuth parsing, token behavior, redirect policy, authority, schema,
  catalog, Coding Tools MCP, public routing, or V4 behavior.

~~~text
change_origin: codex-bootstrap
branch: task/final-bootstrap-completion
implementation_scope: candidate-final-dcr-upstream-issuer-verifier-correction-only
database_schema_changed: false
gateway_runtime_surface_changed: false
coding_tools_mcp_modified: false
deployment_changed: false
review_status: local-development-continuing-to-e4
implementation_review_status: local-development-continuing-to-e4
experiment_eligible: false
~~~

## 2026-08-22 Candidate-Final durable-DCR continuation correction

- The private Candidate-Final restart probe correctly registered its disposable
  downstream loopback redirect and correctly retained it in the schema-9
  durable registry.  The probe then compared the successful authorization
  response against the downstream callback, although a successful broker
  authorization must continue with a `302` to the fixed upstream ChatGPT
  authorization endpoint at `mcp.oceanode.space` before any later callback can
  occur.
- The probe now accepts only that bounded upstream authorization continuation
  after restart, while still requiring the non-registered redirect to receive
  `400`.  It does not print or persist a client identifier, code, token,
  redirect query, or upstream response body.
- Added a focused mocked regression that fixes both the downstream registration
  and expected upstream continuation shape.  This changes Candidate-Final
  deployment validation only; it changes no OAuth parser, policy, Gateway API,
  catalog, authority, schema, Coding Tools MCP service, public route, or V4
  behavior.

~~~text
change_origin: codex-bootstrap
branch: task/final-bootstrap-completion
implementation_scope: candidate-final-durable-dcr-restart-probe-correction-only
database_schema_changed: false
gateway_runtime_surface_changed: false
coding_tools_mcp_modified: false
deployment_changed: false
review_status: local-development-continuing-to-e4
implementation_review_status: local-development-continuing-to-e4
experiment_eligible: false
~~~

## 2026-08-22 handoff checkout confinement correction

- The isolated VPS executor can read the sealed bare repository but cannot
  write linked-worktree administrative state under that repository.  Its first
  linked `git worktree add` attempt left only an empty candidate directory and
  an exact unpushed branch; both were verified as orphaned and removed without
  changing a task, database, Candidate B, public route, or Coding Tools rescue
  service.
- The finite provisioner now creates the same clean branch/HEAD/`origin` task
  workspace with `git clone --no-checkout` followed by local branch checkout.
  This preserves the sealed physical Git-worktree checks while keeping mutable
  `.git` state under the task workspace and leaving the bare repository
  read-only during provision.

~~~text
change_origin: codex-bootstrap
branch: task/final-bootstrap-completion
implementation_scope: handoff-checkout-confinement-correction-only
linked_worktree_result: blocked-by-bare-admin-write-confinement
replacement: independent-clean-git-checkout-exact-branch-head-origin
task_created: false
database_changed: false
coding_tools_mcp_modified: false
deployment_changed: false
review_status: local-development-continuing-to-e4
implementation_review_status: local-development-continuing-to-e4
experiment_eligible: false
~~~

## 2026-08-22 sealed Candidate-Final deployment glue

- Added a separate Candidate-Final composition root.  It is a deployment
  template, not an ordinary Gateway module, and it starts no Coding Tools MCP
  service or permanent reference change.
- The candidate requires a final source-commit marker, one no-overwrite
  handoff binding, a regenerated observed catalog lock, and a preprovisioned
  Candidate-B SQLite backup.  Serving startup only verifies the active task
  and the exact eight runtime grants; it cannot create/transition a task or
  renew authority.
- Its adapter overwrites the inherited factory with the literal loopback
  Harness Backend Mode route and enables the existing E4 wrapper flags.  It
  keeps the public wrapper schema stable while allowing only the sealed
  zero-argument `git_status` to become backend `path="."`; it never changes a
  backend default CWD.
- The launcher obtains the two fixed retained deployment key files only by
  no-follow private-file descriptors, validates raw 32-byte material, and
  passes base64url values solely in the direct child environment.  It does not
  accept arbitrary key paths or serialize/log/copy key bytes.
- The bounded candidate controller stages one read-only SQLite backup from
  Candidate B, runs the one-shot handoff provisioner, verifies DCR persistence
  across a private restart, checks schema/FKs, tests a bad sealed configuration
  without altering Candidate B, and rolls back only to Candidate B.
- Local static checks passed: complete deterministic suite `691/691` with one
  existing Windows directory-link privilege skip; candidate `py_compile`;
  controller help/import; protected-key divergence rejection; handoff import
  path; source preflight `descriptors=21 wrappers=16`; diff check; and a
  separate-copy rollback with both copied databases unchanged.  No VPS
  candidate, task, worktree, public route, or Coding Tools MCP instance was
  changed by this source preparation.

~~~text
change_origin: codex-bootstrap
branch: task/final-bootstrap-completion
implementation_scope: sealed-candidate-final-deployment-glue-only
catalog_lock_sha256: 3cae38c561667c194f1be4575636e0463562b899277ecd1d286721c2dc15cab3
catalog_sha256: 82613e68636da2669b2fd4398440ce1a5c211282aec5696d80ae865661c285c8
catalog_policy_sha256: e90990495c17e7a460b42b03285baef6e1e5651181b5d44477df30a5d0cbf717
runtime_grants: 8
bootstrap_grants: 9
database_schema_changed: false
coding_tools_mcp_modified: false
deployment_changed: false
review_status: local-development-continuing-to-e4
implementation_review_status: local-development-continuing-to-e4
experiment_eligible: false
~~~

## 2026-08-22 sealed final handoff provisioner

- Added a deployment-only staged helper for one final ChatGPT Web handoff
  worktree.  It is not a Gateway runtime API and performs no MCP call,
  server/process configuration, default-CWD mutation, OAuth operation, or
  Coding Tools change.
- The closed sequence is: exact clean Git worktree -> one-use E4
  `ProjectTaskCreateGrant` -> nine-grant bootstrap lease -> durable
  `created -> active` task receipt -> evidence-backed restriction to the
  ordinary eight runtime grants -> no-overwrite canonical binding manifest.
- Authority evidence is supplied only as an opaque presentation to the
  existing trusted-provider interface.  The helper neither generates nor
  serializes evidence, credentials, signing keys, verification keys, or
  remote URLs.  Its state contains only task and digest facts.
- Added the required candidate-only one-shot runner.  A deployment-owned
  in-memory presenter supplies the three already-authorized presentations;
  each crosses the helper boundary through an anonymous POSIX fd and is never
  named, persisted, or included in result output.
- The candidate binding now verifies the physical worktree's exact clean Git
  branch and `HEAD`, rather than accepting a `.git` marker alone.  It derives
  only the manifest-bound project/task/workspace environment and rejects any
  inherited conflict.
- Focused synthetic E4 verification created a temporary bare repository and
  worktree, consumed one create grant, issued nine grants, activated the task,
  restricted to eight grants, and confirmed that `harness.task.write` was no
  longer effective.  The helper/binding/runner suite passed ten tests.  No VPS
  task, worktree, database,
  Gateway, or Coding Tools MCP instance was changed.

~~~text
change_origin: codex-bootstrap
branch: task/final-bootstrap-handoff-provisioner
base_commit: 51fbbaa3643a2e3b3fd1f940c114134419a9a270
implementation_scope: sealed-deployment-only-chatgpt-web-handoff-provisioner
runtime_grants: 8
bootstrap_grants: 9
project_task_create_grant: one-use-exact-request-bound
candidate_worktree_verification: exact-clean-branch-and-head
presentation_transport: anonymous-posix-fd-one-shot
database_schema_changed: false
gateway_runtime_surface_changed: false
coding_tools_mcp_modified: false
deployment_changed: false
review_status: local-development-continuing-to-e4
implementation_review_status: local-development-continuing-to-e4
experiment_eligible: false
~~~

## 2026-08-22 sealed handoff task-binding domain correction

- The final deployment runtime supplies `ProjectAuthorityBinding` for the one-use create grant and an `AuthorityBinding` from `IngressPrincipalBindingProvider` for the created task. Those two ingress HMAC values are intentionally domain-separated; the task digest also binds the exact task identifier.
- The provisioner now checks the shared project/stable-principal/key-id/target/root fields and exact task identity without falsely requiring the two domain-separated digest values to be equal. Its authority provider remains responsible for verifying the returned task binding and presentation.
- Focused regression coverage constructs the real ingress binding provider and confirms a legitimate domain-separated task binding is accepted. No task, database, candidate, public route, or Coding Tools MCP service changed.

~~~text
change_origin: codex-bootstrap
branch: task/final-bootstrap-completion
implementation_scope: sealed-handoff-task-binding-domain-correction-only
database_schema_changed: false
gateway_runtime_surface_changed: false
coding_tools_mcp_modified: false
deployment_changed: false
review_status: local-development-continuing-to-e4
implementation_review_status: local-development-continuing-to-e4
experiment_eligible: false
~~~

## 2026-08-22 Candidate-Final restricted temporary-directory correction

- The sealed launcher intentionally removes executor temporary-directory
  variables before the serving `exec`.  In the isolated Landlock runtime,
  SQLite schema readiness creates temporary virtual tables and cannot use the
  host fallback directory after that reduction.
- The launcher now unconditionally sets `SQLITE_TMPDIR` to the existing direct
  `candidate-final-<sha>/run` directory.  The path is resolved, must be a
  direct non-redirected child of the candidate root, and fails closed when the
  control plane did not create it.  A caller-provided `SQLITE_TMPDIR` conflicts
  with the sealed value; generic inherited temporary paths are not retained.
- This changes only Candidate-Final restricted child environments.  It adds no
  Gateway API, schema, authority, catalog, OAuth, Coding Tools MCP, public
  route, or deployment change.
- The same sealed SQLite override now covers the no-listener handoff runner,
  whose schema-9 integrity reads can require a temporary B-tree before the
  serving process is launched.  It uses the same direct candidate `run`
  directory and conflict rejection as the launcher.
- Candidate restart now waits for both its loopback Gateway port and its
  private mTLS introspection port to close.  This removes the observed orderly
  shutdown race where only the Gateway port had closed before a DCR persistence
  restart attempted to rebind the still-closing introspection listener.

~~~text
change_origin: codex-bootstrap
branch: task/final-bootstrap-completion
implementation_scope: sealed-candidate-final-private-tempdir-only
database_schema_changed: false
gateway_runtime_surface_changed: false
coding_tools_mcp_modified: false
deployment_changed: false
review_status: local-development-continuing-to-e4
implementation_review_status: local-development-continuing-to-e4
experiment_eligible: false
~~~
## 2026-08-22 Candidate-Final durable-DCR scope verifier correction

- The private restart verifier reached the retained downstream authorization
  route but requested only `coding.read`.  The retained E3 shell accepts its
  closed canonical scope tuple only when both `coding.read` and
  `harness.read` are present, so that bounded verifier request was rejected as
  `invalid_scope` before it could establish durable-registration continuity.
- The verifier now sends the canonical sorted scope string
  `coding.read harness.read`; its focused regression parses the direct
  first-hop request and pins that exact scope alongside the canonical route.
- This corrects only Candidate-Final verification input.  It changes no OAuth
  server semantics, redirect policy, token behavior, schema, catalog, Coding
  Tools MCP, public route, authority, or V4 behavior.

~~~text
change_origin: codex-bootstrap
branch: task/final-bootstrap-completion
implementation_scope: candidate-final-dcr-canonical-scope-verifier-correction-only
database_schema_changed: false
gateway_runtime_surface_changed: false
coding_tools_mcp_modified: false
deployment_changed: false
review_status: local-development-continuing-to-e4
implementation_review_status: local-development-continuing-to-e4
experiment_eligible: false
~~~
## 2026-08-22 Candidate-Final E4 DCR scope verifier correction

- The prior two-scope verifier correction reached the isolated Candidate-Final
  E4 composition but remained too narrow.  That composition replaces the
  retained E3 scope tuple with the exact four-scope E4 tuple, so its restart
  request still failed closed as `invalid_scope`.
- The bounded verifier now sends the canonical sorted E4 scope string
  `coding.mutate coding.read coding.session harness.read`.  Its regression
  pins the complete direct first-hop query without changing server-side OAuth
  behavior, metadata, token semantics, or redirect policy.
- This is a verifier-input-only correction.  No schema, catalog, Coding Tools
  MCP, public route, authority, or V4 behavior changed.

~~~text
change_origin: codex-bootstrap
branch: task/final-bootstrap-completion
implementation_scope: candidate-final-e4-dcr-canonical-scope-verifier-correction-only
database_schema_changed: false
gateway_runtime_surface_changed: false
coding_tools_mcp_modified: false
deployment_changed: false
review_status: local-development-continuing-to-e4
implementation_review_status: local-development-continuing-to-e4
experiment_eligible: false
~~~

## 2026-08-23 Candidate-Final temporary invalid-scope capture diagnostic

- The retained Gateway runtime is intentionally not edited.  Candidate-Final
  wraps only its `begin_authorization` and refresh-token `token` calls after
  the retained code has already selected `invalid_scope`.
- Each temporary record has exactly the fixed endpoint kind plus bounded scope
  names, their sorted unique set, and Candidate-Final's four supported scopes.
  JSON escaping, item/byte caps, and a one-line stderr record prevent unrelated
  OAuth fields from entering the deployment log.
- The wrapper re-raises the original `OAuthError`; diagnostic I/O cannot alter
  the failure status or cause a successful authorization.  No OAuth scope or
  refresh semantics have changed yet.
- The next action is one existing ChatGPT Web reconnect to capture the real
  no-secret scope shape.  The temporary diagnostic and its probe are removed
  when the resulting semantic fix and no-secret regression fixture land.

~~~text
change_origin: codex-bootstrap
branch: task/final-bootstrap-completion
implementation_scope: candidate-final-temporary-invalid-scope-capture-only
database_schema_changed: false
gateway_runtime_surface_changed: diagnostic-only
coding_tools_mcp_modified: false
deployment_changed: false
review_status: local-development-continuing-to-e4
implementation_review_status: local-development-continuing-to-e4
experiment_eligible: false
~~~

## 2026-08-23 Candidate-Final OAuth six-scope compatibility correction

- The one real reconnect captured the exact no-secret requested set:
  `coding.mutate coding.read coding.session harness.read
  harness.task.create harness.write`.  The final two names were already the
  exact security schemes on the frozen E4 local-write descriptors, while the
  Candidate-Final OAuth and protected-resource metadata announced only the
  first four.  Deleting and recreating the connector would re-read the same
  descriptors and repeat the mismatch.
- Candidate-Final now exposes the closed six-name union only in its isolated
  OAuth and public-ingress composition.  Explicit scope values are nonempty,
  unique, ASCII-space-separated members of that set and sort canonically;
  unknown or duplicate values remain `invalid_scope`.  Authorization without a
  scope retains the complete closed set.
- Refresh omission now reads the original durable refresh scope tuple.  The
  selected minimal policy remains exact-original-only: reordered equal values
  succeed, while any narrowing or added scope returns `invalid_grant`; refresh
  never expands a grant.  The temporary scope diagnostic and its logging path
  are removed.
- The private DCR-restart verifier's first loopback authorization read bound is
  20 seconds, so it can observe the retained 15-second upstream DCR bound
  without changing runtime OAuth, DCR, redirect, or PKCE behavior.
- The change neither modifies E4 descriptors, authority/grants, catalog lock,
  DCR storage, redirects, PKCE, schema, handoff, nor Coding Tools MCP.  The
  added deterministic no-credential regression covers the real six-scope
  shape, subsets, empty/duplicate/unknown rejection, exact token scopes, and
  refresh retention/non-expansion.

~~~text
change_origin: codex-bootstrap
branch: task/final-bootstrap-completion
implementation_scope: candidate-final-oauth-six-scope-and-refresh-semantics-only
database_schema_changed: false
gateway_runtime_surface_changed: candidate-final-oauth-only
coding_tools_mcp_modified: false
deployment_changed: false
review_status: local-development-continuing-to-e4
implementation_review_status: local-development-continuing-to-e4
experiment_eligible: false
~~~

## 2026-08-24 real ChatGPT line bring-up and tracked Candidate-Final normalization

- A fresh ChatGPT Developer Mode connection named `Harness Gateway LineTest`
  completed the actual OAuth/MCP path and returned `harness_health`. The same
  connection then invoked Harness `coding_git_status`, proving the complete
  `ChatGPT -> Harness -> Coding Tools MCP -> Git -> Harness -> ChatGPT` route.
  The connection survived Candidate-Final restart and worked again from a new
  ChatGPT conversation without reauthorization.
- The legacy `Harness Gateway new` connection remained 400-failing while the
  new connection was healthy. Bounded method/path-only observation showed the
  old binding entering `/oauth/token` directly. Before the fresh authorization,
  the Candidate-Final persistent token table had no matching token records;
  the new authorization populated restart-stable access/refresh families. This
  isolates the legacy failure to stale OAuth/account continuation state rather
  than Gateway permissions, Cloudflare routing, or Coding Tools MCP.
- During diagnosis the Candidate-Final `cors-discovery` verifier was corrected
  to distinguish authorization-server metadata (six business scopes plus
  `offline_access`) from protected-resource metadata (six business scopes).
  `offline_access` remains only a refreshability marker and is stripped before
  MCP ingress and task authority.
- Baseline normalization then began through the newly working Harness itself.
  Every tracked source write used Harness `coding_apply_patch`. The worktree
  now tracks Candidate-Final mTLS generation/rotation, durable digest-only
  downstream OAuth storage and direct upstream OAuth transport, CTM HTTP
  session ownership/cleanup, sealed authority renewal/reissue, matching
  launcher/control behavior, and refreshed regression fixtures.
- Verification passed: Harness `git diff --check`; Harness compileall for the
  Candidate-Final glue; OAuth regression 7/7; launcher/control regression 7/7;
  real temporary mTLS rotate/validate/health; and CTM ownership import/registry
  lifecycle. Read-only comparison against the deployed proven overlay found
  `launch_gateway.py` byte-identical and only comment/format differences in
  control/OAuth/CTM/mTLS/core composition after one selected-lease fail-closed
  check was synchronized.
- Full dependency-complete tests cannot yet run inside the Harness execution
  sandbox because its system Python lacks `anyio`, while Landlock correctly
  refuses the deployment venv outside the task workspace. The direct Coding
  Tools rescue path was therefore used only to execute those tests and compare
  deployment files; it did not write the normalization worktree.
- The normalization is intentionally uncommitted at this checkpoint. It did
  not deploy a new Candidate, move permanent refs, enable V4/delegation, or
  modify/restart production Coding Tools MCP.

~~~text
change_origin: chatgpt-web-through-harness
branch: task/chatgpt-self-iteration-handoff
implementation_scope: candidate-final-line-bringup-and-tracked-baseline-normalization
line_bringup_status: passed-real-chatgpt-e2e-restart-and-new-session
tracked_normalization_status: verified-uncommitted
coding_tools_mcp_modified: false
deployment_changed: false
permanent_refs_moved: false
v4_enabled: false
~~~

## 2026-08-24 ChatGPT self-iteration closure pre-commit gate

- Added the accepted self-iteration closure plan without introducing a second
  Git implementation or model loop. Tracked source edits continue to use
  Harness `coding_apply_patch`; the existing E4 `coding_exec_command` is the
  bounded Git metadata closure because ADR-0001 requires Git execution to stay
  in Coding Tools MCP.
- Added `research/self_iteration_test_runner.py`, a standard-library-only test
  entry that deterministically places the current worktree `src/` and repo root
  ahead of an interpreter-installed Harness package. This prevented the
  deployment venv from accidentally testing its older installed schema-8 code.
- The main suite discovered 691 tests. 652 executed and passed; 39 were
  explicit existing skips requiring exact CPython 3.11.15 for code graph,
  context, and impact fixture parity. The available isolated dependency-complete
  venv is CPython 3.12 and no 3.11.15 venv exists inside the Harness workspace.
- Candidate-Final OAuth regression passed 7/7 and launcher/control regression
  passed 7/7 against the normalized worktree.
- No production route, production Coding Tools MCP service, permanent ref, or
  V4/delegation behavior changed in this gate.

~~~text
change_origin: chatgpt-web-through-harness
branch: task/chatgpt-self-iteration-handoff
implementation_scope: self-iteration-closure-precommit-gate
main_suite_discovered: 691
main_suite_passed: 652
main_suite_environment_skipped: 39
candidate_regressions: 14/14-pass
coding_tools_mcp_modified: false
deployment_changed: false
v4_enabled: false
~~~

## 2026-08-24 successor Candidate release semantics

- Added explicit `promote-successor` and `rollback-successor` deployment-only
  controls while leaving the original Candidate-B bootstrap commands intact.
  A canonical `predecessor.json` binds the exact predecessor candidate/source/
  binding/task and its sealed worktree plus public health must verify before a
  successor can stop it. Failed promotion restores the predecessor before any
  Candidate-B disaster-recovery attempt.
- Updated the handoff provisioner for the closed-loop publication order. An
  already-published task ref is valid only when it equals the exact sealed full
  worktree commit; a different ref fails closed and no deployment helper moves
  that ref.
- Successor controller focused tests pass 9/9. The complete handoff-provisioner
  test directory passes 13/13. Candidate-Final compile and diff checks pass.
- No production route, Coding Tools MCP process, V4/delegation state, or public
  Candidate changed during this source-only increment.

~~~text
change_origin: chatgpt-web-through-harness
branch: task/chatgpt-self-iteration-handoff
implementation_scope: successor-candidate-release-and-published-ref-consumption
successor_controller_tests: 9/9-pass
handoff_provisioner_tests: 13/13-pass
deployment_changed: false
v4_enabled: false
~~~

- Successor database staging now copies the sealed predecessor Candidate-Final
  through SQLite's backup API; Candidate-B remains the bootstrap-only source.
  A real temporary schema-9 predecessor backup regression brings the focused
  Candidate controller suite to 10/10.

## 2026-08-24 project-bound OAuth generation bridge

- The real successor route reached public health successfully, but the saved
  ChatGPT LineTest OAuth family remained bound to the predecessor task and the
  connector returned account-connect 400. No programmatic connector reconnect
  action is exposed by plugin management.
- New downstream OAuth records now bind issuer/audience/client/project/subject,
  not the transient task ID. Legacy access remains inactive. Legacy refresh is
  accepted only for a bounded chain of fully verified predecessor bindings and
  rotates into the stable project binding without changing scopes.
- Introspection continues to project only the current Candidate task ID, so
  OAuth continuity does not mint or carry task authority; TaskCapability
  Authority remains the sole positive authorization source.
- The connector was unavailable during this fix, so the change used the
  ADR-0001 direct Coding Tools rescue path in an isolated checkout. The live
  Candidate worktree stayed sealed and unchanged.
- Regression: generation handoff 1/1, OAuth scope 7/7, successor/controller
  10/10.
- The bridge canary proved healthy with a 30-second `/healthz` read but could
  exceed the former 10-second verifier bound during first initialization. The
  controller now uses a dedicated 30-second Candidate health response bound;
  OAuth/DCR timeouts are unchanged. A focused controller test locks this
  release-time behavior.

## 2026-08-25 CTM workspace generation closure

- The first post-reconnect `coding_git_status` reached Coding Tools but returned
  predecessor HEAD `26fe4a9`, even though the final task metadata correctly
  named the `efe5993` workspace. A task-bound `pwd` proved the private HBM
  listener itself was still running with `--workspace ...26fe4a9`.
- The bounded runtime controller stopped old CTM PID `2259187` and started PID
  `2298514` on the same private `127.0.0.1:28668/mcp` endpoint with workspace
  `chatgpt-self-iteration-efe5993`. The same ChatGPT Harness connection then
  proved `pwd` and Git HEAD `efe59936f8396922f889d230ad089106f7c7d16d`;
  formal `coding_git_status` returned the expected branch with `clean=true`.
- Candidate control now makes private CTM HBM ownership a first-class
  generation resource. Promotion verifies predecessor CTM confinement and
  exact workspace, stops predecessor Gateway + CTM, starts/verifies successor
  CTM, then starts the successor public Gateway. Recovery reverses that order
  and restores predecessor CTM before predecessor Gateway.
- The controller verifies the sealed binding's backend endpoint/mode/workspace,
  exact reviewed backend source commit, clean backend source checkout,
  generation-specific 0700 runtime root, trusted mode, non-root execution,
  Landlock, and secret-env filtering. It never uses mutable default cwd.
- Focused regressions pass: controller 12/12, generation OAuth 1/1, OAuth scope
  7/7. `compileall` and `git diff --check` pass. Production standalone Coding
  Tools MCP was not modified or restarted.

## 2026-08-25 Candidate CTM HOME closure

- The first automatic successor promotion of release `b4baa40` exposed a
  controller-only process-environment omission. The integrated CTM launch
  already used a generation-specific 0700 runtime root and a sealed
  environment, but did not define `HOME`; Coding Tools telemetry therefore
  failed at `Path.home()` with `RuntimeError: Could not determine home
  directory.`
- Candidate-B's second-level disaster recovery retained the public route. Its
  older four-scope OAuth shim cannot satisfy the current six-scope ChatGPT
  reconnect request, so LineTest reconnects return `invalid_scope` while
  Candidate-B owns the public route. Successor source still contains the
  existing six-scope correction.
- The controller now binds `HOME` directly to the same generation-specific
  0700 CTM runtime root used by `CODING_TOOLS_MCP_RUNTIME_ROOT`. Caller/shell
  `HOME` is not inherited and Coding Tools MCP source/service code is unchanged.
- A focused regression proves a caller `HOME` cannot leak into the child CTM
  environment and the child receives the exact generation runtime root.
  Candidate controller 13/13, OAuth generation handoff 1/1, and OAuth scope
  semantics 7/7 pass with the deployment venv interpreter.

~~~text
change_origin: chatgpt-web-adr0001-release-rescue
implementation_scope: candidate-ctm-generation-home-environment-only
base_release: b4baa40bc708f4470e1b76e5a4423f8b62453878
candidate_controller_tests: 13/13-pass
oauth_generation_handoff_test: 1/1-pass
oauth_scope_tests: 7/7-pass
candidate_b_public_route: healthy
candidate_b_oauth_reconnect: expected-invalid_scope-old-four-scope-shim
coding_tools_mcp_modified: false
v4_enabled: false
~~~

## 2026-08-25 OAuth concurrent-refresh access continuity

- Cross-window diagnosis identified a Candidate-Final amplification path:
  successful refresh-token rotation immediately revoked the access token paired
  with the consumed refresh token. A second ChatGPT conversation still using
  that bounded token would then fail introspection even though refresh itself
  does not require immediate access-token revocation.
- Rotation remains strict single-use for refresh tokens. The only behavior
  change is that the prior access token now remains active until its existing
  expiry while the newly issued access token is also active. No token lifetime,
  scope vocabulary, issuer/audience/client/project binding, schema, or tool
  descriptor changed.
- Regression proves prior/new access overlap, refresh replay rejection, and
  expiry closure. Focused verification passes OAuth scope 8/8, OAuth generation
  continuity 2/2, Candidate controller 13/13, compileall, and `git diff --check`.
- Candidate-Final now emits a bounded `CANDIDATE_OAUTH_AUDIT` lifecycle event
  for authorization attempts and token grant type. The event deliberately
  excludes tokens, authorization codes, redirect URIs, and raw scope strings;
  regression proves a real refresh secret is absent from the audit output.
- Candidate-B's old four-scope disaster-recovery OAuth surface is intentionally
  left for a separate compatibility increment rather than coupling it to this
  token-lifecycle release.

~~~text
change_origin: chatgpt-web-adr0001-connector-stability-rescue
implementation_scope: concurrent-refresh-access-continuity
focused_regressions: 23/23-pass
oauth_contract_changed: false
database_schema_changed: false
deployment_changed: false
coding_tools_mcp_modified: false
oauth_audit: non-secret-grant-type-only
v4_enabled: false
~~~

## 2026-08-25 stable project refresh credential

- Promoted release `04360597b2553adf808023aa6735d3d980d64a27` successfully
  with the first concurrent-refresh access-continuity fix. The existing
  LineTest connection still returned account-connect 400 without reconnect.
  Candidate-Final's new non-secret audit captured the request as
  `grant_type=refresh_token`, proving the old conversation retained a refresh
  credential consumed earlier by another conversation under single-use
  rotation semantics.
- Current project-bound refresh credentials are now stable until their existing
  family expiry. Refresh issues a new access token while returning the same
  opaque refresh credential; no plaintext token is persisted and access-token
  lifetime or refresh-family lifetime is not extended.
- Sealed legacy task-bound refresh credentials remain strict single-use
  migration inputs. Historical project-bound records already marked `used_at`
  by the former implementation are accepted, while used legacy records remain
  invalid. This is the compatibility path needed for already-open ChatGPT
  conversations to recover without user reconnect.
- OAuth audit adds a non-secret `token_success` event identifying only
  `stable_project` versus `legacy_migration`. Tokens, authorization codes,
  redirects, and raw scope strings remain absent.
- Focused verification: OAuth scope 8/8, refresh/generation continuity 3/3,
  Candidate controller 13/13, wrapper registry 13/13, compileall pass, and
  `git diff --check` pass. Production Coding Tools MCP remains unchanged.

~~~text
change_origin: chatgpt-web-adr0001-connector-stability-rescue
implementation_scope: stable-project-refresh-multi-window-recovery
focused_regressions: 37/37-pass
oauth_contract_changed: false
database_schema_changed: false
deployment_changed: false
coding_tools_mcp_modified: false
candidate_b_scope_compatibility: pending-separate-increment
v4_enabled: false
~~~

## 2026-08-25 sealed sixth-predecessor legacy refresh bridge

- The existing LineTest conversation still failed after stable project refresh
  semantics were deployed. Public OAuth audit again showed a refresh attempt
  with no success event, proving rejection remained inside refresh validation.
- Read-only database classification mapped the only non-project token binding
  exactly to Candidate-Final `26fe4a9` task
  `1427f1bd-b12b-4c29-8de8-6c91b3d873f0`. That family has the same exact six
  business scopes, 175 consumed records, and one unconsumed record.
- A new successor reaches `26fe4a9` at sealed predecessor depth six. The
  verified lineage window therefore increases from four to six; every admitted
  task still requires canonical predecessor metadata, exact handoff binding,
  and deployed-workspace verification. The token store rejects a seventh ID.
- Used legacy refresh credentials remain invalid. Only the remaining unused
  sealed legacy credential can migrate once into the project binding. Project
  refresh credentials retain the stable bounded behavior from `00918cb`.
- Focused suites remain 37/37 green, plus compileall and `git diff --check`.
  Production Coding Tools MCP remains unchanged.

~~~text
change_origin: chatgpt-web-adr0001-connector-stability-rescue
implementation_scope: sealed-sixth-predecessor-legacy-refresh-bridge
legacy_lineage_bound: 6
legacy_used_replay: denied
focused_regressions: 37/37-pass
coding_tools_mcp_modified: false
candidate_b_scope_compatibility: pending-separate-increment
v4_enabled: false
~~~

## 2026-08-25 one-step legacy refresh replay

- Sixth-predecessor admission alone did not recover the existing LineTest
  conversation. Read-only chain analysis found exactly one consumed `26fe4a9`
  refresh record whose exact direct successor is still unconsumed, the database
  shape expected from two conversation snapshots being one refresh step apart.
- A used sealed legacy refresh may now replay only when exactly one unused,
  unrevoked direct successor matches client, binding, family, scopes, expiry,
  and was issued at the predecessor's `used_at` timestamp. Migration atomically
  revokes the stale predecessor, so the compatibility replay is one-time.
- All older used legacy records remain denied because their successors have
  already advanced. There is no time grace and no arbitrary historical replay.
- `token_failure` audit now records only grant type, validation stage, and a
  bounded non-secret reason. It never records the presented credential or its
  digest.
- Focused verification is now 38/38: OAuth scope 8/8, refresh/generation 4/4,
  Candidate controller 13/13, wrapper registry 13/13, plus compileall and
  `git diff --check`. Production Coding Tools MCP remains unchanged.

~~~text
change_origin: chatgpt-web-adr0001-connector-stability-rescue
implementation_scope: one-step-legacy-refresh-replay
focused_regressions: 38/38-pass
eligible_runtime_records_observed: 1
legacy_replay_commit_action: revoke-predecessor
second_legacy_replay: denied
oauth_failure_audit: non-secret-bounded-reason
coding_tools_mcp_modified: false
candidate_b_scope_compatibility: pending-separate-increment
v4_enabled: false
~~~

## 2026-08-25 refresh empty-scope compatibility

- Public `9898dfe` audit showed the stale LineTest request reached
  `grant_type=refresh_token` but never entered token-store failure/success
  logging. The remaining branch is the explicit refresh `scope` parser.
- Refresh requests with a present but empty `scope` now inherit the exact scope
  tuple already stored on the presented refresh credential, the same authority
  result as omitting the optional parameter. New authorization requests still
  reject empty scope, and nonempty refresh scopes remain closed-set parsed and
  exact-grant checked.
- Parser failures emit only shape metadata (counts/markers), never the raw scope
  value. Successful parsing emits only `omitted`, `empty_as_omitted`, or
  `explicit` mode.
- Focused verification is 40/40: OAuth scope 10/10, refresh/generation 4/4,
  Candidate controller 13/13, wrapper registry 13/13, plus compileall and
  `git diff --check`. Production Coding Tools MCP remains unchanged.

~~~text
change_origin: chatgpt-web-adr0001-connector-stability-rescue
implementation_scope: refresh-empty-scope-compatibility
focused_regressions: 40/40-pass
empty_refresh_scope: inherit-exact-stored-grant
scope_failure_audit: non-secret-shape-only
coding_tools_mcp_modified: false
candidate_b_scope_compatibility: pending-separate-increment
v4_enabled: false
~~~

## 2026-08-25 OAuth token-capacity lifecycle correction

- Public `63835a4` audit proved the failing LineTest refresh omitted scope and
  successfully passed `refresh_scopes()`, leaving the write phase as the only
  remaining failure location.
- Read-only database evidence found the token table exactly full at 512/512:
  256 access records (all expired) plus 256 refresh records (254 historical
  used records). This is the accumulated lifecycle defect behind repeated
  refresh/reconnect failures.
- The 512 hard limit is unchanged. Write transactions now prune access records
  immediately once expired or revoked, which is equivalent to their existing
  inactive introspection state. Refresh retention remains unchanged so legacy
  migration/replay semantics are preserved.
- Regression fills the store to exactly 512, advances beyond access expiry,
  then proves refresh can write after pruning while retaining all live refresh
  records. Focused verification is 41/41: OAuth scope 10/10,
  refresh/generation 5/5, Candidate controller 13/13, wrapper registry 13/13,
  plus compileall and `git diff --check`.
- Production Coding Tools MCP remains unchanged.

~~~text
change_origin: chatgpt-web-adr0001-connector-stability-rescue
implementation_scope: oauth-token-capacity-lifecycle-correction
observed_capacity: 512/512
expired_access_records_reclaimable: 256
token_capacity_limit_changed: false
focused_regressions: 41/41-pass
coding_tools_mcp_modified: false
candidate_b_scope_compatibility: pending-separate-increment
v4_enabled: false
~~~

## 2026-08-25 Candidate-B six-scope disaster-recovery compatibility

- Candidate-B's retained deployment overlay now publishes the same six OAuth
  business scopes used by current ChatGPT LineTest. Overlay preflight passes
  with 21 descriptors / 16 Coding Tools wrappers and Candidate storage passes
  quick-check, foreign-key, and DCR-table verification.
- The old canary owner on 28666/28665 is still alive but returns bounded 503.
  Its fail-closed controller refuses to overwrite a live unhealthy owner, and
  the current direct Coding Tools client cannot grant the one-shot destructive
  permission required for the reviewed bounded SIGTERM rescue, so it was not
  forced.
- The identical Candidate-B code was verified instead on isolated loopback
  ports 28766/28765 without touching public Candidate-Final. Health is 200 with
  Authority ready, schema 9, and E4 enabled. CORS/discovery advertises exactly
  six scopes, invalid-bearer MCP is 401, DCR is 201, the real six-scope
  authorize request is 302 to the reviewed upstream, and an unregistered
  redirect remains 400.
- This closes Candidate-B's historical four-scope `invalid_scope` defect at
  the code/contract layer. Restoring the degraded 28666 standby process remains
  a separate bounded runtime-recovery action.

~~~text
change_origin: chatgpt-web-through-harness
implementation_scope: candidate-b-six-scope-disaster-recovery-compatibility
candidate_b_scope_compatibility: verified
candidate_b_standby_runtime: degraded-old-owner-pending-safe-restart
isolated_canary_health: pass
isolated_canary_discovery: exact-six-scope
isolated_canary_authorize: 302
public_candidate_final_changed: false
coding_tools_mcp_modified: false
v4_enabled: false
~~~

## 2026-08-25 Candidate-B degraded-owner recovery control

- Candidate-Final recovery now recognizes only Candidate-B's fixed canary or
  public PID/run/log ownership. Healthy canaries still use the normal
  Candidate-B `stop` command.
- A live degraded owner may be replaced only when health is exactly 503
  `temporarily_unavailable` and both OAuth discovery documents still match the
  exact Harness public identity plus the six-scope contract. Unknown ports,
  metadata, log ownership, health, or discovery fail closed before a signal.
- The rescue action is one SIGTERM with no escalation. Both Gateway and
  introspection listeners must close before PID/run metadata is removed, then
  the existing Candidate-B `start-public` path is used and its known-good health
  fingerprint is rechecked.
- All Candidate-Final fallback sites now share this helper. Task-local controller
  tests pass 17/17 with compileall and `git diff --check`; dependency-complete
  E5 verification passes 17/17 controller, 10/10 OAuth scope, 5/5 generation
  continuity, and 13/13 wrapper registry tests (45/45 focused total).
- Production Coding Tools MCP is unchanged.

~~~text
change_origin: chatgpt-web-through-harness
implementation_scope: candidate-b-degraded-owner-recovery-control
candidate_b_rescue_identity: pid-run-log-fixed-ports-plus-six-scope-discovery
candidate_b_rescue_signal: single-SIGTERM-no-SIGKILL
candidate_b_unknown_state: fail-closed
focused_regressions: 45/45-pass
coding_tools_mcp_modified: false
v4_enabled: false
~~~

## 2026-08-25 ninety-day project refresh-family lifetime

- Candidate-Final project-bound refresh families now use a 90-day absolute
  lifetime; 600-second access tokens, stable project refresh credentials,
  `offline_access`, and the six business scopes are unchanged.
- An existing active project refresh issued under the former 14-day policy is
  extended once on its next normal refresh to `original issued_at + 90 days`.
  Repeated refreshes preserve that exact deadline instead of sliding it.
- Legacy task-bound refresh migration/replay behavior is unchanged and expired
  credentials are not revived. Configuration above 90 days fails closed.
- Task-local generation continuity passes 6/6 with compileall and
  `git diff --check`. Dependency-complete E5 verification passes 17/17
  controller, 10/10 OAuth scope, 6/6 generation continuity, and 13/13 wrapper
  registry tests (46/46 focused total).
- Production Coding Tools MCP is unchanged.

~~~text
change_origin: chatgpt-web-through-harness
implementation_scope: ninety-day-project-refresh-family
refresh_family_seconds: 7776000
existing_project_refresh_migration: one-time-on-next-refresh
refresh_family_anchor: original-issued-at-plus-90-days
sliding_refresh_expiry: false
focused_regressions: 46/46-pass
coding_tools_mcp_modified: false
v4_enabled: false
~~~

## 2026-08-26 authenticated ingress rate-bucket correction

- Corrected the ingress limiter so a successfully authenticated MCP request no
  longer consumes the per-IP unauthenticated 30-per-minute bucket. The former
  behavior could reject the thirty-first valid request sharing the Tunnel peer
  with HTTP 429 and drive unnecessary client reconnects.
- Admission is now an identity-only in-memory marker. Successful authentication
  removes exactly that marker under the limiter lock; unauthenticated, failed,
  timed-out, and preflight requests retain their marker until the existing
  bounded window expires. Active and pre-auth counters remain balanced even
  when a stale marker is pruned before authentication completes.
- The repair changes no OAuth/DCR contract, authority, catalog, schema, tool
  registry, CTM backend, Coding Tools MCP, or public endpoint behavior.
- Focused ingress tests pass 10/10; the dependency-complete suite passes
  695 tests with 39 existing skips; compileall and `git diff --check` pass.

~~~text
change_origin: codex-bootstrap
implementation_scope: authenticated-ingress-rate-bucket-hotfix
per_ip_unauthenticated_limit: 30-per-60-seconds
successful_authenticated_request_charged_to_unauth_bucket: false
identity_exact_marker_removal: true
focused_tests: 10/10-pass
complete_tests: 695-pass-39-existing-skips
coding_tools_mcp_modified: false
schema_impact: none
v4_enabled: false
~~~

## 2026-08-26 upstream OAuth ambiguous-result recovery

- A real `Harness Gateway LineTest` reconnect reached Candidate-Final
  authorization but returned `upstream_oauth_result_unknown` before downstream
  token issuance. The current upstream OAuth metadata and the exact
  Candidate-Final DCR transport both verify healthy, isolating the failure to a
  transient post-dispatch ambiguity rather than a durable issuer, redirect, or
  Coding Tools MCP outage.
- Candidate-Final now retries upstream DCR at most once when registration is
  safe to repeat. An ambiguous authorization-code token exchange is never
  replayed: the old code/verifier are discarded and one fresh upstream PKCE
  state/verifier is created for a new authorization attempt while preserving
  the original downstream state, challenge, scopes, refreshability, and
  bounded expiry.
- Automatic ambiguous-result reauthorization is limited to one restart. A
  second ambiguous token result remains fail-closed as
  `upstream_oauth_result_unknown`, preventing retry loops and preserving the
  one-time authorization-code boundary.
- The Harness connector was unavailable during this repair, so the exact
  OAuth bridge change used the ADR-0001 direct Coding Tools rescue allowance
  from the accepted self-iteration closure plan. Production Coding Tools MCP
  source/service code is unchanged.
- Dependency-complete E5 verification passes Candidate controller 17/17,
  OAuth scope/recovery 13/13, and OAuth generation continuity 6/6, plus
  compileall and `git diff --check`.

~~~text
change_origin: chatgpt-web-adr0001-connector-recovery-rescue
implementation_scope: upstream-oauth-ambiguous-result-recovery
dcr_ambiguous_retry_limit: 1
authorization_code_replayed_after_ambiguous_result: false
fresh_pkce_restart_limit: 1
second_ambiguous_result: fail-closed
candidate_controller_tests: 17/17-pass
oauth_scope_recovery_tests: 13/13-pass
oauth_generation_continuity_tests: 6/6-pass
coding_tools_mcp_modified: false
database_schema_changed: false
deployment_changed: false
v4_enabled: false
~~~

## 2026-08-27 GitHub offsite release gate

- Added `research/offsite_git_backup.py`, a standard-library Git wrapper that
  validates the sealed release ref, pushes all local branches and tags, then
  verifies every local ref against the offsite remote by exact object ID.
- Added a real temporary-repository regression proving branch/tag propagation
  and required-release-SHA verification.
- `candidate_handoff_runner.py` now requires `--offsite-remote` and executes
  the offsite gate before runtime authority loading or Candidate worktree
  preparation. A failed mirror cannot start the new handoff.
- Candidate-Final `provision_handoff()` passes the fixed `github` remote name;
  a controller regression locks that production invocation contract.
- The central Harness bare repository now has a credential-free `github`
  remote pointing at `https://github.com/MisakiSenpa1/harness-gateway.git`.
  Non-interactive write authentication remains host Git configuration and is
  the only deployment prerequisite not supplied by tracked source.
- Focused verification currently passes offsite mirror 1/1, handoff runner
  5/5, and Candidate controller 18/18.

~~~text
change_origin: chatgpt-web-through-harness
implementation_scope: github-offsite-release-gate
offsite_gate_position: before-candidate-handoff
offsite_remote: github
exact_ref_verification: true
automatic_candidate_on_backup_failure: denied
focused_offsite_tests: 1/1-pass
candidate_handoff_runner_tests: 5/5-pass
candidate_controller_tests: 18/18-pass
unattended_git_write_auth: pending-host-credential-configuration
coding_tools_mcp_modified: false
v4_enabled: false
~~~
