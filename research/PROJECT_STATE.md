# Harness Gateway Project State

Last updated: 2026-08-13

State-source rule: all versioned sections before the final **Current
replacement-E1 fourth correction pending ChatGPT Web review (2026-08-13)**
section are historical checkpoints. Only that final section is authoritative for the
repository's present state.

## Mission

Build an MCP-native ChatGPT Harness with a Pi-inspired narrow waist,
Hermes-inspired persistent capability systems, and Coding Tools MCP as the sole
coding execution backend.

## Frozen architecture

- ChatGPT Web / Mobile is the only primary reasoning Agent.
- Harness Gateway is model-free and deterministic.
- Coding Tools MCP owns all workspace coding execution and sandboxing.
- Hermes Agent and Pi Agent loops are excluded from the primary path.
- Optional worker delegation is disabled until V4.
- Gateway is an independent repository and process.

## Accepted V1.0 baseline

V1.0 persistent core skeleton completed, reviewed, accepted, and frozen at
`76ce55a65522a8adf75304de76404394ae784bca`.

Completed:

- V0 Coding Tools MCP comparison baseline verified and frozen separately
- architecture and repository boundary frozen
- narrow-waist contract approach accepted
- local Codex / VPS verification workflow defined
- V1 core-skeleton execution plan prepared
- independent central bare repository created at
  `/srv/chatgpt-mcp-workspace/harness-gateway-infra/repo.git`
- permanent clean worktrees created for `stable`, `bootstrap/codex`,
  `research/chatgpt`, and `rescue/main`
- non-fast-forward pushes and branch deletion disabled in the central bare repo
- frozen V1 contracts for task status, task records, harness events, health,
  validation, lifecycle conflicts, and storage/migration failures
- standard-library SQLite connection and immutable migration layer with foreign
  keys, busy timeout, WAL/DELETE fallback, applied-checksum verification, and
  explicit transactions
- optimistic Task Store lifecycle with atomic `task.created` and
  `task.status_changed` audit events
- append-only Event Log with canonical bounded JSON, ordered filtering, and
  database mutation-prevention triggers
- offline health entrypoint and restart recovery coverage
- all 19 deterministic offline unit tests passing locally, plus successful
  bytecode compilation of `src` and `tests`
- canonical lowercase UUID input enforced for task IDs, parent task IDs, and
  parent event IDs
- stable Git receive workflow using a dedicated desktop Ed25519 key and
  `harnessgit` SSH identity
- `harnessgit` and `coding-mcp` sharing GID `992`, with setgid and
  group-writable bare-repository permissions
- system `safe.directory` limited to the single Harness Gateway bare repository
- ChatGPT code review accepted the V1.0 implementation
- authoritative Tokyo VPS verification passed with all 19 offline tests
- `task/v1-core-skeleton` retained at the accepted implementation commit
- Historical V1/V2.2 baseline refs `main`, `stable`, and `bootstrap/codex`
  carried the accepted V1 runtime, accepted V2.0 Context Foundation, accepted
  V2.1 Memory Service, and accepted V2.2 Skill Registry through
  `79c832388e0cc13bf71db0828d980eaf8a529993`; the later V3.0 ref state is
  recorded below.
- `experiment/v1` frozen at the accepted commit
- V1.0 execution plan closed with `review_status: accepted` and
  `experiment_eligible: true`

## Historical V1.0 boundaries

- V1.0 is not deployed as a production service.
- The V1.0 slice had no MCP transport, Tool Broker, Context Service, Memory
  Service, Skill Registry, delegation, or second model loop.
- Coding Tools MCP remains the sole coding execution backend.

## Historical V2.0, V2.1, and V2.2 baseline

ChatGPT reviewed and accepted the substantive V2 durable capability-layer plan
on `task/v2-capability-plan`, prepared from
`51ebd38485d28a98ac00973b7ff96ebc30554c36`. The accepted plan defines:

1. V2.0 deterministic bounded `ContextPacket` assembly over task/event inputs;
2. V2.1 project/task Memory Service with versioned SQLite persistence and
   deterministic FTS5/CJK-compatible lexical search;
3. V2.2 deterministic validation and snapshotting of configured local or
   administrator-installed `SKILL.md` resources; and
4. V2.3 exact-reference cross-session context recovery after process restart.

The user explicitly authorized V2.0 implementation, and ChatGPT accepted the
completed Context Foundation at
`1b5a089b4395dee4d04f9dbe50f89f2e8dcdf732`. `main`, `stable`, and
`bootstrap/codex` pointed to that accepted checkpoint before the later V2.1
fast-forward. The historical implementation branch
`task/v2-context-foundation` was deleted after the accepted fast-forward; the
commit remains reachable from the permanent refs. It contains immutable context
contracts, canonical task/event serialization, one consistent read-only SQLite
snapshot, deterministic item/byte/candidate omissions, canonical packet
digests, and exact public constructor invariants. Its 49 focused tests and the
complete 68-test deterministic offline suite passed.

The accepted V2.0 checkpoint remains model-free and read-only. At that
checkpoint, the database schema was version `1` with only `0001_core.sql`.
The accepted V2.1 checkpoint used schema version `2` with immutable
`0001_core.sql` and additive `0002_memory.sql`. The accepted V2.2 baseline
checkpoint was schema version `3` with additive `0003_skill_snapshots.sql`; it added
no dependency, MCP transport/client, Tool Broker, model call, recovery,
code/symbol index, embedding/vector search, automatic context compression,
delegation, Pi/Hermes Agent loop, network installation, plugin execution, or
production deployment.

ChatGPT accepted the documentation-only V2.1 Memory Service plan on
`task/v2-memory-plan`; the accepted substantive candidate is
`9bae07eb4dc91a7722b0d17ce50a26484b4b4dd4`. The plan in
`docs/exec-plans/active/v2-memory-service.md` freezes explicit
project/task scope, immutable creator provenance, optimistic append-only
revisions, additive `0002_memory.sql`, fail-closed FTS5 with a standard-library
CJK unigram/bigram projection, stable lexical ordering, a mandatory external-
content rank-1 integrity gate before search readiness, identity-first atomic
creation with deferred/precommit integrity enforcement, and explicit schema-2
memory context selection from a raw snapshot. Supported projection/FTS writes
use the owned storage path; external mutation is detected on initialization/
reopen without background repair or fallback. The accepted schema-1 constant,
factory, service operation, canonical bytes, and digests remain unchanged; the
complete schema-2 fitting loop selects the lexicographically maximal event/
memory prefix pair, retries memory from the new maximum after required event
backoff, and derives exact omission reasons from the returned pair. The plan
uses Hermes revision
`0a62610f10cc34d696b2239b2c69fa1ba0f1ca63` only as an evidence-based
architectural reference.

The user separately authorized V2.1-only implementation on the historical
`task/v2-memory-service` branch from exact base
`176fb0df34d743370b39af41bca9e4bed99c4b19`. The accepted implementation adds
the five-operation Memory Service, immutable identities and append-only
revisions, additive `0002_memory.sql`, external-content FTS5 with deterministic
CJK/general token projection, bounded fail-closed search, atomic audit events,
and explicit schema-2 memory context from one SQLite snapshot. Existing
schema-1 context APIs and canonical bytes remain unchanged, and no dependency
was added. The historical implementation branch was deleted after the accepted
fast-forward.

This V2.1 implementation was reviewed and accepted at
`3684f5176fa48fed7bc3a4b91db6f1e6cd120887`. Permanent refs were fast-forwarded
to the accepted V2.1 baseline; no deployment or experiment reference was
created. V2.2 documentation-only planning was accepted at
`0f751bbdd972a9921f2d41485be7e0ce3325eba1`; the user subsequently authorized
V2.2-only implementation, and ChatGPT Web accepted it at
`79c832388e0cc13bf71db0828d980eaf8a529993`. On 2026-08-04 the user explicitly
authorized V2.3 planning and V2.3-only implementation, subject to the accepted
dedicated-plan review checkpoint. The dedicated plan, implementation, and
documentation-only closeout are accepted; the V2.3 historical permanent-ref
state was the post-closeout synchronization
`9e55d3ba9503e4e2531c0e3514191632dcb5fc62` (the original documentation-only
closeout is `aa78b7104adc117a4e2852aab3509093daa0c07f`). The later V3.0
closeout state is recorded below.
At that historical V2.1 checkpoint, the recorded state was
`plan_review_status: accepted`,
`accepted_plan_candidate: 9bae07eb4dc91a7722b0d17ce50a26484b4b4dd4`,
`implementation_authorized: v2.1-only`,
`implementation_review_status: accepted`,
`accepted_implementation_commit: 3684f5176fa48fed7bc3a4b91db6f1e6cd120887`,
`merge_status: merged`,
`implementation_scope: v2.1-only`, and `experiment_eligible: false`.

## Historical V2.2 Skill Registry (accepted checkpoint)

ChatGPT Web accepted the documentation-only V2.2 Skill Registry plan at
substantive candidate `0f751bbdd972a9921f2d41485be7e0ce3325eba1` on
`task/v2-skill-registry-plan`, descended from exact accepted closeout base
`939c689cd71e072ff6e11e7a39582c1d511b4c51`. Plan acceptance does not authorize
implementation by itself; the later user authorization applied only to the
V2.2 Skill Registry implementation scope.

The accepted plan freezes configured repository/administrator roots, bounded
deterministic discovery, a restricted metadata grammar, strict SemVer, finite
declarative permissions, immutable content snapshots, explicit source
provenance and registry builds, persistent same-version conflict detection,
and exact list/snapshot/version operations. Filesystem access is capability-
gated and fail closed: supported Linux and Windows paths require component-wise
handle-relative/no-follow traversal, stable identity plus mount/volume checks,
and two complete bounded manifest passes with no string-path fallback.

The accepted additive schema-3 storage has eight immutable tables, including a
global configured-root reservation and a complete ordered build-root manifest
so empty roots remain part of configuration identity. Accepted context schema 3
uses separately named skill-aware factory/service operations, exact immutable
build membership, source-observation provenance, task/event/memory/skill
priority, and lexicographically maximal bounded prefix fitting. Accepted
schema-1 and schema-2 APIs, bytes, digests, migrations, and behavior remain
unchanged.

The authorized implementation was developed on review branch
`task/v2-skill-registry` from exact base
`985b3e0f51d679f3de00734f15037f8f14a6cb5b`. It implements the frozen inert
Skill contracts/parser, configured-root policy, Linux/Windows secure traversal,
immutable registry persistence, exact service operations, and schema-3 context.
It adds only `0003_skill_snapshots.sql`; prior migrations remain immutable and
no dependency is added.

ChatGPT Web reviewed initial implementation candidate
`7ad012f71e926307ab694f504fd28e3a74185fa2` and returned `changes_required`
with no P0 findings and two P1 findings. Its trusted-mode Linux run could not
read/enumerate `/` before reaching native source traversal, and the refresh
precommit path held `BEGIN IMMEDIATE` while running repository-wide integrity
and historical-table verification.

The linear review-fix candidate uses Linux O_PATH component handles with exact
kernel dentry spelling and upgrades only the final allowed root to a readable
directory FD. Native fixtures are workspace-contained, schema-3/service roots
are host-native, and the isolated Windows ctypes mapping test supplies its
missing cross-host last-error primitive. At that historical checkpoint, refresh
precommit reconstructed only the bounded build then under consideration;
repository-wide integrity, FK, reachability, and corruption verification was
initialization/reopen readiness behavior.
A regression with 24 unrelated task/event/build histories traces the write SQL
and proves no global verifier, integrity/FK pragma, or unscoped history read is
used by normal persistence.

The accepted V2.2 closeout record states that the linear review-fix
implementation at `79c832388e0cc13bf71db0828d980eaf8a529993` had no remaining
P0, P1, or required-change findings. Its authoritative trusted-mode Linux run used Python
3.12.3 with Landlock ABI 4 and passed 232/232 with zero skips; all three real
native loader/link cases and the targeted 5/5 security/write checks passed.
The complete deterministic Windows suite executes 232 tests on both CPython
3.11.15 and 3.14.6: 231 pass and one native directory-link fixture skips because
this account lacks link-creation privilege. Native Windows traversal and
hard-link rejection pass. Compileall, migration/dependency identity, negative-
capability scans and diff checks passed; that closeout's fsck run reported four
then-existing dangling blobs in the object store at that historical run. This
is a checkpoint fact, not a claim about the current object store.

After explicit user authorization and exact documentation closeout acceptance,
`main`, `stable`, and `bootstrap/codex` were atomically fast-forwarded to the
accepted V2.2 closeout history. The review branch remains available because the
central repository prohibits branch deletion. No deployment or experiment
reference was created.

At that historical V2.2 checkpoint, the recorded state was `review_status: accepted`,
`plan_review_status: accepted`,
`accepted_plan_candidate: 0f751bbdd972a9921f2d41485be7e0ce3325eba1`,
`implementation_authorized: v2.2-only`, `implementation_present: true`,
`implementation_review_status: accepted`,
`accepted_implementation_commit: 79c832388e0cc13bf71db0828d980eaf8a529993`,
`merge_status: merged`, `implementation_scope: v2.2-only`,
`experiment_eligible: false`, `deployed: false`, and
`v2_3_authorized: v2.3-only-after-plan-acceptance`.

## Historical V2.3 Cross-session Recovery planning (completed)

This planning narrative is a historical checkpoint; the accepted V2.3 state is
recorded in the historical acceptance records below, while the sole current
repository state is recorded in the final V3.0 section.

The user explicitly authorized V2.3 planning and V2.3-only implementation on
2026-08-04. Desktop Codex created and pushed only the documentation branch
`task/v2-cross-session-recovery-plan` from exact accepted V2.2 closeout
`6b2c0e97e2acb1352542551ebfde02a1fdaa5ab3`. The accepted 232-test baseline
was rerun under CPython 3.14.6: 231 passed and the one known Windows account-
privilege directory-link fixture skipped; compileall and diff checks passed.

The dedicated plan is
`docs/exec-plans/active/v2-cross-session-recovery.md`. It corrects two
underspecified umbrella-plan requirements before coding: recovery must persist
the original packet schema and the complete omission tuple. It additionally
snapshots the exact mutable task item by `(task_id, task_version)`, while event,
Memory, and Skill content remains in the accepted immutable source tables.

The proposed V2.3 slice uses manifest schema 1 and additive database schema 4.
It does not introduce ContextPacket schema 4: accepted schema-1/2/3 constants,
factories, services, canonical bytes, and digests remain unchanged. Explicit
capture persists one bounded audit event, a task snapshot when first needed,
one manifest, 1-256 included-item references, and 0-4 exact omissions. Explicit
recovery by manifest UUID reconstructs the corresponding existing packet
factory in one consistent read with no newest substitution, live Skill read,
FTS, model, summary, or fallback.

ChatGPT Web reviewed documentation candidate
`9808357be2007ddb2144f739acc392fd7a5ce19e` with synchronized repository state
and requested three P1 corrections: prove event omission ranks against the
task-scoped event prefix, bind every cursor to its project/task and durable
anchor, and give operation-task absence one finite failure code. The subsequent
linear documentation correction froze a bounded 1,001-row event-prefix proof,
scope-bound/anchor-validated cursors, explicit cursor/task failures, and narrower
provenance attribution. It changes no runtime, test, dependency, or migration.

Web then reviewed correction `511c7b3a92f874718fae231bcae001833f9ce9d0` and
found one remaining P1: event-prefix failure and event omission-anchor failure
were both specified for the same missing/misplaced event row. The new linear
correction makes `event_horizon_mismatch` the sole code for event-row and event-
omission-anchor failures inside the captured horizon; `omission_anchor_missing`
and `omission_anchor_mismatch` remain only for Memory/Skill anchors after the
event proof succeeds. Read steps, precedence, scenario mapping, and tests at
that checkpoint used that single classification. No runtime, test, dependency,
or migration changes are present.

Web then reviewed correction `c050aa4450d57e64d631c0b084796a39104ee639` and
found one remaining P1: event content-digest drift was assigned
`reference_digest_mismatch` after a successful event-horizon proof, but the
global precedence list did not place that failure unambiguously and the tests
did not freeze a compound corruption result. The subsequent linear correction
narrowly reserves the earlier structural/canonical-digest category for
`manifest_corruption`, places event content-digest failure after the horizon
and before Memory/Skill reference failures, and adds explicit event-drift and
audit/horizon compound tests. No runtime, test, dependency, or migration
changes are present.

ChatGPT Web then accepted exact candidate
`650c4906fad66efd2bfd9dab457f475a684e31d9` as the single direct child of
`c050aa4450d57e64d631c0b084796a39104ee639`, with no P0/P1/P2 findings. It
confirmed the four-document planning allowlist, zero runtime/test/migration
diff, trusted-mode Linux `232/232`, compile validation, migration identities,
and fsck integrity. The substantive plan and documentation-only closeout are
accepted; the accepted implementation is retained on
`task/v2-cross-session-recovery`, and its documentation closeout remains the
original checkpoint `aa78b7104adc117a4e2852aab3509093daa0c07f`; the three
permanent refs then carried the later synchronization
`9e55d3ba9503e4e2531c0e3514191632dcb5fc62`.

At that historical V2.3 acceptance checkpoint, the recorded state was
`plan_review_status: accepted`,
`accepted_plan_candidate: 650c4906fad66efd2bfd9dab457f475a684e31d9`,
`plan_closeout_sha: 23653056b053c76496fbff68824c13fdb0d48300`,
`implementation_authorized: v2.3-only`,
`implementation_present: true`,
`implementation_review_status: accepted`,
`accepted_implementation_commit: b4166d30e9190f98c9210266c007f0f0e37e045b`,
`closeout_sha: aa78b7104adc117a4e2852aab3509093daa0c07f`,
`permanent_ref_state_sha: 9e55d3ba9503e4e2531c0e3514191632dcb5fc62`,
`implementation_scope: v2.3-only`,
`closeout_review_status: accepted`,
`merge_status: merged`,
`experiment_eligible: false`, and `deployed: false`.

## Historical V2.3 implementation (accepted checkpoint)

The implementation branch was created from the exact accepted closeout
`23653056b053c76496fbff68824c13fdb0d48300`. The first candidate
`aa7f65ed9f70adcee1ce9fe67283b8f6721e2829` was reviewed by ChatGPT Web with no
P0 findings and six P1 plus one P2 coverage finding. Its linear fix
`43e42e459934b5eb31194a17c41695b4ed687065` received four additional P1
boundary findings. The final linear fix candidate descends from that SHA and
was additive schema-4 recovery only:
exact task/event/memory/skill references, bounded omissions, durable cursors,
integrity checks, and explicit manifest recovery. It adds atomic schema-4
migration/readiness, exact recovery-object readiness, stronger insert guards,
monotonic snapshot reuse, workspace/watermark parity, orphan detection, and a
23-case focused recovery matrix. ChatGPT Web accepted the final candidate
`b4166d30e9190f98c9210266c007f0f0e37e045b` with no P0/P1/P2 findings. At that
historical checkpoint, the documentation-only closeout was accepted at
`aa78b7104adc117a4e2852aab3509093daa0c07f`; `main`, `stable`, and
`bootstrap/codex` carried the later post-closeout state synchronization
`9e55d3ba9503e4e2531c0e3514191632dcb5fc62`. No experiment, deployment,
MCP/system, V3, or V4 change occurred.

## Historical V3 Code Intelligence planning (completed)

This planning snapshot predates the accepted V3.0 implementation; the later
accepted state is recorded in the final V3.0 section below.

The original roadmap has no V2.4 slice. V3 was documentation-only at this
historical checkpoint: bounded explicit code snapshots, deterministic Python AST
symbols and syntactic relationships, exact-build forward/reverse impact
analysis, and mechanical bounded code-context selection.

At that historical checkpoint, the plan was
`docs/exec-plans/active/v3-capability-layer.md` on
`task/v3-capability-plan`, created from exact post-closeout baseline
`9e55d3ba9503e4e2531c0e3514191632dcb5fc62`. The branch changes only planning
and factual documentation. Its recorded state at that checkpoint was:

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
storage_impact: planning-only; proposed additive schema 5/schema 6 gates remain unimplemented
security_impact: planning-only; explicit bounded snapshots and no live reads
dependency_impact: none
migration_impact: planning-only; migrations 0001-0004 immutable
production_impact: none
next_action: submit the exact closeout candidate SHA supplied in the review handoff to ChatGPT Web for review; do not begin V3 implementation
```

At that historical checkpoint, no V3 runtime, dependency, migration, MCP/system
change, deployment, experiment reference, or V4 delegation behavior was present
or authorized.

## V3 plan review correction 2 (superseded historical checkpoint)

ChatGPT Web reviewed predecessor candidate
`192270abce351cf7014ed58eff1687798993d497` and returned
`changes_requested` with no P0, seven P1, and two P2 findings. That historical
linear child remained documentation-only and closed those findings by pinning
the CPython 3.11.15 parser/runtime identity, freezing snapshot/manifest/
provenance serialization and duplicate semantics, enumerating public and
schema/index/trigger contracts, closing the AST/graph extraction and omission
model, and defining compound impact and code-context candidate/limit behavior.
The source-byte lifetime and adversarial verification matrix are also aligned.

```text
change_origin: codex-bootstrap
predecessor_candidate: 192270abce351cf7014ed58eff1687798993d497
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
storage_impact: planning-only; proposed schema 5/6 remains unimplemented
security_impact: planning-only; exact parser/runtime and no-live-read bounds
dependency_impact: none
migration_impact: planning-only; migrations 0001-0004 immutable
production_impact: none
next_action: run baseline verification, create one scoped linear documentation commit, push only task/v3-capability-plan, and resubmit the exact SHA to ChatGPT Web
```

No V3 runtime or authorization, permanent-ref move, experiment, deployment,
MCP/system change, dependency, or V4 delegation behavior is present.

## V3 plan review correction 3 (superseded historical checkpoint)

ChatGPT Web reviewed predecessor candidate
`8641f788105147e1a3f500ea083406813f0252c5` and returned
`changes_requested` with no P0, five P1, and two P2 findings. That historical
linear child closed those findings by making file/edge/omission IDs and graph
digests stable across generated graph UUIDs, freezing all typed cursor anchors
and omission pagination, specifying forward/reverse traversal, defining the
tagged context-item union and cross-category deduplication, and freezing exact
schema-1 audit payloads, parent chains, payload digests, and actor/trace parity.

```text
change_origin: codex-bootstrap
predecessor_candidate: 8641f788105147e1a3f500ea083406813f0252c5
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
storage_impact: planning-only; proposed schema 5/6 remains unimplemented
security_impact: planning-only; stable IDs, exact cursors, bounded reverse traversal, and task-linked audit payloads
dependency_impact: none
migration_impact: planning-only; migrations 0001-0004 immutable
production_impact: none
next_action: run baseline verification, create one scoped linear documentation commit, push only task/v3-capability-plan, and resubmit the exact SHA to ChatGPT Web
```

No V3 runtime or authorization, permanent-ref move, experiment, deployment,
MCP/system change, dependency, or V4 delegation behavior is present.

## V3 plan review correction 4 (superseded historical checkpoint)

ChatGPT Web reviewed predecessor candidate
`d0dd3ea6fad17f8009673bddf92680382c694309` and returned
`changes_requested` with no P0, five P1, and two P2 findings. That historical
linear child closed those findings by making path/ID pagination keys identical,
freezing module/empty-file and relation spans, defining neighbor-depth impact
counting, closing all context fact bytes and nullability/orientation, and
freezing HarnessEvent row schema/timestamp parity plus deterministic payload
digest trigger enforcement. Corrections 2 and 3 are historical checkpoints.

```text
change_origin: codex-bootstrap
predecessor_candidate: d0dd3ea6fad17f8009673bddf92680382c694309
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
storage_impact: planning-only; proposed schema 5/schema 6 gates remain unimplemented
security_impact: planning-only; stable pagination, closed spans, bounded impact, typed facts, and auditable payloads
dependency_impact: none
migration_impact: planning-only; migrations 0001-0004 immutable
production_impact: none
next_action: run baseline verification, create one scoped linear documentation commit, push only task/v3-capability-plan, and resubmit the exact SHA to ChatGPT Web
```

No V3 runtime or authorization, permanent-ref move, experiment, deployment,
MCP/system change, dependency, or V4 delegation behavior is present.

## V3 plan review correction 5 (superseded historical checkpoint)

ChatGPT Web reviewed predecessor candidate
`acaf5bd4a2e9d9ee5fdf7ecc1837e27aca50f2ce` and returned
`changes_requested` with no P0, three P1, and three P2 findings. That historical
linear child closed the findings by making the no-span `unsupported_syntax`
omission representation nullable and deterministic, freezing null-first
omission target/span ordering across indexes/cursors/anchors, and closing the
finite code-context candidate tags plus persisted-versus-traversal relationship
orientation. It also states graph-digest parity in terms of complete build
identity, aligns the then-proposed schema-5/schema-6 storage summary, extends the
verification matrix, and preserves chronological correction history.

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
storage_impact: planning-only; proposed schema 5/schema 6 gates remain unimplemented
security_impact: planning-only; deterministic nullable omissions, null-first pagination, typed context tags, and fixed relationship orientation
dependency_impact: none
migration_impact: planning-only; migrations 0001-0004 immutable
production_impact: none
next_action: run the accepted 255-test baseline, compileall, diff/allowlist/identity/fsck checks, create one linear documentation-only commit, push only task/v3-capability-plan, and resubmit the exact SHA to ChatGPT Web
```

No V3 runtime or authorization, permanent-ref move, experiment, deployment,
MCP/system change, dependency, or V4 delegation behavior is present.

## V3 plan review correction 6 (superseded historical checkpoint)

ChatGPT Web reviewed predecessor candidate
`05b781dc8fe29b450ab1cf762050a4a38809973e` and returned
`changes_requested` with no P0, one P1, and two P2 findings. That historical
linear child closed the findings by freezing the exact per-file AST
omission-inspection stream and contiguous `omission_ordinal`, making every
unsupported-syntax omission identity and digest collision-free, and preserving
the omission cursor/index/order contract. It also marks correction 5 historical
and extends the verification matrix for repeated no-span nodes and ordinal
parity.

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
storage_impact: planning-only; proposed schema 5/schema 6 gates remain unimplemented
security_impact: planning-only; deterministic AST omission ordinals and collision-free nullable omission persistence
dependency_impact: none
migration_impact: planning-only; migrations 0001-0004 immutable
production_impact: none
next_action: run the accepted 255-test baseline, compileall, diff/allowlist/identity/fsck checks, create one linear documentation-only commit, push only task/v3-capability-plan, and resubmit the exact SHA to ChatGPT Web
```

No V3 runtime or authorization, permanent-ref move, experiment, deployment,
MCP/system change, dependency, or V4 delegation behavior is present.

## Historical V3 substantive plan acceptance (documentation-only checkpoint)

ChatGPT Web accepted exact plan candidate
`81f50823c29e98c388e52d007897f5f09dc17b55` as the direct child of
`05b781dc8fe29b450ab1cf762050a4a38809973e`, with no P0, P1, or P2 findings.
The accepted plan remains documentation-only and does not authorize any V3
runtime slice. This linear child records the accepted plan SHA and prepares the
separate closeout review; V3.0 implementation remains gated on a later explicit
user authorization.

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
next_action: submit this exact documentation-only closeout SHA for ChatGPT Web review; do not begin V3 implementation
```

No V3 runtime or authorization, permanent-ref move, experiment, deployment,
MCP/system change, dependency, or V4 delegation behavior is present.

## V3.0 bounded code snapshots implementation (superseded predecessor candidate)

The user explicitly authorized `V3.0-only implementation` after the accepted
V3 planning closeout. The permanent refs `main`, `stable`, and
`bootstrap/codex` were separately authorized and atomically fast-forwarded to
the accepted closeout state `075699ac42a5c138f68415589a65845839f8a1c8`.
The implementation branch `task/v3-code-snapshot` was created from that exact
base and is the only branch carrying the candidate runtime changes.

The candidate adds only V3.0 bounded explicit source snapshots and immutable
file/build facts: strict NFC/path/UTF-8/provenance validation, deterministic
manifest/file/build identities, source-byte non-persistence, task/workspace
scope, task-linked `code.snapshot_built` audit linkage, schema-5 migration
`0005_code_snapshots.sql`, immutable rows/triggers, reopen reachability and
digest verification, exact keyset cursors, bounded list/get operations, and
idempotent collision handling. SQLite registers deterministic SHA-256 and
canonical-JSON functions for the schema-5 audit guards. V3.1 AST/symbol/edge
parsing, V3.2 impact traversal, V3.3 context compression, models, delegation,
MCP/system changes, deployment, and experiment refs remain out of scope.
The V3.0 `capture_provenance` field is an NFC ASCII identifier and uses the
128-byte identifier bound stated in the plan's contract prose; no broader raw
capture value is persisted.

At that historical checkpoint, the V3.0 candidate had
`implementation_present: true`,
`implementation_authorized: v3.0-only`,
`implementation_review_status: pending-chatgpt-review`,
`change_origin: codex-bootstrap`, `experiment_eligible: false`, and
`deployed: false`. No permanent ref has been changed by the implementation
branch and no V3.1/V4 work had started. The accepted planning document served as
the immutable scope specification; this section records the later user
authorization and candidate state at that checkpoint.

The focused V3.0 suite contains 12 deterministic tests, including schema-4 to
schema-5 rollback/retry and frozen autoindex-inventory coverage. The complete
offline suite executed 267 tests: 266 passed and one existing Windows
directory-link fixture skipped for account privilege. Compileall and
`git diff --check` passed; `git fsck --full --no-reflogs` returned exit code 0
with the four pre-existing dangling blobs. At that checkpoint the candidate
was ready for exact-SHA Web implementation review; no permanent ref was
changed.

## V3.0 implementation correction (superseded before acceptance)

The predecessor candidate `8433130b7f7f90aa436821cb0743572283489f5a` received
ChatGPT Web `changes_requested` with no P0 findings. The narrowly scoped
capture-provenance plan amendment was then accepted at
`36e50ec0aa6c045af1aece5c9e84948ae904ef83`, freezing the V3.0 identifier bound
at exactly 128 bytes and superseding only the contradictory 512-byte table
entry. At that historical checkpoint, `MAX_SOURCE_PROVENANCE_BYTES` was 512.

The correction candidate at that historical checkpoint was based on that accepted
amendment and was strictly V3.0-only. It added exact SQLite storage-class
checks/no-coercion loaders,
complete duplicate identity revalidation inside the write transaction, private
test/cursor seams, raw-scope-first lookup precedence, finite input failure
mapping, and adversarial boundary/rollback tests. The focused suite is 18/18;
the full deterministic suite is 273 tests with 272 passing and one existing
Windows directory-link privilege skip. No permanent or experiment ref moved;
no deployment, V3.1/V3.2/V3.3/V4, model, delegation, dependency, MCP, or system
change is present.
Compileall, diff check, scoped allowlist/dependency/immutable-migration checks,
and the negative-capability scan passed; fsck exited 0 with only the four
pre-existing dangling blobs.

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
storage_impact: strict V3-owned SQLite types and complete duplicate build/file/event/link verification
security_impact: bounded finite failures, raw-scope precedence, no coercive persisted-fact reconstruction
dependency_impact: none
migration_impact: amended pre-acceptance 0005 schema identity; 0001-0004 immutable
production_impact: none
known_environment_skip: one existing Windows directory-link privilege fixture
next_action: create one scoped correction commit descending from the accepted amendment, push only task/v3-code-snapshot, and submit its exact full SHA for ChatGPT Web implementation review
```

## Historical V3.0 implementation accepted (pre-closeout checkpoint)

The fields in this section record the state before the closeout review and
permanent-ref fast-forward; the later accepted state is recorded below.

At this historical pre-closeout checkpoint, ChatGPT Web had accepted the exact
V3.0 correction candidate
`fe72aee0823d773f2af3110e9f8b816187f97e9d` as the direct child of the accepted
capture-provenance amendment
`36e50ec0aa6c045af1aece5c9e84948ae904ef83`. The review returned no P0, P1,
or P2 findings. The accepted candidate is limited to bounded explicit source
snapshots, immutable file/build facts, task-linked audit linkage, schema-5
persistence, exact bounded pagination, and fail-closed integrity/idempotence
checks. V3.1/V3.2/V3.3/V4, models, delegation, MCP/system changes, deployment,
dependencies, experiments, and permanent-ref changes remain out of scope.

The focused V3.0 suite is `18/18`; the complete deterministic suite is `273`
tests with `272` passed and one existing Windows directory-link privilege skip.
Compileall, diff/allowlist, immutable-migration, dependency/negative-capability,
and fsck checks passed. Fsck reports only the four pre-existing dangling blobs.
The documentation-only closeout predecessor
`1ca0118c9f7817dd51aee331525bf55fb712fbd6` was reviewed with
`changes_requested`. Its direct correction child
`0ce33640bd85fdd9927ad461c30b5648c6d0a732` was also reviewed with
`changes_requested`; its direct correction child
`13e4a729b55393cf5b3d14155c56ad962acd5db9` was likewise reviewed with
`changes_requested`. The documentation-state correction base
`f595b3c6d017f659b816638cbf87b25ba4cde3b2` is its direct child. At that
checkpoint, the exact documentation-only child supplied in the review handoff
was the direct child of that state-correction base and was under Web review.
The pending ref state shown below is historical.

```text
change_origin: codex-bootstrap
original_closeout_base: fe72aee0823d773f2af3110e9f8b816187f97e9d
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
closeout_original_predecessor: 1ca0118c9f7817dd51aee331525bf55fb712fbd6
closeout_predecessor_review_status: changes-requested
closeout_correction_predecessor: 0ce33640bd85fdd9927ad461c30b5648c6d0a732
closeout_correction_predecessor_review_status: changes-requested
closeout_last_reviewed_parent: 13e4a729b55393cf5b3d14155c56ad962acd5db9
closeout_last_reviewed_parent_status: changes-requested
closeout_candidate_parent: f595b3c6d017f659b816638cbf87b25ba4cde3b2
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
next_action: submit the exact closeout candidate SHA supplied in the review handoff; do not move permanent refs until closeout acceptance
```

## Current V3.0 accepted closeout and permanent-ref state

ChatGPT Web accepted the exact documentation-only V3.0 closeout
`87592cad2c68288ff546972d4850a31542a9c583` with no P0, P1, or P2 findings.
The closeout records the already accepted implementation
`fe72aee0823d773f2af3110e9f8b816187f97e9d`, preserves the V3.0-only scope, and
adds no runtime, test, migration, dependency, MCP/system, deployment,
experiment, model, or delegation behavior.

The permanent refs `main`, `stable`, and `bootstrap/codex` were then atomically
fast-forwarded through the bare-repository compare-and-swap path from
`075699ac42a5c138f68415589a65845839f8a1c8` to
`87592cad2c68288ff546972d4850a31542a9c583`. Remote verification confirmed all
three refs and `task/v3-code-snapshot` at the target; `experiment/v1` remains
frozen at `76ce55a65522a8adf75304de76404394ae784bca`. No worktree/index,
additional ref, deployment, or MCP/system state changed.

```text
change_origin: codex-bootstrap
closeout_sha: 87592cad2c68288ff546972d4850a31542a9c583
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
closeout_review_status: accepted
merge_status: merged
permanent_ref_state_sha: 87592cad2c68288ff546972d4850a31542a9c583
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
next_action: preserve the accepted V3.0 state; V3.1 remains unauthorized and may begin only after separate user authorization under the accepted V3 plan, followed by separate implementation review
```

## Current V3.1 implementation accepted; documentation closeout pending

The user separately continued the accepted V3 plan into the `V3.1-only`
implementation slice after the accepted V3.0 closeout. Desktop Codex created
`task/v3-code-graph` from exact `origin/bootstrap/codex` state-sync base
`b07a1e023c6f39167fb691a8adafbc73d4cbf48d`. The accepted implementation adds only
the frozen CPython 3.11.15 deterministic code graph: exact AST symbols,
closed syntactic relationships, explicit omissions, immutable graph builds,
bounded exact reads, task-linked audit facts, and additive schema 6 migration
`0006_code_graph.sql`.

Schema 6 adds four graph tables, eleven indexes, and twelve triggers. The
accepted plan text originally enumerated eleven trigger names, but one SQLite trigger
cannot guard inserts into both `code_graph_symbols` and
`code_graph_omissions`. The accepted implementation therefore keeps
`trg_code_graph_child_guard` on symbols and adds the minimal separate
`trg_code_graph_omission_guard`. ChatGPT Web explicitly accepted this necessary
minimal table-specific split; it does not expand runtime scope beyond V3.1.

Local verification of the accepted implementation recorded exact CPython
3.11.15 focused graph suite `31/31`; the exact complete deterministic suite ran
`304` tests with one existing Windows directory-link privilege skip; CPython
3.14.6 focused suite `31` tests
with `22` exact-runtime positive-path skips; CPython 3.14.6 complete suite
`304` tests with `23` skips including the existing directory-link fixture.
Both runtimes passed `compileall`. Authoritative trusted Linux review then used
a pinned, size- and SHA-verified Astral CPython 3.11.15 runtime in scratch
outside the repository: focused `31/31`, complete `304/304` with zero skips,
and `compileall` all passed. Fresh schema-6 initialize/reopen,
`foreign_key_check`, `integrity_check`, migration rollback/retry, cursor and
digest corruption, write rollback, `git diff --check`, immutable migration
blob identity, dependency identity, negative-capability scans, and `git fsck`
passed. Local Desktop Codex fsck observed four pre-existing dangling blobs;
the Web/MCP read-only closeout review observed seven in its object store. Both
runs exited successfully, and neither environment observation indicates
candidate corruption.

Final audit hardening also rejects impossible/keyword qualified names at the
public contract and cursor boundaries, caps graph coordinates at SQLite
signed-int64, applies raw foreign graph scope before runtime drift, and maps
deeply recursive persisted graph audit JSON to finite corruption/
`MigrationError` while closing the failed initialization connection.

The permanent refs `main`, `stable`, and `bootstrap/codex` remain unchanged at
`b07a1e023c6f39167fb691a8adafbc73d4cbf48d`; `experiment/v1` remains frozen at
`76ce55a65522a8adf75304de76404394ae784bca`. No V3.2/V3.3/V4 contract or
behavior, model, Agent loop, delegation, MCP/system modification, dependency,
deployment, experiment, or raw-source persistence is present. The candidate
was accepted at exact commit `7047fd5d583da528d393f0f8398d67b874454303`
under final consumed Web request
`implementation-v3.1-finalize-7047fd5d583d-4`, using trusted Linux runtime
evidence from `implementation-v3.1-linux-portable-7047fd5d583d-3`; it has
not been merged, deployed, or made experiment-eligible. The documentation-only
closeout `33802063a1d992a92ba83d056cc047f329683374` received
`changes_requested`; its linear documentation-only correction remains pending
ChatGPT Web review.
The immutable child-count triggers deliberately fail closed against appending
rows after a completed build, but their per-row `count(*)` guards are
quadratic at large legal graph sizes. A local exact-runtime probe reached about
25.5 seconds at 10,000 symbols / 20,000 edges; the 200,000-edge ceiling has not
been timed. This upper-bound performance path is an accepted non-blocking P2
risk, not a claim of fast maximum-capacity insertion. A separately scoped
performance/bound plan should revisit the guard cost and scale verification
before any maximum-capacity operational claim; this is not a V3.1 closeout
blocker and does not authorize an experiment or deployment.

```text
change_origin: codex-bootstrap
closeout_scope: documentation-only-correction
required_base: 33802063a1d992a92ba83d056cc047f329683374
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
runtime_impact: exact CPython 3.11.15 AST symbols, syntactic edges, omissions, and bounded exact reads
storage_impact: additive schema 6 with four immutable graph tables, eleven indexes, and twelve triggers
security_impact: parser-before-write, raw-source ephemeral, finite source-free failures, raw foreign-scope precedence, fail-closed cursor/digest/readiness checks
dependency_impact: none
migration_impact: additive 0006_code_graph.sql; 0001-0005 immutable
production_impact: none
known_environment_skip: one existing Windows directory-link privilege fixture; positive parsing intentionally unavailable outside exact CPython 3.11.15
known_review_gate: accepted; executable safety uses the separately accepted twelfth omission insert guard
known_performance_path: immutable child count triggers are O(n^2); 10k-symbol/20k-edge probe was about 25.5s and the maximum bound is untested
fsck_local_result: exit 0; four pre-existing dangling blobs
fsck_web_mcp_result: exit 0; seven pre-existing dangling blobs
implementation_candidate_commit: 7047fd5d583da528d393f0f8398d67b874454303
remaining_work: exact corrected-closeout Web review and a separately user-authorized permanent-ref operation
next_action: create and submit one documentation-only correction child of 33802063a1d992a92ba83d056cc047f329683374; after exact closeout acceptance, require separate user authorization before any permanent-ref move, and require another independent authorization before V3.2
```

## Current V3.2 implementation candidate pending ChatGPT review

ChatGPT Web accepted the corrected V3.1 documentation closeout
`bfe277e28c94d1c94854c3be65811d0f8b0dd045`; the permanent refs `main`,
`stable`, and `bootstrap/codex` were then atomically synchronized to that exact
SHA under separate user authorization. The user subsequently and explicitly
authorized `V3.2-only implementation`. Desktop Codex created
`task/v3-impact-analysis` directly from the fully verified permanent-ref SHA,
not from stale local permanent branches.

The V3.2 candidate adds only deterministic bounded forward/reverse impact
analysis over one caller-selected exact V3.1 graph build. Public immutable
contracts cover the exact request, typed node/edge candidates, traversal
orientation, finite depth/edge/node omissions, canonical digests, and the four
frozen hard bounds. The SQLite operation is read-only: it validates the exact
task, graph ID, graph digest, parser/runtime, persisted graph facts, and root
membership, then performs canonical bounded BFS with fixed adjacency/frontier
ordering, candidate deduplication, omission precedence, and exact candidate
counts. It never chooses a latest build, reads live source, changes a task,
persists an impact result, executes code, or emits a recommendation.

No migration, schema object, dependency, event type, raw-source path,
MCP/system behavior, model, Agent loop, delegation, deployment, experiment, or
V3.3/V4 contract was added. Migrations `0001_core.sql` through
`0006_code_graph.sql` and `pyproject.toml` remain byte-identical to the accepted
base.

A local pre-review audit of the initial pushed candidate
`3d55b5d1d76451e99abfd18701daf469163aff50` found three V3.2-only hardening
gaps before Web acceptance: oversized roots/edge-kind tuples were inspected
before their finite count ceilings; a missing graph could precede the exact
parser-runtime gate; and manually constructed `ImpactResult` values did not
reject inconsistent frontier-source depth/reachability or unsaturated limit
omissions. The linear correction performs count-first request validation,
restores foreign-scope then runtime then not-found precedence, and enforces the
graph-independent result invariants available from the frozen public fields.
Full edge-kind-aware visit verification still requires the exact persisted
graph and therefore remains an explicit validation duty for any future V3.3
consumer; an impact digest alone is not graph authorization.

After this correction, local exact CPython 3.11.15 verification passed the
combined V3.1/V3.2 focused suite `45/45`, the complete deterministic suite
`318` tests with the one existing Windows directory-link privilege skip, and
`compileall`. CPython 3.14.6 passed the same `45` focused tests with `29`
exact-runtime skips and the complete `318` tests with `30` skips including the
existing privilege fixture.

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
runtime_impact: read-only exact-build bounded forward/reverse graph traversal with canonical omissions and digests
storage_impact: none; V3.2 reads and verifies accepted schema-6 facts without persistence mutation
security_impact: finite bounded failures, exact task/build/digest/root binding, no latest fallback, no source read, no execution or recommendation
dependency_impact: none
migration_impact: none; 0001-0006 immutable
production_impact: none
known_environment_skip: one existing Windows directory-link privilege fixture; exact graph positive paths intentionally skip outside CPython 3.11.15
known_untested_path: trusted Linux review and maximum legal graph traversal timing have not yet run for this candidate
known_performance_path: accepted V3.1 immutable child-count triggers remain O(n^2) during graph build; V3.2 adds no write-path cost
known_consumer_requirement: any future V3.3 use of a supplied ImpactResult must verify edge-kind-aware visits and referenced facts against the exact persisted graph; result digest parity alone is insufficient
prior_candidate_commit: 3d55b5d1d76451e99abfd18701daf469163aff50
candidate_commit: exact scoped commit SHA supplied in the implementation-review handoff
remaining_work: task-branch push and exact-SHA ChatGPT implementation review
next_action: push only task/v3-impact-analysis and submit the exact V3.2 candidate; do not begin V3.3/V4, move permanent refs, deploy, or experiment
```

## Current V3.2 correction candidate pending ChatGPT review

ChatGPT Web completed read-only review of exact candidate
`98fa145181232648a218c97a17164abc1cc86730` under request
`implementation-v3.2-fix1-98fa14518123-2`. It verified the exact linear
ancestry from permanent-ref base `bfe277e28c94d1c94854c3be65811d0f8b0dd045`
through `3d55b5d1d76451e99abfd18701daf469163aff50`, reviewed the complete
V3.2 diff, and ran trusted Linux CPython 3.11.15 focused `45/45`, complete
`318/318` with zero skips, and `compileall`. The response returned no P0 or P2
finding, but requested one blocking P1 correction: `ImpactAnalysisRequest`
used overridable `len()` and iteration on tuple subclasses, so a hostile
subclass could report a legal count while carrying more than the frozen root
or edge-kind ceiling.

The Web-required V3.2-only correction reads request-root and edge-kind tuple
cardinality and contents through base `tuple.__len__` and `tuple.__iter__`
operations. Oversized inputs therefore fail before hostile subclass iteration
while preserving their established finite failure codes.

A separate Desktop follow-on audit applied the same count-first base-tuple
boundary to supplied `ImpactResult` visited-node, traversed-edge, and omission
tuples and the public result digest helper. It also found graph-independent
result invariants that could be strengthened without changing the frozen
contracts. The correction now requires every non-root traversal destination of
an admitted edge to be either a visited node at its minimum admitted depth or
an exactly counted, canonically anchored `node_limit` omission. This rejects
impossible manually constructed results while preserving the known V3.3
consumer requirement:
edge-kind-aware visit ordering, persisted direction, endpoints, and referenced
facts still require full recomputation against the exact verified graph.

Local exact CPython 3.11.15 verification now passes the combined V3.1/V3.2
focused suite `47/47`, the complete deterministic suite `320` tests with the
one existing Windows directory-link privilege skip, and `compileall`. CPython
3.14.6 passes the focused `47` tests with `29` exact-runtime skips, the complete
`320` tests with `30` skips including the existing privilege fixture, and
`compileall`. No migration, schema object, dependency, storage write, event,
MCP/system behavior, model, Agent loop, delegation, deployment, experiment,
V3.3, or V4 behavior was added. Migrations `0001_core.sql` through
`0006_code_graph.sql` and `pyproject.toml` remain byte-identical to the accepted
base. The Web review was read-only: the task ref remained at
`98fa145181232648a218c97a17164abc1cc86730`, permanent refs remained at
`bfe277e28c94d1c94854c3be65811d0f8b0dd045`, `experiment/v1` remained at
`76ce55a65522a8adf75304de76404394ae784bca`, and no repository write or ref
movement occurred.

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
runtime_impact: deterministic read-only exact-build bounded forward/reverse impact traversal
storage_impact: none; accepted schema-6 facts remain read-only and no persisted result is added
security_impact: non-overridable count-first tuple bounds, exact task/build/digest/root binding, finite failures, no latest/source/execution/recommendation
migration_impact: none; 0001-0006 immutable
dependency_impact: none
production_impact: none
known_environment_skip: one existing Windows directory-link privilege fixture; exact graph positive paths skip outside CPython 3.11.15
known_untested_path: trusted Linux review of the new correction SHA and maximum legal graph traversal timing remain pending
known_consumer_requirement: V3.3 must recompute and verify any supplied ImpactResult against the exact persisted graph; digest parity alone is insufficient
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
remaining_work: finish transaction artifacts, commit and push only the task branch, then obtain exact-SHA ChatGPT implementation review
next_action: submit the new linear V3.2-only correction SHA; do not begin tracked V3.3/V4, move permanent refs, deploy, or experiment
```

## Current V3.2 implementation accepted; documentation closeout pending

ChatGPT Web accepted exact final V3.2 implementation
`06e7329764dbdcb7616bda311bc411bb8c03d7a7` under the complete matching request
`implementation-v3.2-fix2-06e7329764db-3`. The exact parent is
`98fa145181232648a218c97a17164abc1cc86730`; the exact implementation base is
the accepted V3.1 closeout and permanent-ref state
`bfe277e28c94d1c94854c3be65811d0f8b0dd045`. The response returned
`implementation_review_status: accepted` with no P0, P1, or P2 findings.

Authoritative trusted Linux verification used CPython 3.11.15 and passed the
combined V3.1/V3.2 focused suite `47/47`, the complete deterministic suite
`320/320` with zero skips, and `compileall`. The Web review was read-only and
performed no repository write or ref movement. The prior review of
`98fa145181232648a218c97a17164abc1cc86730` under
`implementation-v3.2-fix1-98fa14518123-2` remains historical
`changes-requested` evidence for the closed tuple-subclass hard-bound finding;
it is not the final acceptance transition.

The accepted implementation provides deterministic bounded forward/reverse
impact traversal over one exact V3.1 graph. It preserves canonical roots,
frontier and adjacency order, edge-before-node admission, candidate
deduplication, exact omission counts and precedence, reverse traversal
orientation, exact digests, and finite hard bounds. The final correction makes
tuple cardinality and iteration non-overridable at public request/result
boundaries and requires every admitted non-root destination to be a visited
node at its minimum admitted depth or an exactly counted, canonically anchored
`node_limit` omission.

Local exact CPython 3.11.15 verification passed focused `47/47`, complete `320`
with the one existing Windows directory-link privilege skip, and `compileall`.
CPython 3.14.6 passed focused `47` with `29` exact-runtime skips, complete `320`
with `30` skips including that privilege fixture, and `compileall`. The
transaction fixture passed baseline `45/45`, modified `47/47`, rollback
`45/45`, and exact tracked-byte restoration. `git diff --check`, the exact
four-file implementation allowlist, unchanged `pyproject.toml`, `server.py`,
and migrations `0001` through `0006`, negative-capability scans, and local
`git fsck --full` passed. The four locally reported dangling blobs pre-existed
this candidate and are object-store metadata, not implementation corruption.

V3.2 adds no schema object, migration, dependency, storage write, persisted
impact result, event type, live-source read, latest-build fallback, execution,
recommendation, MCP transport, Tool Broker, model, Agent loop, delegation,
deployment, experiment, V3.3, or V4 behavior. Schema version remains `6`, and
migrations `0001_core.sql` through `0006_code_graph.sql` remain immutable.
Maximum legal graph traversal timing is still unmeasured. The accepted V3.1
immutable child-count triggers remain quadratic on the graph-build write path;
V3.2 adds no write-path cost. Any future V3.3 use of a supplied `ImpactResult`
must recompute and compare the complete result against the exact persisted
graph; digest equality alone is insufficient.

This candidate records the accepted implementation in documentation only. Its
own commit SHA is intentionally absent because a Git commit cannot contain its
own identity. The exact closeout candidate SHA must be reported externally
after commit creation. Closeout review remains pending; `main`, `stable`, and
`bootstrap/codex` remain at `bfe277e28c94d1c94854c3be65811d0f8b0dd045`,
`experiment/v1` remains frozen at
`76ce55a65522a8adf75304de76404394ae784bca`, and no merge, permanent-ref move,
deployment, or experiment has occurred.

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

## Current V3.3 implementation candidate pending ChatGPT review

The user authorized continued staged development under the accepted V3 plan,
which activated only the next V3.3 mechanical bounded code-context slice after
the separately accepted V3.2 closeout and permanent-ref synchronization. The
exact implementation base is
`8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1`, directly verified as the current
`origin/main`, `origin/stable`, and `origin/bootstrap/codex` state before the
task branch was created. The tracked V3.2 closeout text remains its historical
candidate-time snapshot; the exact accepted Web response and verified remote
refs are the live source of truth for this base transition.

V3.3 adds the separate schema-1 `CodeContextPacket` and its frozen request,
candidate, exact tagged item variants, omission, fact payload, digest, and
bound contracts. `SQLiteStorage.build_code_context(...)` reads one exact
verified schema-6 graph in a single consistent transaction. It accepts either
one fully replayed V3.2 `ImpactResult` or one sorted explicit-symbol set,
constructs only the closed root/node/relationship/file-span candidate surface,
deduplicates with the frozen node/edge/span keys, and emits the longest
canonical prefix that fits item and complete-wrapper byte bounds. Mandatory
roots never degrade into an empty packet; optional item limits precede byte
limits; packet bytes use exact compact sorted-key UTF-8 JSON and a stable
`byte_count` fixed point.

Supplied impact results are rebuilt from their exact direction, edge kinds,
limits, roots, task, graph ID, and graph digest over the same verified graph.
The complete `ImpactResult` must compare equal; digest equality alone is not
accepted. Relationship items always retain persisted edge orientation outside
the fact JSON, including reverse traversal. Explicit-symbol relationship facts
use `direction:"none"`, and caller-ranked roots do not implicitly expand the
explicit edge set.

The focused V3.1/V3.2/V3.3 suite passes `62/62` on exact CPython 3.11.15. The
complete deterministic suite executes `335` tests with the one existing
Windows directory-link privilege skip, and `compileall` passes. CPython 3.14.6
passes the same `62` focused tests with exact-runtime/storage skips and the
complete `335`-test suite with those skips plus the existing privilege fixture.
Independent contract and algorithm audits found one pre-candidate factory
tuple-bound issue and one tag-to-`NodeRef` invariant gap; both were corrected
with regression coverage, and the final audits report P0/P1/P2 all zero.

V3.3 adds no migration, table, index, trigger, dependency, persisted context
packet, event type, source read, filesystem scan, latest-build fallback,
execution, recommendation, MCP transport, Tool Broker, model, Agent loop,
delegation, deployment, experiment, V4, or post-V3 behavior. Schema version
remains `6`; migrations `0001_core.sql` through `0006_code_graph.sql`,
`pyproject.toml`, and `server.py` remain byte-identical to the exact base.
Maximum legal V3.3 candidate and packet timing remains unmeasured; the accepted
V3.1 graph-build child-count triggers remain the known quadratic write path.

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
storage_impact: none; schema-6 snapshot/graph facts are read in one consistent transaction and no context result is persisted
security_impact: count-first public bounds, exact impact replay, closed candidate construction, canonical prefix limits, no source/latest/execution/model behavior
dependency_impact: none
migration_impact: none; 0001-0006 immutable
production_impact: none
known_environment_skip: one existing Windows directory-link privilege fixture; exact graph positive paths skip outside CPython 3.11.15
known_untested_path: trusted Linux review and maximum legal 10,000-candidate/262,144-byte timing remain pending
known_performance_path: accepted V3.1 immutable child-count triggers remain O(n^2) during graph build; V3.3 prefix selection is O(candidate-count)
candidate_commit: exact scoped commit SHA supplied in the implementation-review handoff
remaining_work: finalize transaction evidence, commit and push only task/v3-code-context, then obtain exact-SHA ChatGPT Web review
next_action: submit the exact V3.3 candidate through Coding Tools MCP VPS; do not begin post-V3 MCP/Tool Broker implementation, V4, deployment, or experiments before V3.3 acceptance and a separate accepted plan
```
## Current V3.3 implementation accepted; documentation closeout pending

The accepted V3.2 documentation-only closeout is
`8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1` under request
`closeout-v3.2-8a25c83c6104-1`. The permanent refs `main`, `stable`, and
`bootstrap/codex`
were atomically normalized to that exact SHA under
`permanent-ref-v3.2-normalize-8a25c83-1` and remain
there. Continued staged development activated only V3.3, and
`task/v3-code-context` was created directly from that exact permanent-ref state.

ChatGPT Web accepted exact V3.3 implementation
`fd9489e6c689bea04e3c143680ff01f53a583d94`, whose exact parent is
`8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1`, under complete matching request
`implementation-v3.3-fd9489e6c689-1`. The response returned no P0,
P1, or P2 findings. Trusted Linux CPython 3.11.15 passed focused `62/62`;
bounded full partitions totalled `404/404` with zero skips, and `compileall`
passed. The Web environment explicitly reported that the local handoff's single
`335`-test full-suite shape was not reproducible there. The review was
read-only: no repository write, ref movement, system or MCP change, deployment,
or experiment occurred.

The accepted implementation provides the independent schema-1
`CodeContextPacket` and frozen `CodeContextRequest`, candidate, exact tagged
node/relationship/file-span item, omission, fact payload, and digest contracts.
It rebuilds every supplied `ImpactResult` over the same exact graph and requires
complete equality. Explicit-symbol input remains closed; roots keep caller rank
but do not implicitly expand the explicit edge set. Node, edge, and span
deduplication and ordering are exact. Mandatory roots cannot degrade into an
empty packet, optional item bounds precede byte bounds, and `byte_count` covers
the complete canonical wrapper through a stable fixed point.

`SQLiteStorage.build_code_context(...)` reads and verifies one caller-selected
schema-6 graph in one consistent transaction. It performs no latest lookup,
nested public read, source or filesystem scan, storage write, event append,
execution, recommendation, prompt construction, model call, or Agent
continuation. Relationship items preserve persisted outer orientation even for
reverse impact input.

Local exact CPython 3.11.15 verification passed focused `62/62`, complete `335`
with the one existing Windows directory-link privilege skip, and `compileall`.
CPython 3.14.6 passed focused `62` with `39` exact-runtime/storage skips,
complete `335` with `40` skips including the privilege fixture, and
`compileall`. The implementation transaction fixture passed baseline `47/47`,
modified `62/62`, rollback `47/47`, and exact restoration of all `74` original
tracked bytes while removing both new V3.3 files. Exact allowlist, immutable
migrations `0001` through `0006`, unchanged `pyproject.toml` and `server.py`,
schema/FK, negative-capability, independent audit, diff, and local fsck checks
passed. Four local dangling blobs pre-existed the candidate.

V3.3 adds no schema object, migration, dependency, persisted context packet or
result, event type, source read, latest fallback, MCP transport, Tool Broker,
model, Agent loop, delegation, deployment, experiment, post-V3 slice, or V4
behavior. Schema remains `6`. Maximum legal
10,000-candidate/262,144-byte timing remains unmeasured. Accepted V3.1
child-count triggers remain quadratic on graph-build writes; V3.3 prefix
selection is O(candidate-count).

This candidate records the accepted implementation in documentation only. Its
own commit SHA is intentionally absent because a Git commit cannot contain its
own identity. The exact closeout candidate SHA must be reported externally
after commit creation. Closeout review remains pending; permanent refs remain
at `8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1`, `experiment/v1` remains frozen at
`76ce55a65522a8adf75304de76404394ae784bca`, and no merge, permanent-ref move,
deployment, or experiment has occurred.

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

## Current post-V3 execution-plane plan accepted; E0 closeout pending review

The preceding V3.3 section is the exact candidate-time snapshot embedded in the
accepted closeout. ChatGPT Web accepted closeout
'3a5cb39c2d7cd72272a10ce06079eb3d65146eb6' under
'closeout-v3.3-3a5cb39c2d7c-1' with no P0, P1, or P2 findings. Trusted Linux
CPython 3.11.15 passed focused 62/62, exact unique full 335/335 with zero
skips, and compilation of 50 Python files.

Coding Tools MCP VPS atomically normalized 'main', 'stable', and
'bootstrap/codex' from '8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1' to the accepted
closeout under 'permanent-ref-v3.3-normalize-3a5cb39-1'.
'task/v3-code-context' is retained at the same closeout;
'task/v3-impact-analysis', 'task/v3-code-graph', and 'experiment/v1' remain at
their accepted frozen identities. No deployment or experiment occurred.

The user subsequently delegated staged development through the first usable
release. Desktop Codex created 'task/post-v3-execution-plane-plan' directly
from exact accepted base '3a5cb39c2d7cd72272a10ce06079eb3d65146eb6'.
The active documentation-only candidate is
'docs/exec-plans/active/post-v3-execution-plane.md'.

The candidate freezes E1 transport-free Tool Broker state/schema, E2 fixed
Coding Tools MCP VPS adaptation and authoritative catalog drift gate, E3
authenticated inbound read-only Gateway MCP, E4 durable local task-write
receipts plus one-use human-approved mutation with unknown-outcome fences, and
E5 isolated canary/compatible rollback/first restricted release. It stores no
raw tool arguments/results or credentials,
performs no automatic retry/replay, and does not combine V4 delegation.

This planning task changes documentation only. It adds no runtime source, test,
migration, dependency, listener, network execution, model, Agent loop,
delegation, deployment, experiment, or production Coding Tools MCP change.

Three independent final read-only audits converged on the exact execution-plan
snapshot with SHA-256
`50290899b89273ccd23eb0cc2ba8d892277e805261786887e5c7e4331a428e54` and
reported `P0=0`, `P1=0`, and `P2=0`. Contract/SQLite/recovery,
MCP/OAuth/protocol/release, and repository/state consistency are closed for
the E0 candidate. The exact seven-document allowlist, strict UTF-8 and
Markdown-fence checks, and `git diff --check` also pass.

The final documentation transaction uses three independent archive copies.
Exact CPython 3.11.15 baseline, modified, and rollback copies each pass the
complete `335`-test suite with the one existing Windows directory-link
privilege skip and pass `compileall`. The executable rollback restores all
`76` baseline tracked paths byte-for-byte, removes the newly added plan file,
and leaves the separate modified artifact unchanged. Runtime/source/tests,
migrations, `pyproject.toml`, and `server.py` remain identical to the accepted
base; `git fsck --full` exits zero with only four pre-existing dangling blobs.

ChatGPT Web reviewed exact initial E0 candidate
`3fbf56ea3ad0896d9c246f75c209652a6a039408` under request
`plan-review-post-v3-e0-3fbf56ea3ad0-1`. Identity, documentation-only scope,
contract/SQLite/recovery, E4 approval/idempotency, and E5 release gates passed,
but the response was `changes_requested` with `P0=0`, `P1=1`, and `P2=0`.
Finding `modern-cache-hints-must-be-required` requires modern
`2026-07-28` catalog pages to contain nonnegative-integer `ttlMs` and exact
`public`/`private` `cacheScope`; missing fields are `catalog_malformed`, while
explicit `ttlMs=0` remains current-gate-only and legacy behavior remains
unchanged. Trusted Linux exact CPython 3.11.15 passed four disjoint partitions
totalling `335/335` with zero skips and passed `compileall`.
Desktop fix1 transaction verification passed exact CPython 3.11.15 baseline,
modified, and rollback copies at `335` tests each with the one existing Windows
privilege skip; all three passed `compileall`, and rollback restored all `77`
baseline paths byte-for-byte while retaining the modified artifact.

The linear correction is exact commit
`3e7c03438962ff6299b7a4f2f3d978619e0a74a8`, whose parent is the initial
candidate. ChatGPT Web accepted it under matching request
`plan-review-post-v3-e0-fix1-3e7c03438962-1`. The response verified the exact
branch, commit, parent, tree, three-file correction, full-index diff SHA-256,
corrected plan SHA-256
`57d871b59e4de189587a457b062210d041402a315e0bdf9f184eb7dbf68ed969`,
plan blob `87f25a81a0ce557f84c2aed670d64fc40ed6dd72`, and correction
diff SHA-256
`b36f6d9c79a3a5cf21c35a50d36da12e7fdd33448311c40441647c768e392d8b`.
It closed the prior finding and reported `P0=0`, `P1=0`, and `P2=0` with
`plan_review_status: accepted`.

Web did not rerun the test suite because a temporary archive command was
blocked before execution. It requested no elevated permission and independently
verified that runtime source, tests, migrations, dependency metadata, and the
server entry point are Git-object-identical to the previously reviewed
candidate. The review performed no repository write, ref movement, system/MCP
change, deployment, experiment, or E1 implementation.

This linear child records the accepted plan in documentation only and prepares
exact-SHA E0 closeout review. Its own not-yet-created commit identity is
intentionally absent. Permanent refs remain at the accepted V3.3 closeout;
the separate permanent-ref operation, E1 activation, live canary/deployment,
experiment, and V4 gates remain unchanged.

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
security_impact: freezes digest-only audit, at-most-once dispatch fencing, outcome_unknown recovery, credential separation, fixed endpoint, catalog drift, one-use mutation approval, and no replay
dependency_impact: none in E0; accepted E2 design permits exact mcp==2.0.0 only after its dependency gate
migration_impact: none in E0; accepted E1/E4 design proposes additive schema 7/schema 8
production_impact: none
known_environment_skip: one existing Windows directory-link privilege fixture
known_open_gate: exact documentation-only closeout review followed by a separately authorized permanent-ref operation
remaining_work: verify, commit, and push the documentation-only closeout; obtain exact-SHA closeout acceptance; then request the named permanent-ref operation
next_slice_after_closeout: e1-transport-free-tool-broker
next_action: submit the externally reported exact closeout SHA for ChatGPT Web review; do not move refs or begin E1 before closeout acceptance and permanent-ref normalization
~~~

## Current post-V3 E0-R plan accepted; documentation closeout pending ChatGPT review

The preceding post-V3 E0 section is the exact candidate-time snapshot embedded
in documentation closeout
`5c347341fdbfd70d731de1e1c2598368f38a16d3`. ChatGPT Web subsequently accepted
that closeout. Under the user's separately named authorization, operation
`permanent-ref-post-v3-e0-normalize-5c34734-1` atomically normalized `main`,
`stable`, `bootstrap/codex`, and the retained
`task/post-v3-execution-plane-plan` ref to that exact SHA. Desktop read-only
remote verification reconfirmed the four identities; `experiment/v1` remains
frozen at `76ce55a65522a8adf75304de76404394ae784bca`. No deployment or experiment
occurred.

Desktop Codex began the previously staged E1 transport-free Tool Broker in a
local worktree on `task/post-v3-tool-broker`, but paused before any commit or
push when the user requested an authority-model difference review. The local
work contains useful execution-core contracts, schema-7 draft storage, Broker,
offline fake, and tests, but it also implements the prior E0 authority meanings
and retains unresolved independent audit findings. It is not an implementation
candidate. That dirty worktree is now a read-only salvage source and remains
untouched by E0-R.

ChatGPT Web's architecture review distinguished the sole reasoning Agent from
runtime policy authority and concluded that E0-R must precede E1. The user then
explicitly authorized only the documentation-only E0-R authority rebaseline.
Desktop created `task/post-v3-authority-rebaseline` in a separate clean worktree
directly from the fresh remote `bootstrap/codex` full SHA above.

The accepted E0-R plan adds `ADR-0003` and
`docs/exec-plans/active/post-v3-execution-authority-rebaseline.md`. The candidate
freezes the user as authority source, Harness as the sole positive runtime
Policy Authority, and each `TaskCapabilityLease` as one immutable grant/version
whose current effectiveness comes from a finite append-only lifecycle and one
exact-head-CAS selector. Authority is a bounded tuple of only enforceable coarse
task/target/whole-root capability-resource digests. Monotonic high-water-clamped
authority time prevents clock rollback from reviving expiry. It also supplies
the exact `issued_at`/`not_before` for every new version. A never-issued family
has zero head rows; the expected-absence sentinel is not persisted. Nonempty
tuple and bounded-future-expiry validation precedes the total disjoint grant/
restrict/renew/replace classifier, while typed revoke creates no version.
Completed grant receipts distinguish selected immutable history from currently
effective authority; later replay observations are separate immutable facts,
and conflict/replay observations commit atomically with their linked denial
facts after the failed authority transaction rolls back.

Request/tool-binding/authorization/admission evidence remains distinct. Current
authentication, revocation, negative confinement, and ownership precede receipt
or missing-grant disclosure. `DispatchClaim`, `SessionOwnerClaim`, and
`SessionRootFence` fence execution without granting authority; a committed
dispatch covers no new I/O. Deterministic containment is an exact-bound internal
stop/narrow path. Any head change or trusted-time expiry that leaves an active
operation's exact required grants uncovered triggers it, including a grant-
removing mixed `replace`; restoring reissue cannot cancel a committed request.
ChatGPT Web/Mobile alone sequences progress-before-escalation.
Future E4 task creation uses a one-use `ProjectTaskCreateGrant` bound to the
canonical create request and grants no task/descendant Tool capability. Coding
Tools may only narrow or reject. OAuth identity, caller/model text, catalog
metadata, adapter output, backend permission mode, and OS privilege cannot mint
or expand authority.

The accepted E0 execution reliability design remains the salvage foundation:
finite invocation state, read-first idempotency, at-most-once dispatch,
append-only audit, raw-data non-persistence, `outcome_unknown`, `DispatchClaim`
and session ownership/lifetime fencing, crash recovery, fixed endpoint, wrapper
allowlists, mutation fences, sessions,
canary, and rollback. E0-R supersedes only the old positive-authority meanings
of OAuth scope supersets, local policy, and universal one-use mutation approval.

The retained operational fencing is renamed before schema 7:
`DispatchClaim` owns one already-authorized worker, `SessionOwnerClaim` owns a
sticky session worker, and `SessionRootFence` bounds session lifetime. None is a
task capability lease or authority source.

This candidate changes documentation only. Exact CPython 3.11.15 baseline
verification passed all `335` discovered tests with the one existing Windows
directory-link privilege skip, and baseline `compileall` passed. It changes no
runtime source, tests, migrations, dependency metadata, server, E1 WIP, MCP or
system configuration, deployment, experiment, model/Agent loop, delegation, or
production Coding Tools service.

Initial independent audits reported no P0 and drove the integrated authority
rewrite. Round-two provenance is `P0=0, P1=0, P2=0`; contract/security round-two
precision findings for clock monotonicity, lifecycle/CAS, receipt observations,
operational names, HMAC observation, denial audit, containment, and create-
request binding have been corrected. Security/provenance round three are
zero-finding; the contract round-three classifier/late-revoke precision findings
were corrected. The next frozen snapshot passed contract and security with
`P0=0, P1=0, P2=0`; provenance's only `P2` was the spelling mismatch between
`observed-expired` and frozen identifier `expired_observed`. The two prose sites
now use the exact frozen identifier.

The first post-record commit-snapshot audit then reported provenance
`P0=0, P1=0, P2=0`, contract `P0=0, P1=1, P2=3`, and security
`P0=0, P1=1, P2=0`. It found the active-version classifier domain, expected-
absence representation, ADR receipt action list, conflict/replay observation-
denial atomicity, and mixed-replacement containment trigger incomplete. The
current snapshot rejects empty or non-time-valid versions before classification,
keeps `empty` nonpersisted, covers all seven user actions with one receipt
contract, commits conflict/replay observation-denial pairs atomically, and
derives containment from result/current authority coverage. The final post-
correction audit over one exact six-file hash set reports
`P0=0, P1=0, P2=0` in all three tracks.

The final transaction materializes independent baseline, modified, and rollback
copies. Exact CPython 3.11.15 passes all `335` tests in each copy with the one
existing Windows directory-link privilege skip, and all three compilation runs
exit zero. The executable rollback returns `ROLLBACK_APPLIED`, restores all `77`
accepted-base tracked paths byte-for-byte with no missing or mismatched path,
removes both candidate-added documents, and leaves the separate modified
artifact changed. The ignored final artifacts retain exact commands, literal
results, exit statuses, hashes, complete candidate diff, and rollback evidence.

ChatGPT Web accepted exact plan candidate
`0d1aa2b6239485ccc28ffaaba344ee0a2cd9879f` under request
`plan-review-e0r-0d1aa2b62394-1` with `P0=0, P1=0, P2=0`. It independently
verified the exact parent, tree, task ref, six-file allowlist, diff check, and
zero runtime/test/migration/dependency/server diff. The accepted response also
confirmed the KEEP/ADAPT/REMOVE/ADD E1 salvage sequence and that the dirty E1
worktree remains read-only.

The plan acceptance does not authorize permanent-ref movement, E1 recovery,
E2+, deployment, experiment, V4, or Coding Tools MCP changes. This final
section now records the documentation-only closeout candidate; its own future
commit identity is intentionally absent until commit creation.

~~~text
change_origin: codex-bootstrap
closeout_scope: documentation-only
required_planning_base: 5c347341fdbfd70d731de1e1c2598368f38a16d3
closeout_required_parent: 0d1aa2b6239485ccc28ffaaba344ee0a2cd9879f
branch: task/post-v3-authority-rebaseline
authorization_scope: e0r-documentation-only
plan_scope: e0r-single-policy-authority-documentation-only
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
salvage_source: task/post-v3-tool-broker-read-only-local-wip
experiment_eligible: false
deployed: false
runtime_impact: none; documentation-only closeout candidate
storage_impact: none; accepted schema remains 6 and migrations 0001-0006 remain immutable
security_impact: freezes one positive Harness authority, immutable grant/head evidence, monotonic authority time, atomic conflict/denial facts, result-based containment, no automatic escalation, and enforcement-only Coding Tools
dependency_impact: none
migration_impact: none
production_impact: none
known_environment_skip: one existing Windows directory-link privilege fixture
remaining_work: exact-SHA documentation closeout review, separately authorized permanent-ref normalization, and separate replacement-E1 authorization
next_action: verify, commit, and push this closeout candidate, then submit its exact SHA; do not move refs or resume E1
~~~

## Current replacement-E1 fourth correction pending ChatGPT Web review (2026-08-13)

The user explicitly authorized replacement-E1-only implementation preparation
after the accepted E0-R authority rebaseline. Desktop Codex created the clean
`task/post-v3-tool-broker-authority` branch from the freshly verified remote
`bootstrap/codex` SHA `b25cc7c476a76609b4051231a8da7a304d22c341`.

The documentation-only activating candidate is
`docs/exec-plans/active/post-v3-tool-broker-authority.md`. The first candidate
was `ca045b97202aea50acd60b33b0baa2f83195f047` and received
`plan-review-replacement-e1-ca045b97202a-1` with P0=0, P1=4, P2=1. Its first
linear correction is `e5153e5bc0abe64595306634b90d1381efceafd9`; the fixed Web
rereview `plan-review-replacement-e1-fix1-e5153e5bc0ab-1` returned
`changes_requested` with P0=0, P1=6, P2=1. The second correction
`8ecb25dd7317636dcae6007cc9126ba6e9495761` was reviewed under
`plan-review-replacement-e1-fix2-8ecb25dd7317-1`; Web returned
`changes_requested` with P0=0, P1=2, P2=2.

The third correction `2d920e57adb32eaab941b2d60ffb80b1d8770841` was then
reviewed under `plan-review-replacement-e1-fix3-2d920e57adb3-2`. Web verified
the exact commit object, parent, tree, and five-file allowlist, and returned
`changes_requested` with P0=0, P1=1, P2=1: the aggregation full/delta/saturation
identity was still contradictory, and the handoff used a working-tree plan hash
instead of the committed Git-blob hash.

The current fourth-correction candidate closes those two findings. It additionally
freezes one stable aggregation identity across full/delta/saturation rows,
defines terminal saturation and generic external response semantics, and restores
the complete local Tool-event payload and parent chain. The prior semantic-digest,
event-payload, digest-only denial, DispatchClaim, and lease-wording corrections
remain intact: it freezes the complete schema-7 semantic-digest registry and exact payloads for
all six reserved Harness event types; removes raw `operation_task_id` from the
digest-only authority-block table and verifies its event task through the
canonical task digest; freezes `claimed_at` to dispatch authorization time and
`dispatch_claim_expires_at=claimed_at+660 seconds`; and removes the unsupported
lease-version task-version claim. It retains the no-placeholder FK ordering,
separate lifecycle/denial events, typed receipt/authorization/principal-binding
restart evidence, request-digest containment parity, focused test allowlist,
one-clock terminal/recovery algorithm, independent selected-head-expiry proof,
literal trigger attachment map, and evidence original-record XOR matrix.

The planned E1 slice activates only the deterministic offline `offline.echo` read-only
binding. Mutating, session, process, workload-network, task-create, MCP
transport, E2+, deployment, experiment, V4, model, Agent-loop, delegation, and
production Coding Tools changes remain disabled. The old dirty
`task/post-v3-tool-broker` worktree remains untouched read-only salvage.

The candidate correction changes no runtime source, migration, dependency,
server, production configuration, permanent ref, experiment ref, or deployed
service. The baseline and modified documentation-only candidate at predecessor
`8ecb25dd7317636dcae6007cc9126ba6e9495761` passed CPython 3.11.15's
335-test suite with one existing Windows directory-link privilege skip and
compileall. The next exact-SHA Web plan review is pending; implementation
remains unstarted.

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
known_environment_skip: one existing Windows directory-link privilege fixture
remaining_work: validate, commit/push, and submit the fourth correction for the next exact-SHA Web plan review using committed Git-blob identity, then implementation only after acceptance
next_action: submit the next exact committed-blob plan SHA after one linear documentation-only commit; do not create migration 7 before acceptance
~~~

## Current replacement-E1 local implementation candidate (2026-08-16, authoritative)

The user cancelled ChatGPT Web review as a development gate and directed the
existing plan to continue locally through E4 without intermediate Web or user
approval gates. This section is authoritative for current work; the pending-
review section above remains historical audit context.

Slices A-C are complete in the uncommitted
`task/post-v3-tool-broker-authority` worktree:

- Slice A provides the closed deterministic authority and Tool contracts,
  canonical digests, finite matrices, and exact event contracts.
- Slice B adds immutable `0007_tool_invocations.sql`, schema-7 SQLite readiness,
  authority/denial/admission/Tool transactions, DispatchClaim fencing and
  recovery, trusted-time high water, and containment facts while preserving
  migrations 0001-0006.
- Slice C provides the transport-free Tool Broker and deterministic offline
  providers. Its real read-only `offline.echo` vertical path crosses
  AuthorityService, SQLite prepare/dispatch claim, a single post-commit adapter
  entry, and terminal persistence. The path uses exact 45-key Tool events and
  parent chaining, does not replay the adapter, and persists no raw arguments or
  results.

Slice D is complete locally. It owns factual documentation, deterministic
concurrency/crash verification, schema-7 semantic reopen checks, containment
producers, the authority trust boundary, and transaction artifacts. The E1
candidate remains local; there is no remote push before E4 completion.

The accepted permanent refs remain at the E0-R documentation state
`b25cc7c476a76609b4051231a8da7a304d22c341` with schema 6. The unmerged local
candidate is schema 7. After Slice D the same linear local work continues into
E2, E3, and E4; those slices are authorized next but are not yet implemented.
Remote push and VPS delivery wait for verified E4 completion. E5 and V4 remain
inactive, and no dependency, deployment, experiment, model/Agent loop,
delegation, permanent-ref movement, or production-service modification is
present.

~~~text
change_origin: codex-bootstrap
required_base: b25cc7c476a76609b4051231a8da7a304d22c341
branch: task/post-v3-tool-broker-authority
implementation_scope: replacement-e1-through-e4-continuous-local-build
implementation_authorized: replacement-e1-through-e4
implementation_present: true
candidate_commit: pending-local-commit-after-final-d-check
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
known_environment_skip: one existing Windows directory-link privilege fixture
remaining_work: implement and verify E2, E3, and E4 locally, then push and perform VPS delivery once
next_action: begin E2 fixed Coding Tools MCP VPS adapter on the same linear local branch; no remote push until E4
~~~

## Current E2 fixed Coding Tools MCP VPS adapter complete locally (2026-08-16, authoritative)

Replacement E1 remains sealed at local commit
`053f93d3b340c382e3830d99b22f4210dbd33538`. E2 is now implemented and
verified in the same unpushed task branch.

E2 adds the exact direct dependency `mcp==2.0.0`, four platform-specific
hash-complete locks, direct-package license/artifact/import/vulnerability
records, and offline-install evidence. SDK, HTTP, Pydantic, ASGI, and related
imports remain isolated from Core, storage, and Broker code. The fixed adapter
accepts only `https://mcp.oceanode.space/mcp`, explicit legacy or modern
profiles, POST-only zero-retry transport, validated public IPs with original
Host/TLS SNI and peer-IP verification, in-memory bearer injection, strict
bounded JSON/SSE handling, and no profile fallback or continuation loop.

The reviewed local policy exposes twelve read-only E3 wrappers and reserves
four E4 wrappers. The fixed service connection is control-plane egress and no
wrapper receives `coding.network.outbound` merely for using it. Catalog
observation consumes every page and binds exact server/tool/schema/policy
facts. One `CodingToolsDispatchPlan` now proves the catalog tool, schema-2
binding, and canonical argument projection at Broker prepare and again in the
active dispatch session. Unmapped required fields, schema/type drift, catalog
lock drift, forged correlation facts, and stale observations fail closed.

The normalized result path supports all six frozen content variants, any
JSON-valued structured content, local output-schema validation, exact HTTP /
JSON-RPC/session correlation facts, complete nonexecution protocol errors,
`input_required` as outcome unknown with no continuation, and bounded unknown
outcomes for timeout, cancellation, session loss, malformed/oversize response,
redirect, 5xx, disconnect, and ID mismatch. Duplicate or recovered terminal
receipts never replay `tools/call`.

The deterministic E2 focused suite passes 130/130. The complete repository
suite passes 549 tests with one existing privilege-dependent Windows directory
link skip. Compileall and `git diff --check` pass. A close/reopen schema-7 probe
reports database reachable, WAL, an empty `PRAGMA foreign_key_check`, and the
expected aggregate 48 tables / 94 indexes / 140 triggers. A built wheel includes
the three Coding Tools modules and both packaged policy/catalog JSON resources.

The committed catalog lock intentionally remains
`unobserved_fail_closed`. Production dispatch therefore remains closed until a
separate deployment-time owner-controlled catalog capture and lock replacement
is reviewed. No real VPS call, deployment, experiment, production change,
permanent-ref movement, E5, or V4 work occurred. E3 is next; E4 follows under
the E0-R authority semantics without a second per-invocation approval authority.

~~~text
change_origin: codex-bootstrap
required_base: b25cc7c476a76609b4051231a8da7a304d22c341
branch: task/post-v3-tool-broker-authority
implementation_scope: e2-fixed-coding-tools-vps-adapter
implementation_authorized: replacement-e1-through-e4
implementation_present: true
candidate_commit: pending-local-e2-commit
e1_commit: 053f93d3b340c382e3830d99b22f4210dbd33538
e2_status: complete-local-verification
e3_status: authorized-next-not-started
e4_status: authorized-after-e3-not-started
schema_status: local-candidate-schema-7; migrations-0001-through-0007-immutable
dependency_impact: exact-direct-pin-mcp-2.0.0-with-four-hash-locks
catalog_lock_state: unobserved_fail_closed
runtime_impact: fixed bounded outbound adapter implemented; production dispatch disabled by packaged lock
storage_impact: no new migration; E2 persists only existing schema-7 bounded outcome facts
security_impact: fixed endpoint, validated-IP TLS transport, zero retry/fallback/continuation, exact catalog/projection/correlation gates
focused_tests: 130 passed
complete_tests: 549 passed; 1 existing Windows privilege skip
package_verification: wheel-built-with-policy-and-catalog-data
remote_push_status: not-started-until-e4-complete
review_status: local-development-continuing-to-e4
implementation_review_status: local-e2-sealed-e3-starting
merge_status: unmerged
permanent_ref_state_sha: b25cc7c476a76609b4051231a8da7a304d22c341
experiment_eligible: false
deployed: false
remaining_work: implement and verify E3 and E4, run the final E1-E4 seal, then push only the task branch
next_action: create the local E2 commit without pushing, then implement inbound read-only Gateway MCP E3
~~~

## Current E3 and E4 execution plane complete locally (2026-08-16, authoritative)

The continuous replacement-E1 through E4 implementation is complete in the
`task/post-v3-tool-broker-authority` worktree. E1 remains sealed at
`053f93d3b340c382e3830d99b22f4210dbd33538`; E2 remains sealed at
`1dcd3b1a83eeb81c490460eca9cf05de9409d79e`. The E3/E4 candidate is awaiting
its final scoped commit and task-branch-only push.

E3 adds the inbound modern MCP Gateway composition with a fixed RFC 7662 mTLS
introspection transport, strict Host/Origin/body/header/JSON bounds, fresh
opaque-token verification, exact project/task/scope confinement, deterministic
OAuth challenges, and a frozen fifteen-tool read-only allowlist. Gateway task
and event reads now persist schema-8 local-operation authorization facts in the
same transaction as monotonic authority-time advancement, closing the prior
clock-rollback gap. The real scripted vertical crosses GatewayService,
ToolBroker, CodingToolsAdapter, catalog verification, and SQLite without
persisting raw arguments or results.

E4 adds immutable `0008_tool_mutation_authorization.sql` while preserving
migrations 0001-0007. Schema 8 owns seven tables, thirteen named indexes, and
twenty-nine named triggers for one-use project task-create grants and
revocations, Gateway local-operation facts, bounded local-write denials and
durable receipts, mutation fences, and human reconciliation facts. Reopen
readiness reconstructs every typed row, authority-time edge, receipt/event
link, fence/outcome binding, reconciliation evidence identity, cross-domain
provider-nonce uniqueness, and exact owned schema namespace.

The explicit E4 registry contains the fifteen E3 tools plus
`harness_task_create`, `harness_task_transition`, and `coding_apply_patch`.
Task creation requires one signed, exact-request, one-use
`ProjectTaskCreateGrant`; task transition and apply-patch require current
TaskCapabilityLease coverage. OAuth authenticates and narrows but never grants
Harness capability. Local-write receipts survive response loss, restart, task
changes, and principal-HMAC key rotation without repeating the task/event
write. `coding_apply_patch` is disabled by default at the wrapper, composition,
Broker, binding, and adapter layers. An ambiguous post-dispatch mutation opens
one durable fence, is never replayed, and remains `outcome_unknown` after a
separately signed reconciliation.

Final E4 audit closed three P1 reconstruction/readiness defects: mutation
fences now bind the complete durable invocation authority/task/workspace tuple;
reconciliation rows recompute their evidence identity from the persisted
fence, nonce, provider, and evidence window; and reopen rejects a provider/key/
nonce replay across grant, revocation, and reconciliation evidence domains.
Schema-8 readiness also rejects unexpected objects injected into its owned
namespaces. `coding_exec_command`,
session tools, the historical approval registrar, E5, V4, deployment,
experiment, delegation, and every model/Agent loop remain absent or disabled.

Verification is complete locally: the focused E3/E4/Gateway matrix passed
111/111; the complete CPython 3.11.15 offline suite executed 669 tests with 668
passing and the one existing Windows directory-link privilege fixture skipped;
`compileall`, `git diff --check`, strict UTF-8 validation, and `git fsck --full`
passed. Strict UTF-8 validation covered all 138 version-controlled files. A
fresh and reopened schema-8 database reported WAL and an empty
`PRAGMA foreign_key_check`. The working-tree wheel SHA-256 is
`a53a3d7107a93754bc6f515011b17da33955c17b4a724f52ab5c9d4da0aa584b`; its 55
entries include the full ingress package, migration 0008, and both packaged
Coding Tools policy/catalog resources. The packaged catalog lock intentionally
remains `unobserved_fail_closed`, so no production Coding Tools call is enabled.

~~~text
change_origin: codex-bootstrap
required_base: b25cc7c476a76609b4051231a8da7a304d22c341
branch: task/post-v3-tool-broker-authority
implementation_scope: replacement-e1-through-e4-continuous-local-build
implementation_authorized: replacement-e1-through-e4
implementation_present: true
candidate_commit: pending-final-e3-e4-commit
e1_commit: 053f93d3b340c382e3830d99b22f4210dbd33538
e2_commit: 1dcd3b1a83eeb81c490460eca9cf05de9409d79e
e3_status: complete-local-verification
e4_status: complete-local-verification
schema_status: local-candidate-schema-8; migrations-0001-through-0008-immutable
gateway_wrapper_count: 18
mutating_alpha: coding_apply_patch-only-default-closed
catalog_lock_state: unobserved_fail_closed
focused_tests: 111 passed
complete_tests: 669 executed; 668 passed; 1 existing Windows privilege skip
package_verification: wheel-built-with-ingress-schema8-policy-and-catalog-data
remote_push_status: pending-final-commit
review_status: local-e1-through-e4-seal-complete
implementation_review_status: local-verification-complete
merge_status: unmerged
permanent_ref_state_sha: b25cc7c476a76609b4051231a8da7a304d22c341
experiment_eligible: false
deployed: false
production_impact: none
remaining_work: create one final scoped commit and push only the task branch; prepare the VPS delivery handoff without deployment activation
next_action: review the complete diff, commit the E3/E4 candidate, and push only task/post-v3-tool-broker-authority
~~~

## Current E3 result-projection bugfix (2026-08-17, authoritative)

The real ChatGPT Web -> Gateway E3 -> Tool Broker -> Coding Tools MCP
`coding_git_status` vertical reached durable `succeeded` with a complete
normalized result, but the final MCP `structuredContent` contained
`{"data":null,"result_schema_version":1}`. The loss was confined to the
common `GatewayResultProjector`: it safely sanitized the structured result and
added a canonical copy to text content, then hard-coded the schema-1 structured
payload to `data:null`.

The minimal source fix places that already-reviewed sanitized value in `data`
and updates only read-only Coding Tools wrapper output schemas to admit legal
projected JSON. Closed server/environment summary schemas remain exact; the E4
mutation wrapper remains null-shaped and inactive. Authority, Broker terminal
facts, catalog lock, upstream output-schema validation, normalization, audit,
bounds, OAuth, storage, migrations, Coding Tools MCP, E4, and V4 are unchanged.

The real bug-shaped MCP regression and all focused tests pass. The complete
suite executes 671 tests successfully with the one existing privilege skip.
The current live Gateway still runs the pre-fix source and requires a normal
Gateway process restart after this task-branch commit is deployed; ChatGPT
requires only connector refresh/reconnect afterward.

~~~text
branch: task/post-v3-tool-broker-authority
implementation_scope: e3-read-only-result-projection-bugfix
implementation_present: true
candidate_commit: pending-scoped-commit
affected_path: common GatewayResultProjector for all E3 Coding Tools read-only wrappers
gateway_native_wrapper_impact: none
e4_v4_impact: none
storage_impact: none
dependency_impact: none
focused_tests: 39 passed
complete_tests: 671 passed; 1 existing Windows privilege skip
deployment_status: pending-rollout-and-Gateway-restart
experiment_eligible: false
next_action: review, commit, and push this scoped bugfix on the existing task branch
~~~

## Current E4 session-tool completion candidate (2026-08-17, authoritative)

The user accepted the E3 source baseline at exact commit
`7aaea14fae40cd5e3287f07dc89e768896a3c91c` and separately authorized only
the missing E4 execution-session boundary. Desktop Codex created
`task/post-v3-e4-session-tools` at that exact commit. E5 release expansion,
V4, delegation, models, Agent loops, permanent-reference movement, and Coding
Tools MCP modification remain inactive.

The E4 Gateway allowlist now contains the existing `coding_apply_patch` plus
`coding_exec_command`, `coding_read_output`, and `coding_kill_session`.
Descriptors retain closed local argument projection, exact OAuth scopes,
authority-derived grants, catalog-lock verification, normalized and bounded
results, safe structured-content projection, and the existing
`CodingToolsAdapter` as the sole upstream execution path. Raw upstream process-
session identifiers exist only in one in-memory single-worker registry. Public
results and SQLite use a Gateway-generated opaque UUID and an upstream
identifier digest.

Immutable migration `0009_execution_sessions.sql` advances the database to
schema 9 without changing migrations 0001-0008. It adds durable task/project/
principal/root/tool-binding/owner-bound session identity and append-only session
events. Active, exited, killed, and outcome-unknown states are finite; one
active session per task and one current child are enforced. A session child is
re-authorized and atomically claimed before adapter entry. Missing sticky-owner
runtime state after restart terminalizes the durable session as unknown; access
denials are appended without persisting raw handles, arguments, output, or
credentials. Active or unknown session fences prevent conflicting E4 mutation
starts.

The real owner-controlled Coding Tools catalog lock remains
`219c3546786964bdd68c1930fa9e0e2640c760e4303d314639350aa9889450cd`;
the source package retains the reviewed fail-closed placeholder and does not
embed deployment credentials or configuration.

~~~text
change_origin: codex-bootstrap
branch: task/post-v3-e4-session-tools
base_commit: 7aaea14fae40cd5e3287f07dc89e768896a3c91c
implementation_authorized: e4-session-tools-only
implementation_present: true
implementation_review_status: pending-chatgpt-review
review_status: pending-chatgpt-review
database_schema_version: 9
gateway_wrapper_count_when_e4_enabled: 21
catalog_lock_sha256: 219c3546786964bdd68c1930fa9e0e2640c760e4303d314639350aa9889450cd
coding_tools_mcp_modified: false
permanent_refs_moved: false
experiment_eligible: false
v4_enabled: false
storage_impact: additive immutable migration 0009; digest-only session identity and append-only session events
security_impact: opaque task/principal/root/owner-bound session handles, fresh child authority, one-worker raw-ID custody, fail-closed restart and unknown fences
known_environment_skip: one existing Windows directory-link privilege fixture
remaining_work: final verification, scoped task-branch commit and push, then isolated Gateway rollout and fixed-origin public verification
~~~

## Final bootstrap candidate (2026-08-21)

`task/final-bootstrap-completion` is the isolated final bootstrap branch from
exact E4 base `5f14ebc590efaf64189c25de2b4238902be5be48`.  It integrates the
fixed public-origin browser CORS source correction, exact Coding Tools MCP
0.2.2 projection repair, restart-safe downstream OAuth registration storage,
and the narrow E4 public scope metadata/challenge correction.  The branch does
not add V4, delegation, agent/model loops, a filesystem/shell runtime, or a
second authority model.

E4 remains schema 9 through the immutable `0009_execution_sessions.sql`.
Downstream OAuth registration uses a separate additive bounded SQLite table and
does not change the core schema marker or retain tokens, codes, PKCE values, or
secrets.  The current reviewed policy digest is
`e90990495c17e7a460b42b03285baef6e1e5651181b5d44477df30a5d0cbf717`; the
owner-observed Coding Tools lock remains exactly
`219c3546786964bdd68c1930fa9e0e2640c760e4303d314639350aa9889450cd`.

Stable A remains untouched on its original source and schema-8 database.
Candidate B is an isolated overlay/source+database process with independent
ports and a rollback route that preserves the original A database rather than
downgrading a schema-9 database.  Canary gates verify schema 9/E4, authority
readiness, the real lock, fixed-origin CORS/OAuth metadata, unauthenticated
challenge behavior, durable dynamic registration after restart, and failure
isolation.  Fixed-domain authenticated MCP/tool lifecycle verification is a
separate promotion gate and must be reported from observed results.

An independent Coding Tools MCP candidate is retained at
`task/harness-backend-mode` commit
`4fa87ec39a39363d6c638ce0e25978ed55eeffb6`.  It is opt-in and leaves the live
Coding Tools MCP process/configuration untouched; it bypasses only designated
secondary business permission gates while retaining confinement.

~~~text
change_origin: codex-bootstrap
branch: task/final-bootstrap-completion
base_commit: 5f14ebc590efaf64189c25de2b4238902be5be48
implementation_present: true
implementation_scope: final-bootstrap-e4-cors-contract-oauth-candidate
database_schema_version: 9
gateway_wrapper_count_when_e4_enabled: 21
catalog_lock_sha256: 219c3546786964bdd68c1930fa9e0e2640c760e4303d314639350aa9889450cd
coding_tools_backend_mode_commit: 4fa87ec39a39363d6c638ce0e25978ed55eeffb6
coding_tools_mcp_modified: false
permanent_refs_moved: false
review_status: local-development-continuing-to-e4
implementation_review_status: local-development-continuing-to-e4
experiment_eligible: false
v4_enabled: false
remaining_work: final source publication, fixed-domain candidate promotion, authenticated MCP verification, and rollback evidence
~~~

## Current Candidate B real-DCR capture checkpoint (2026-08-21)

The only active bootstrap blocker is a real ChatGPT dynamic-client
registration rejection at Candidate B's `POST /oauth/register`.  The exact
rejected metadata condition is not inferred from a synthetic request.  A
temporary Candidate-B-only diagnostic now records, on rejected DCR requests
only, a bounded allowlisted metadata shape and the retained parser's actual
throw-site reason identifier.  It cannot log raw bodies, URI paths or queries,
client identifiers, client-name content, headers, credentials, tokens, codes,
PKCE values, secrets, or unknown metadata values.

The source candidate adds only the pure formatter and its deterministic
redaction tests.  The runtime hook is deployment-only because the retained
OAuth parser lives in the preserved Candidate B glue rather than the source
registry module.  It uses executed exception traceback sites and never changes
parser conditions, redirect validation, durable registry behavior, OAuth token
semantics, authority, E4, the catalog lock, Coding Tools MCP, or release
architecture.  Candidate B has been restarted against the same schema-9
database and is loopback healthy; it is waiting for one actual ChatGPT DCR
request before any compatibility change or regression fixture is made.

~~~text
change_origin: codex-bootstrap
branch: task/final-bootstrap-completion
implementation_scope: candidate-b-real-dcr-capture-diagnostic-only
validation_semantics_changed: false
diagnostic_lifetime: remove-after-first-real-rejection-root-cause
candidate_b_loopback_health: ok
real_dcr_capture: pending
coding_tools_mcp_modified: false
permanent_refs_moved: false
experiment_eligible: false
v4_enabled: false
~~~

## Sealed Candidate-Final deployment composition (2026-08-22)

`research/final-bootstrap-candidate-final-glue/` is a finite, isolated
Candidate-Final composition template.  It pins the owner-observed lock
`3cae38c561667c194f1be4575636e0463562b899277ecd1d286721c2dc15cab3`, inner
catalog digest `82613e68636da2669b2fd4398440ce1a5c211282aec5696d80ae865661c285c8`,
and reviewed policy digest
`e90990495c17e7a460b42b03285baef6e1e5651181b5d44477df30a5d0cbf717`.
It rejects the historical policy-rebinding path and requires an exact source
commit marker plus the sealed physical worktree/task binding before serving.

The candidate replaces, rather than defaults, the Coding Tools client factory
with the fixed `http://127.0.0.1:28668/mcp` Harness Backend Mode transport.  It
uses literal IPv4, no DNS/proxy/TLS/redirect, strips an inherited bearer before
the loopback wire, and permits only stable public `git_status({})` translation
to backend `git_status({"path":"."})`.  It does not invoke or expose
`set_default_cwd`.

The candidate starts only after a read-only SQLite backup of Candidate B and a
one-shot provisioner have created the final handoff task/worktree.  The serving
runtime verifies an already active version-1 task and exactly eight effective
runtime grants; it has no task-create, task-transition, or authority-renewal
path.  Its controller owns only the candidate PID and can roll back solely by
stopping that verified final PID and restarting the retained Candidate-B route.

The handoff provisioner materializes its clean task worktree as an independent
Git checkout from the sealed bare repository, then verifies the exact branch,
HEAD, clean state, and `origin` push remote.  This replaces a linked-worktree
attempt that the isolated VPS executor could not complete because writes to
the bare repository's worktree-administration directory are confined.  No
task, authority, database, Candidate B, or public route changed during that
failed pre-provision attempt; its exact unpushed branch and empty directory
were removed before this correction.

The protected key loader has no configurable path.  It opens the two retained
private files with no-follow descriptor checks, requires 32 raw bytes, and
places only base64url text in the immediate child environment.  No key value,
presentation, credential, or configuration file is output, copied, or stored.

Local source preparation passed the complete `691`-test deterministic suite
with one existing Windows privilege skip, candidate compilation/import checks,
source catalog preflight, whitespace check, and an independent copied-state
rollback test.  VPS materialization, sealed handoff provisioning, final canary,
promotion, and public verification remain deployment steps; no direct Coding
Tools MCP service was changed here.

~~~text
change_origin: codex-bootstrap
branch: task/final-bootstrap-completion
implementation_scope: sealed-candidate-final-deployment-glue-only
catalog_lock_sha256: 3cae38c561667c194f1be4575636e0463562b899277ecd1d286721c2dc15cab3
catalog_sha256: 82613e68636da2669b2fd4398440ce1a5c211282aec5696d80ae865661c285c8
catalog_policy_sha256: e90990495c17e7a460b42b03285baef6e1e5651181b5d44477df30a5d0cbf717
runtime_grants: 8
bootstrap_grants: 9
database_schema_version: 9
coding_tools_mcp_modified: false
deployment_changed: false
review_status: local-development-continuing-to-e4
implementation_review_status: local-development-continuing-to-e4
experiment_eligible: false
v4_enabled: false
~~~

## Candidate-Final downstream OAuth route correction (2026-08-22)

The private Gateway's canonical authorization endpoint is
`/oauth/authorize`, not `/authorize`.  The bounded first-hop verifier now
uses that exact route and retains its no-follow first-response inspection.
This is verification routing only; no public OAuth behavior changes.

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
v4_enabled: false
~~~

## Candidate-Final first-hop DCR response correction (2026-08-22)

The generic verifier request helper follows redirects, so it cannot validate
the loopback Gateway's own first `302`.  The isolated `oauth-restart` probe now
uses a bounded direct HTTP connection for that one `/authorize` request,
inspects the Gateway response before any upstream request, and retains the
64 KiB body bound.  This corrects verification only and changes no public
OAuth behavior.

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
v4_enabled: false
~~~

## Candidate-Final upstream-issuer continuation correction (2026-08-22)

The retained broker's upstream issuer is fixed to `mcp.oceanode.space`, so the
post-restart durable-DCR verifier must accept only the first-hop prefix
`https://mcp.oceanode.space/oauth/authorize?`.  The focused regression pins
that independent expected value and still requires `400` for an unregistered
downstream redirect.  No OAuth protocol behavior changes; this is a bounded
verifier correctness correction only.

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
v4_enabled: false
~~~

## Candidate-Final durable-DCR continuation correction (2026-08-22)

Candidate-Final's isolated `oauth-restart` verifier uses a disposable,
non-secret loopback redirect to prove durable DCR persistence across a private
Gateway restart.  A successful authorization does not immediately redirect to
that callback: the broker must first issue a bounded `302` to the fixed upstream
authorization endpoint at `mcp.oceanode.space`.  The verifier therefore now accepts that
upstream continuation and continues to require `400` for an unregistered
redirect.  It neither prints nor persists client identifiers, tokens, codes,
query values, or response bodies.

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
v4_enabled: false
~~~

## Current Candidate B real-DCR compatibility result (2026-08-21)

The first real DCR capture identified one narrow persistence defect: Candidate
B's durable fixed-client registry rejected a legal later `client_name` because
it treated display metadata as an immutable authorization profile field.  The
captured safe shape retained no display label; it established only a nonempty
seven-byte string together with the existing closed grant, response,
token-auth, and exact redirect profile.

The correction removes `client_name` from the durable authorization-profile
equality check and persists the current already-validated bounded display name
when the same fixed client registers again.  Grant types, response types,
token-endpoint authentication, redirect validation, exact redirect admission,
per-client redirect capacity, client identifier, creation time, storage schema
9, and token semantics remain unchanged.  The temporary rejection diagnostic
is removed after this root-cause capture; the deterministic regression uses a
non-secret seven-byte placeholder to preserve the captured shape without
retaining the real display label.

~~~text
change_origin: codex-bootstrap
branch: task/final-bootstrap-completion
implementation_scope: candidate-b-real-dcr-client-name-compatibility-only
database_schema_version: 9
temporary_diagnostic: removed-after-real-capture
real_dcr_root_cause: durable client_name profile conflict
coding_tools_mcp_modified: false
permanent_refs_moved: false
experiment_eligible: false
v4_enabled: false
~~~

## Current catalog-lock regeneration support (2026-08-21)

The current final-bootstrap policy file has digest
`e90990495c17e7a460b42b03285baef6e1e5651181b5d44477df30a5d0cbf717`.
An older owner-observed runtime lock cannot be rebased by changing only its
policy field because the policy digest is part of the catalog identity itself.

The local `task/catalog-lock-regeneration` branch from exact base
`fcb164ef4b90ed1b9c884bed6046c9f5b65eaaf2` adds a deterministic offline
regeneration path.  It consumes only a canonical `initialize` result and the
complete ordered canonical `tools/list` result pages, recreates the shared
identity/catalog accumulator path, and emits one canonical observed lock with
the catalog digest recomputed.  It does not call a network endpoint, read or
accept credentials/headers/session state, change the closed policy or
21-wrapper Gateway surface, or replace the separately required comparison of
the isolated backend observation with the public fixed endpoint.

The operator command is:

```text
python -m harness_gateway.tools.catalog_lock_regeneration --capture CAPTURE.json --output LOCK.json
```

The command refuses extra top-level capture metadata and existing output paths,
prints only lock/catalog/policy digests and tool count, and reparses/verifies
the produced lock before returning.  The packaged lock remains explicitly
unobserved and fail-closed; installation is a later deployment-only action.

~~~text
change_origin: codex-bootstrap
branch: task/catalog-lock-regeneration
base_commit: fcb164ef4b90ed1b9c884bed6046c9f5b65eaaf2
implementation_scope: offline-owner-observed-catalog-lock-regeneration-only
catalog_policy_sha256: e90990495c17e7a460b42b03285baef6e1e5651181b5d44477df30a5d0cbf717
baseline_catalog_adapter_tests: 46 passed
modified_catalog_adapter_regeneration_tests: 51 passed
complete_deterministic_tests: 691 passed; 1 existing Windows privilege skip
database_schema_changed: false
runtime_wrapper_surface_changed: false
coding_tools_mcp_modified: false
deployment_changed: false
review_status: local-development-continuing-to-e4
implementation_review_status: local-development-continuing-to-e4
experiment_eligible: false
~~~

## Sealed final handoff provisioner (2026-08-22)

`research/final-bootstrap-handoff-provisioner/` contains a deployment-only
staged helper for the final isolated ChatGPT Web handoff.  It accepts one
canonical plan that binds the exact final Gateway commit, fixed loopback Coding
backend identity, catalog/policy digests, isolated worktree, branch, and push
target.  The CLI rejects any non-VPS, non-final project/target/repository,
alternate backend route, alternate branch, or worktree parent.

The helper creates and reopens a clean worktree, then uses existing E4 durable
contracts only: one exact `ProjectTaskCreateGrant` consumes the deterministic
task-create request; a nine-grant initial lease allows one `created -> active`
transition; a separately evidenced `restrict` replaces it with the closed
eight-grant runtime set.  `harness.task.write` is deliberately absent after
activation.  The state and final binding contain only identifiers/digests; no
authority presentation, credential, key, or remote URL is written or printed.

The canonical candidate binding validates its own bytes, fixed backend identity
and workspace relationship, then checks the actual worktree is a clean Git
worktree on exactly its recorded branch and commit before the candidate may use
the task/workspace environment.  It makes no default-CWD change.

The synthetic offline integration passed 10/10: a disposable bare repository,
worktree, schema-9 SQLite database, one create grant, bootstrap issuance,
task activation, runtime restriction, and current-authority evaluation.  The
candidate-only runner was separately checked for the exact create/issue/
restrict intents, empty-head/bootstrap-family binding, and anonymous POSIX-fd
presentation transport; it returns digest-only state facts.  No live
task/worktree/deployment was performed by this preparation artifact.

~~~text
change_origin: codex-bootstrap
branch: task/final-bootstrap-handoff-provisioner
base_commit: 51fbbaa3643a2e3b3fd1f940c114134419a9a270
implementation_scope: sealed-deployment-only-chatgpt-web-handoff-provisioner
project_task_create_grant: exact-one-use
bootstrap_grants_count: 9
runtime_grants_count: 8
task_activation: durable-e4-created-to-active-only
worktree_binding: exact-clean-branch-and-head
presentation_transport: anonymous-posix-fd-one-shot
database_schema_changed: false
gateway_runtime_surface_changed: false
coding_tools_mcp_modified: false
deployment_changed: false
review_status: local-development-continuing-to-e4
implementation_review_status: local-development-continuing-to-e4
experiment_eligible: false
v4_enabled: false
~~~

## Sealed handoff task-binding domain correction (2026-08-22)

The final handoff's one-use project create grant uses a `ProjectAuthorityBinding`, while post-create authority changes use the exact task-scoped `AuthorityBinding` returned by `IngressPrincipalBindingProvider`. Their HMAC digests are deliberately domain-separated because the task digest also includes the operation task identifier. The provisioner now verifies the shared project, stable principal, HMAC key ID, target, root, and exact task fields without conflating the two digest domains; the existing trusted authority/provider path continues to validate the task binding and its presentations.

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
v4_enabled: false
~~~

## Candidate-Final restricted temporary-directory correction (2026-08-22)

The sealed Candidate-Final launcher now sets `SQLITE_TMPDIR` only to the verified
direct `run` child of its candidate root.  This preserves restricted child
environment reduction while giving SQLite's bounded temporary schema-readiness
work a location reachable under the isolated Landlock process.  The launcher
does not retain a generic caller temporary directory, rejects a conflicting
`SQLITE_TMPDIR`, and rejects a missing or redirected runtime directory.  This
is deployment glue only: no database
migration, Gateway API, authority, catalog, OAuth, Coding Tools MCP, public
route, permanent reference, or V4 change is included.

The no-listener handoff runner uses the same reduced environment and performs
schema-9 integrity reads.  It therefore receives the same sealed
`SQLITE_TMPDIR` override before its one-shot handoff transaction; no source of
authority, catalog, OAuth, Coding Tools, or public-route behavior changes.

Candidate restart uses both fixed private listener closures as its stop
witness.  The Gateway health port alone is insufficient because the mTLS
introspection listener may still be closing; the bounded wait prevents a DCR
persistence restart from racing that listener without changing public routing.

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
v4_enabled: false
~~~
## Candidate-Final durable-DCR scope verifier correction (2026-08-22)

The Candidate-Final restart verifier must request the retained runtime's
closed canonical OAuth scope tuple.  It now sends `coding.read harness.read`,
which is the sorted scope string accepted by the existing E3 shell.  This is
verification input only; public OAuth semantics and all deployment boundaries
remain unchanged.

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
v4_enabled: false
~~~
## Candidate-Final E4 DCR scope verifier correction (2026-08-22)

Candidate-Final replaces the retained E3 OAuth scope tuple with the exact E4
four-scope tuple.  Its private durable-DCR restart verifier now requests the
corresponding canonical sorted string: `coding.mutate coding.read
coding.session harness.read`.  This is verifier input only; public OAuth
semantics, authority, catalog, and deployment boundaries remain unchanged.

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
v4_enabled: false
~~~

## Candidate-Final temporary invalid-scope capture diagnostic (2026-08-23)

Candidate-Final now has a deployment-only temporary observation at the two
retained OAuth scope-rejection seams.  Once the retained runtime has selected
its existing `invalid_scope` response, the wrapper emits one bounded,
single-line record containing only the endpoint kind, requested scope names,
their canonical set, and the supported scope set.  The observation never logs
tokens, authorization codes, PKCE values, cookies, headers, redirect values,
or request bodies, and an observation failure never changes the retained OAuth
response.  The diagnostic is awaiting one real ChatGPT reconnect capture; no
scope semantics, refresh behavior, catalog, authority, CTM, handoff, or
permanent reference changed in this commit.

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
v4_enabled: false
~~~

## Candidate-Final OAuth six-scope compatibility correction (2026-08-23)

One real ChatGPT Web reconnect reached the deployed Candidate-Final and
requested the canonical six-scope set `coding.mutate`, `coding.read`,
`coding.session`, `harness.read`, `harness.task.create`, and `harness.write`.
The final two names are not aliases or unreviewed client input: the frozen E4
`harness_task_create` and `harness_task_transition` descriptors already publish
them as their exact OAuth security schemes.  Candidate-Final had advertised
only the first four names, so its retained exact-equality parser rejected the
real request as `invalid_scope`.

Candidate-Final now aligns its isolated OAuth and public protected-resource
scope vocabulary with that existing six-scope descriptor union.  Explicit
authorization scopes must be nonempty, single-space separated, unique, and a
subset of that closed set; accepted values are sorted canonically.  An omitted
authorization scope retains the complete six-scope default.  Refresh without a
scope retains the original refresh grant's exact scope tuple; an explicit
refresh scope must canonicalize to that exact original tuple, so no refresh can
expand or narrow a grant.  The temporary diagnostic is removed.

The private restart verifier now gives the first loopback authorization response
20 seconds, exceeding the retained upstream DCR client's existing 15-second
bound.  This changes only the verifier's bounded observation deadline, not an
OAuth endpoint, DCR, redirect, or PKCE rule.

This corrects the public OAuth contract only.  It does not add a tool, catalog
entry, authority grant, task capability, migration, DCR rule, redirect rule,
PKCE behavior, Coding Tools MCP change, or handoff change.  OAuth scopes remain
ingress claims and cannot mint task authority.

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
v4_enabled: false
~~~

## ChatGPT Harness line bring-up and Candidate-Final baseline normalization (2026-08-24)

The real ChatGPT client path is now proven end to end with the fresh
`Harness Gateway LineTest` connection. A fresh OAuth flow completed discovery,
durable DCR, authorization, upstream callback, downstream token issuance, and
MCP ingress. `harness_health` and Harness-mediated `coding_git_status` both
succeeded; the same connection remained valid after Candidate-Final restart,
and a separate new ChatGPT conversation also completed `harness_health`
without reauthorization. The prior `Harness Gateway new` connection remains an
obsolete account binding and is not a release baseline.

The stale-connection failure was isolated to OAuth continuation state rather
than Coding Tools MCP or Gateway permission mode. The old connection went
directly to `/oauth/token` with pre-persistence continuation state while the
new Candidate-Final token table had no matching family. The replacement
connection created restart-stable digest-only access/refresh records. The
authorization-server metadata contains the six E4 business scopes plus the
OAuth-only `offline_access` refreshability marker; protected-resource metadata
and MCP ingress retain exactly the six business scopes. `offline_access` never
becomes a Tool, task capability, or authority grant.

The self-iteration worktree is normalized toward the already proven runtime
through Harness itself. Tracked Candidate-Final composition now contains the
runtime mTLS lifecycle, durable downstream OAuth token store/direct fixed-host
OAuth transport, CTM HTTP Runtime/session ownership and cleanup, sealed
authority renewal/reissue loop, updated launcher/control behavior, and updated
OAuth/launcher regressions. All tracked file writes in this normalization were
performed through `Harness Gateway LineTest -> coding_apply_patch`; direct
Coding Tools was used only as a rescue/read-only comparison and dependency-
complete test environment.

Verification at this checkpoint:

- Harness-mediated `git diff --check`: pass.
- Harness-mediated `python3 -m compileall -q research/final-bootstrap-candidate-final-glue`: pass.
- dependency-complete Candidate runtime venv OAuth regression: 7/7 pass.
- dependency-complete Candidate runtime venv launcher/control regression: 7/7 pass.
- real temporary mTLS rotate -> active validation -> health projection: pass.
- CTM session-ownership module import and bounded registry lifecycle: pass.
- read-only source/runtime comparison: `launch_gateway.py` byte-identical;
  `candidate_control.py`, OAuth, CTM, mTLS, and Gateway composition differ only
  in comments/formatting after closing the one observed expired-head
  selected-lease validation gap.

The worktree remains intentionally uncommitted during this normalization and
the deployed Candidate-Final remains the already proven runtime. No permanent
reference moved, no V4/delegation behavior was enabled, and production Coding
Tools MCP was neither modified nor restarted. The Harness execution sandbox's
system Python lacks project dependency `anyio`, and Landlock correctly blocks
borrowing the deployment venv outside the task workspace; therefore full
dependency-complete tests currently require the retained direct Coding Tools
rescue channel until a task-local test runtime is provided.

~~~text
change_origin: chatgpt-web-through-harness
branch: task/chatgpt-self-iteration-handoff
implementation_scope: candidate-final-line-bringup-and-tracked-baseline-normalization
line_bringup_status: passed-real-chatgpt-e2e-restart-and-new-session
primary_connector: Harness Gateway LineTest
legacy_connector_status: obsolete-stale-oauth-binding
database_schema_changed: false
coding_tools_mcp_modified: false
production_candidate_changed_by_normalization: false
tracked_normalization_status: verified-uncommitted
permanent_refs_moved: false
v4_enabled: false
~~~

## ChatGPT self-iteration closure pre-commit gate (2026-08-24)

The accepted closure plan is tracked at
`docs/exec-plans/active/chatgpt-self-iteration-closure.md`. It preserves the
frozen architecture: source writes remain Harness `coding_apply_patch`, Git
metadata closure uses the existing Harness-authorized `coding_exec_command`,
Coding Tools MCP remains the sole execution backend, and the direct Coding
Tools connection is retained only as the ADR-0001 rescue/release executor.

`research/self_iteration_test_runner.py` is now the canonical deterministic
repository test entry. It forces the current worktree `src/` ahead of any
interpreter-installed Harness package while retaining the repository root for
namespace-style test helper imports. This closed the false-old-source failure
seen when the deployment venv initially imported its installed schema-8
package instead of the candidate schema-9 source.

Pre-commit verification is green:

- Main repository suite: 691 discovered tests, 652 executed/passed and 39
  explicit environment skips. Every skip is an existing fixture requiring
  exact CPython 3.11.15 for code graph/context/impact parsing; no skip is caused
  by missing Harness/MCP dependencies or a candidate failure.
- Candidate-Final OAuth regression: 7/7 pass.
- Candidate-Final launcher/control regression: 7/7 pass.
- Candidate-Final and `src` compile checks passed before this documentation
  update; a final compile and staged `git diff --check` remain mandatory commit
  gates.

No production route, Coding Tools MCP service, permanent ref, or V4/delegation
setting changed during this pre-commit acceptance.

~~~text
change_origin: chatgpt-web-through-harness
branch: task/chatgpt-self-iteration-handoff
implementation_scope: self-iteration-closure-precommit-gate
main_suite_discovered: 691
main_suite_passed: 652
main_suite_environment_skipped: 39
candidate_oauth_tests: 7/7-pass
candidate_launcher_control_tests: 7/7-pass
coding_tools_mcp_modified: false
production_route_changed: false
v4_enabled: false
~~~

## Successor Candidate release semantics (2026-08-24)

The self-iteration release now has an explicit Candidate-Final-to-Candidate-
Final generation boundary. `candidate_control.py` retains the original
Candidate-B bootstrap `promote`/`rollback` commands and adds separate
`promote-successor` / `rollback-successor` commands. A successor consumes a
canonical non-secret `predecessor.json` that binds the exact prior candidate
ID, source commit, handoff binding digest, and task ID. The prior sealed
binding/worktree and public health must verify before it can be stopped.
Promotion failure restores that exact predecessor first; Candidate-B remains
only the second-level disaster-recovery route.

The handoff provisioner now supports the self-iteration publication order. A
pre-existing canonical task ref is accepted only when it resolves to the exact
sealed full `worktree_commit`; a differing ref is rejected and the provisioner
never creates, moves, or repairs the bare ref. Focused successor controller
regression passes 9/9 and the complete handoff-provisioner directory passes
13/13. `git diff --check` and Candidate-Final compile checks also pass.

~~~text
change_origin: chatgpt-web-through-harness
branch: task/chatgpt-self-iteration-handoff
implementation_scope: successor-candidate-release-and-published-ref-consumption
successor_controller_tests: 9/9-pass
handoff_provisioner_tests: 13/13-pass
coding_tools_mcp_modified: false
production_route_changed: false
v4_enabled: false
~~~

Successor database staging is also predecessor-aware: when the sealed
`predecessor.json` exists, staging performs a read-only SQLite backup from that
exact verified Candidate-Final rather than Candidate-B, preserving the newest
durable task/DCR/OAuth/authority history. Bootstrap without a predecessor keeps
the Candidate-B source. The focused Candidate controller suite is now 10/10,
including a real temporary schema-9 predecessor backup.

## Project-bound OAuth generation bridge (2026-08-24)

The first real successor promotion exposed the final generation-boundary gap:
the new Candidate and Cloudflare route were healthy, but ChatGPT LineTest's
saved OAuth family had been bound to the predecessor task ID, so the connector
returned account-connect 400 after the task changed. Plugin management exposes
no programmatic reconnect action, so per-generation manual OAuth would leave
self-iteration incomplete.

The bridge makes new downstream token records project-bound using the fixed
issuer/audience/client/project/subject tuple. Legacy task-bound access tokens
are deliberately inactive; only refresh tokens matching at most four fully
verified predecessor bindings may migrate. Rotation preserves the exact scope
tuple and writes a project-bound replacement, while token introspection still
projects only the current Candidate task ID. Once migrated, the token remains
valid across future task generations under the same project identity.

Because the live connector was already unavailable, this bounded source change
was made in an isolated `chatgpt-self-iteration-oauth-bridge` checkout through
the ADR-0001 direct Coding Tools rescue path. The current public Candidate's
sealed worktree was not modified. Focused migration regression passes 1/1,
existing OAuth scope semantics pass 7/7, and successor/controller tests pass
10/10.

~~~text
change_origin: chatgpt-web-adr0001-break-glass
implementation_scope: project-bound-oauth-generation-bridge
legacy_access_inherited: false
legacy_refresh_migration: sealed-predecessor-lineage-only
oauth_scope_expansion: false
generation_handoff_test: 1/1-pass
oauth_scope_tests: 7/7-pass
successor_controller_tests: 10/10-pass
coding_tools_mcp_modified: false
~~~

The first bridge canary also exposed a verifier-only timing edge: the strong
Candidate health projection can take roughly 28 seconds on first initialization
when sealed Authority verification and predecessor-lineage setup coincide,
while `candidate_control.health()` still used the old 10-second HTTP read bound.
The same runtime passed immediately with a 30-second health read. The controller
now gives only `/healthz` that 30-second bound; OAuth/DCR transport deadlines are
unchanged. A focused regression verifies the exact health timeout contract.

## CTM workspace generation closure (2026-08-25)

The post-reconnect release gate exposed one final independent generation
resource. The final Harness task and handoff binding correctly named
`chatgpt-self-iteration-efe5993`, but the private Coding Tools Harness Backend
Mode listener on `127.0.0.1:28668` was still the PID-file-owned process started
for `chatgpt-self-iteration-26fe4a9`. Harness therefore reached Coding Tools
successfully while `pwd`, `git rev-parse HEAD`, and `coding_git_status` all
observed the predecessor checkout.

The live backend was switched with the existing bounded HBM controller model:
old PID `2259187` closed its listener and new PID `2298514` started with
`--workspace .../chatgpt-self-iteration-efe5993`, a generation-specific 0700
runtime root, trusted Harness Backend Mode, and the same reviewed backend
source commit. Immediately afterward the same reconnected ChatGPT Harness
session proved `pwd=.../chatgpt-self-iteration-efe5993`, HEAD
`efe59936f8396922f889d230ad089106f7c7d16d`, branch
`task/chatgpt-self-iteration-handoff`, and `coding_git_status clean=true`.

Tracked Candidate control now treats that private CTM listener as part of the
Candidate generation. Successor promotion verifies the predecessor Gateway and
CTM workspace, stops both predecessor resources, starts and verifies the
successor CTM exact workspace, then starts the successor public Gateway. Failed
promotion restores predecessor CTM before predecessor Gateway. Explicit
rollback uses the same CTM-first restoration order. No mutable default-cwd
operation is used and the standalone production Coding Tools MCP service is
unchanged.

Focused verification after the change: Candidate controller 12/12, OAuth
generation handoff 1/1, OAuth scope semantics 7/7, compileall pass, and
`git diff --check` pass.

~~~text
change_origin: chatgpt-web-through-harness
implementation_scope: ctm-workspace-generation-closure
live_harness_gate: efe59936-clean-pass
ctm_predecessor_pid: 2259187-stopped
ctm_current_pid: 2298514
ctm_current_workspace: chatgpt-self-iteration-efe5993
candidate_controller_tests: 12/12-pass
oauth_generation_handoff_test: 1/1-pass
oauth_scope_tests: 7/7-pass
coding_tools_mcp_modified: false
v4_enabled: false
~~~

## Candidate integrated CTM HOME correction (2026-08-25)

The first real `promote-successor` attempt for `b4baa40` reached the new
integrated CTM generation switch and exposed one process-environment omission:
the controller intentionally constructs a sealed child environment but did not
define `HOME`. Coding Tools telemetry calls `Path.home()` during startup and
the CTM therefore exited before health verification. Predecessor recovery was
affected by the same launch omission; Candidate-B's second-level disaster
recovery retained the public HTTP route.

Candidate-B predates the six-scope OAuth correction and advertises only
`coding.mutate`, `coding.read`, `coding.session`, and `harness.read`. Current
ChatGPT reconnect requests additionally require `harness.task.create` and
`harness.write`, so a LineTest reconnect while Candidate-B owns the public
route deterministically returns `invalid_scope`. This is a rollback-version
compatibility limitation, not a new ChatGPT-side failure; successor source
continues to contain the six-scope fix.

The minimal tracked correction sets child `HOME` to the exact
generation-specific 0700 CTM runtime root. It does not inherit shell `HOME`,
does not change the workspace binding, and does not modify production Coding
Tools MCP. A regression captures the child `Popen` environment and proves the
exact runtime-root binding plus 0700 mode. Focused verification is green:
controller 13/13, OAuth generation 1/1, OAuth scope semantics 7/7.

~~~text
change_origin: chatgpt-web-adr0001-release-rescue
implementation_scope: candidate-integrated-ctm-home-correction
base_release: b4baa40bc708f4470e1b76e5a4423f8b62453878
candidate_controller_tests: 13/13-pass
oauth_generation_handoff_test: 1/1-pass
oauth_scope_tests: 7/7-pass
public_disaster_recovery_route: candidate-b-healthy
line_test_reconnect_before_successor: invalid_scope-expected
coding_tools_mcp_modified: false
v4_enabled: false
~~~

## OAuth concurrent-refresh access continuity (2026-08-25)

Two ChatGPT Web conversations can share one connector OAuth family. The
Candidate-Final downstream token store previously treated refresh-token
rotation as a reason to revoke the access token paired with the consumed
refresh token immediately. That made an otherwise valid access token become
inactive while another conversation could still be using it, amplifying a
connector refresh/reconnect into an avoidable cross-conversation failure.

Refresh tokens remain strict single-use rotation credentials, but successful
rotation no longer revokes the previously issued access token. The prior and
new access tokens may therefore overlap only for the prior token's already
bounded lifetime (600 seconds in the deployed configuration); each token still
fails closed at its own expiry and no OAuth scope, client, issuer, audience,
project binding, task projection, database schema, or tool descriptor changes.

Focused regression now proves both access tokens are active immediately after
rotation, the consumed refresh token cannot be reused, and the prior access
token becomes inactive after its configured bounded expiry. Candidate OAuth
scope semantics pass 8/8, OAuth generation/continuity tests pass 2/2, and the
Candidate controller suite passes 13/13 with the reviewed E5 runtime Python.
Candidate-B's retired four-scope disaster-recovery shim remains a separate P0
compatibility item; it is not modified in this increment.

Candidate-Final also emits bounded non-secret OAuth lifecycle facts for future
cross-window diagnosis. The audit records only whether authorization started
and the token endpoint grant type; it never records access tokens, refresh
tokens, authorization codes, redirect URIs, or raw scope strings. Regression
proves the refresh secret is absent from the emitted `token_attempt` event.

~~~text
change_origin: chatgpt-web-adr0001-connector-stability-rescue
implementation_scope: concurrent-refresh-access-continuity
refresh_token_rotation: strict-single-use
prior_access_on_refresh: retained-until-bounded-expiry
oauth_scope_tests: 8/8-pass
oauth_generation_continuity_tests: 2/2-pass
candidate_controller_tests: 13/13-pass
oauth_audit: non-secret-grant-type-only
oauth_contract_changed: false
database_schema_changed: false
coding_tools_mcp_modified: false
candidate_b_scope_compatibility: pending-separate-increment
v4_enabled: false
~~~

## Stable project refresh credential for multi-window recovery (2026-08-25)

Release `04360597b2553adf808023aa6735d3d980d64a27` removed immediate access-token
revocation and added non-secret OAuth lifecycle audit. After that release was
promoted successfully, the existing ChatGPT LineTest connection still returned
account-connect 400 without a manual reconnect. The new public audit provided
the missing hard evidence: the failed connector request reached Candidate-Final
as `grant_type=refresh_token`. The affected conversation therefore still held a
project-bound refresh credential that another conversation had already consumed
under the former single-use rotation rule.

The project-bound refresh credential is now a stable bearer credential for its
existing bounded family lifetime. A successful refresh issues a new bounded
access token and returns the same refresh credential; it does not set `used_at`
and it does not revoke prior access tokens. This lets independent ChatGPT Web
conversation snapshots use the same project credential without racing to own
the next rotation result. No plaintext refresh credential is persisted: the
token store continues to retain only its digest and the caller already presents
the opaque credential on each refresh request.

Compatibility is deliberately asymmetric. A sealed legacy task-bound refresh
credential remains single-use and may migrate once into the project binding.
Historical project-bound records whose `used_at` was written by the prior
rotation implementation are accepted again, which lets an already-open old
conversation recover without user reconnect. Used legacy bindings remain
invalid. Scope equality, issuer/audience/client/project binding, the 14-day
family bound, database schema, and tool descriptors are unchanged.

Focused verification passes OAuth scope semantics 8/8, refresh/generation
continuity 3/3, Candidate controller 13/13, and wrapper registry 13/13, plus
compileall and `git diff --check`. OAuth audit now additionally emits a
non-secret `token_success` fact with refresh mode `stable_project` or
`legacy_migration`; raw credentials remain excluded.

~~~text
change_origin: chatgpt-web-adr0001-connector-stability-rescue
implementation_scope: stable-project-refresh-multi-window-recovery
evidence_release: 04360597b2553adf808023aa6735d3d980d64a27
failed_existing_connector_grant_type: refresh_token
project_refresh_behavior: stable-until-family-expiry
legacy_task_refresh_behavior: single-use-migration-only
historical_used_project_refresh: accepted
oauth_scope_tests: 8/8-pass
oauth_generation_continuity_tests: 3/3-pass
candidate_controller_tests: 13/13-pass
wrapper_registry_tests: 13/13-pass
oauth_contract_changed: false
database_schema_changed: false
coding_tools_mcp_modified: false
candidate_b_scope_compatibility: pending-separate-increment
v4_enabled: false
~~~

## Sealed sixth-predecessor legacy refresh bridge (2026-08-25)

After stable project refresh release `00918cb6534d0bf168f2052b02037865596d5bea`
was promoted, the pre-existing LineTest conversation still reached the public
token endpoint as `grant_type=refresh_token` but did not produce a
`token_success` audit. Read-only token-store evidence showed exactly two binding
families. The current project-bound v2 digest is
`03a314ea8b8622819276e20fb831708711f04cd8d05addd6356cd3031874455a`.
The second digest,
`648358fab193bdc4348eee2cfc47719589fb4b2bb4bc5e7789c8aa93ce2e9dfe`,
maps exactly to historical task `1427f1bd-b12b-4c29-8de8-6c91b3d873f0`, whose
sealed deployment is Candidate-Final `26fe4a9`.

That historical family has the same exact six business scopes as the current
connector family and remains inside its original bounded refresh-family expiry.
It contains 175 already-consumed refresh records and exactly one unconsumed
record. Consumed legacy records remain terminal and are not revived. The only
compatibility change is to extend the fully verified predecessor-lineage bound
from four to six generations, which is the exact depth needed for a new
successor to reach `26fe4a9` after accounting for `00918cb`, `0436059`,
`f45995f`, `efe5993`, and `bfd5e8f` ahead of it.

Every legacy task admitted by that bound is still derived from canonical
`predecessor.json`, checked against the predecessor Candidate's sealed
`handoff-binding.json`, and verified against its deployed workspace before the
task ID enters the migration allow-set. The token store independently rejects
more than six legacy task IDs. Legacy refresh remains one-time migration only;
project-bound refresh remains stable until its existing family expiry.

Focused verification remains green: OAuth scope 8/8, refresh/generation
continuity 3/3, Candidate controller 13/13, wrapper registry 13/13, compileall,
and `git diff --check`.

~~~text
change_origin: chatgpt-web-adr0001-connector-stability-rescue
implementation_scope: sealed-sixth-predecessor-legacy-refresh-bridge
historical_candidate: candidate-final-26fe4a9
historical_task_id: 1427f1bd-b12b-4c29-8de8-6c91b3d873f0
historical_refresh_scopes: exact-six-scope
historical_unused_refresh_records: 1
historical_used_refresh_records: 175-terminal
legacy_lineage_bound: 6
legacy_used_replay: denied
oauth_scope_tests: 8/8-pass
oauth_generation_continuity_tests: 3/3-pass
candidate_controller_tests: 13/13-pass
wrapper_registry_tests: 13/13-pass
coding_tools_mcp_modified: false
candidate_b_scope_compatibility: pending-separate-increment
v4_enabled: false
~~~

## One-step legacy refresh replay for concurrent window snapshots (2026-08-25)

The sixth-predecessor release made the one unused `26fe4a9` refresh credential
eligible for migration, but the existing LineTest conversation still failed.
Read-only chain analysis then proved there is exactly one consumed legacy
refresh record whose direct successor is still unconsumed. The pair has the
same rotation family, binding, exact six-scope tuple, expiry, and the successor
was issued at the exact timestamp the predecessor was consumed. This is the
bounded database shape produced when one conversation advances a refresh chain
while another conversation retains the immediately previous credential.

Candidate-Final now accepts only that one-step stale shape for a used sealed
legacy refresh credential. Eligibility requires exactly one unconsumed and
unrevoked direct successor with matching client, binding, rotation family,
scope tuple, expiry, and `successor.issued_at == predecessor.used_at`. During
the migration transaction the stale predecessor is atomically marked revoked
before the new project-bound refresh credential is committed. A second replay
therefore fails. Older used legacy records remain ineligible because their
successors are already used; no time-based grace or arbitrary replay window is
introduced.

Refresh failures now emit a non-secret `token_failure` audit carrying only the
fixed grant type, stage, and bounded reason such as `refresh_missing`,
`refresh_ineligible`, or `refresh_consumption_race`. No token, token digest,
authorization code, redirect URI, or raw scope string is emitted.

Focused verification passes OAuth scope 8/8, refresh/generation continuity
4/4, Candidate controller 13/13, wrapper registry 13/13, compileall, and
`git diff --check`.

~~~text
change_origin: chatgpt-web-adr0001-connector-stability-rescue
implementation_scope: one-step-legacy-refresh-replay
eligible_legacy_replay_shape: exact-immediate-predecessor-only
eligible_runtime_records_observed: 1
legacy_replay_commit_action: revoke-predecessor
second_legacy_replay: denied
older_used_legacy_records: denied
oauth_failure_audit: non-secret-bounded-reason
oauth_scope_tests: 8/8-pass
oauth_generation_continuity_tests: 4/4-pass
candidate_controller_tests: 13/13-pass
wrapper_registry_tests: 13/13-pass
coding_tools_mcp_modified: false
candidate_b_scope_compatibility: pending-separate-increment
v4_enabled: false
~~~

## Refresh endpoint empty-scope compatibility and parser audit (2026-08-25)

After `9898dfe6ee98a59e027341c58eb729fbadb75270` was promoted, the existing
LineTest conversation still returned account-connect 400. The public audit
contained `token_attempt` for `grant_type=refresh_token` but neither
`token_failure` from the token store nor `token_success`. The only remaining
branch between those events is refresh-request scope parsing, proving the
request fails before the stored refresh credential is inspected.

Refresh endpoint semantics now treat an explicitly present empty `scope`
parameter exactly like an omitted refresh scope: the server reloads the exact
scope tuple already bound to the presented refresh credential. This cannot
expand or narrow authority and does not change authorization-endpoint parsing;
an empty scope remains invalid for a new authorization request. Any nonempty
refresh scope still uses the closed six-business-scope plus `offline_access`
parser and is still required to equal the stored grant at rotation time.

For nonempty parser failures, Candidate-Final emits only non-secret shape facts:
token count, duplicate count, recognized count, empty-part presence, and the
`offline_access` marker. The raw scope value is never logged. Successful
refresh parsing emits only mode `omitted`, `empty_as_omitted`, or `explicit`.

Focused verification passes OAuth scope semantics 10/10, refresh/generation
continuity 4/4, Candidate controller 13/13, wrapper registry 13/13, compileall,
and `git diff --check`.

~~~text
change_origin: chatgpt-web-adr0001-connector-stability-rescue
implementation_scope: refresh-empty-scope-compatibility
empty_refresh_scope: inherit-exact-stored-grant
empty_authorization_scope: still-invalid
nonempty_refresh_scope: closed-set-plus-exact-grant
scope_failure_audit: non-secret-shape-only
oauth_scope_tests: 10/10-pass
oauth_generation_continuity_tests: 4/4-pass
candidate_controller_tests: 13/13-pass
wrapper_registry_tests: 13/13-pass
focused_regressions: 40/40-pass
coding_tools_mcp_modified: false
candidate_b_scope_compatibility: pending-separate-increment
v4_enabled: false
~~~

## OAuth token-capacity lifecycle correction (2026-08-25)

Public release `63835a4217101e36616b42b70c90175809fa322b` proved that the
existing LineTest refresh request omits `scope`, and `refresh_scopes()` returns
successfully. The request still failed before `token_success`, narrowing the
failure to the write phase in `rotate()`. A read-only capacity probe then found
the exact root cause: the Candidate-Final downstream token table was at its
hard limit of 512/512 records. It contained 256 access records, all 256 already
expired, and 256 refresh records, of which 254 were historical `used` records.

The store previously retained every token until `expires_at < now - 86400`.
That retention rule is unnecessary for access-token authorization: introspection
already treats an access token as inactive at `now >= expires_at`, and revoked
access tokens are inactive immediately. Expired/revoked access records now
prune at the start of the next write transaction, before the existing 512-entry
capacity check. Refresh records retain the previous long-lived pruning rule so
legacy refresh migration/replay evidence is not discarded by this change.

The hard capacity remains 512; no authority or resource limit is widened. A new
regression fills the table to exactly 512 entries with 255 active refresh
records and 257 access records, advances the clock beyond access expiry, and
proves a project refresh succeeds because expired access rows are pruned before
the write. The test verifies zero expired access records remain and all 255
refresh records are preserved.

Focused verification passes OAuth scope semantics 10/10, refresh/generation
continuity 5/5, Candidate controller 13/13, wrapper registry 13/13, compileall,
and `git diff --check`.

~~~text
change_origin: chatgpt-web-adr0001-connector-stability-rescue
implementation_scope: oauth-token-capacity-lifecycle-correction
observed_token_capacity: 512/512
observed_access_records: 256
observed_expired_access_records: 256
observed_refresh_records: 256
observed_used_refresh_records: 254
token_capacity_limit_changed: false
expired_access_pruning: immediate-before-write
refresh_pruning: retained-existing-policy
oauth_scope_tests: 10/10-pass
oauth_generation_continuity_tests: 5/5-pass
candidate_controller_tests: 13/13-pass
wrapper_registry_tests: 13/13-pass
focused_regressions: 41/41-pass
coding_tools_mcp_modified: false
candidate_b_scope_compatibility: pending-separate-increment
v4_enabled: false
~~~

## Candidate-B six-scope disaster-recovery compatibility verification (2026-08-25)

Candidate-B's retained deployment overlay now advertises the same six business
OAuth scopes required by current ChatGPT LineTest. Overlay preflight loads 21
public descriptors and 16 Coding Tools wrappers; Candidate storage passes
`quick_check`, foreign-key verification, and durable DCR-table presence.

The old Candidate-B canary on `127.0.0.1:28666` is still a separate degraded
runtime owner: its listeners are present but `/healthz` returns bounded 503, so
the fail-closed controller correctly refuses to overwrite it. The current
direct Coding Tools client cannot grant the one-shot destructive permission
needed for the reviewed bounded SIGTERM rescue, so it was left untouched.

The identical Candidate-B code was therefore verified on isolated loopback
ports `28766/28765` without changing the public route. Health returned 200 with
schema 9, E4 enabled, and Authority ready. CORS plus both OAuth discovery
documents advertised the exact six-scope set; invalid-bearer MCP returned 401;
DCR returned 201; a real six-scope authorize request returned 302 to the
reviewed upstream; and an unregistered redirect remained rejected with 400.
This closes the historical `invalid_scope` defect at the code/contract layer;
restarting the degraded 28666 standby remains a separate runtime-recovery task.

~~~text
change_origin: chatgpt-web-through-harness
implementation_scope: candidate-b-six-scope-disaster-recovery-compatibility
candidate_b_preflight_descriptors: 21
candidate_b_preflight_coding_wrappers: 16
candidate_b_storage: quick-check-ok-foreign-keys-zero-dcr-present
isolated_canary_ports: 28766/28765
isolated_canary_health: 200-authority-ready-schema9-e4
oauth_discovery_scopes: exact-six
unauthenticated_mcp: 401
dcr_registration: 201
six_scope_authorize: 302
unregistered_redirect: 400
candidate_b_scope_compatibility: verified
candidate_b_standby_runtime: degraded-old-owner-pending-safe-restart
public_candidate_final_changed: false
coding_tools_mcp_modified: false
v4_enabled: false
~~~

## Candidate-B degraded-owner recovery control (2026-08-25)

The Candidate-Final controller now owns one bounded recovery path for the
remaining Candidate-B standby failure mode. Before starting Candidate-B on the
public route it inspects only Candidate-B's deployment PID/run/log metadata and
accepts only the fixed canary `28666/28665` or public `18765/28444` port pairs.
A healthy Candidate-B canary is stopped through its normal controller. A live
unhealthy owner is eligible for rescue only when `/healthz` is exactly bounded
503 `temporarily_unavailable` and both OAuth discovery documents still match
the exact Candidate-B public identity and six-scope contract. Only then is one
SIGTERM sent; no SIGKILL is used, and both listeners must close before PID/run
metadata is removed and `start-public` is attempted.

This recovery helper now backs Candidate-Final mTLS-failure recovery, successor
promotion recovery, successor rollback recovery, initial promotion recovery,
and explicit rollback. It does not modify Candidate-B source/data or production
Coding Tools MCP. Unknown health, unknown ports, incomplete metadata, log-owner
drift, or OAuth discovery drift all fail closed before signaling a process.

Task-local verification passes Candidate controller 17/17 plus compileall and
`git diff --check`. Dependency-complete E5 verification passes controller
17/17, OAuth scope semantics 10/10, OAuth generation continuity 5/5, and
wrapper registry 13/13: 45/45 focused tests total.

~~~text
change_origin: chatgpt-web-through-harness
implementation_scope: candidate-b-degraded-owner-recovery-control
candidate_b_allowed_owner_ports: 28666/28665-or-18765/28444
candidate_b_degraded_health_gate: exact-503-temporarily-unavailable
candidate_b_discovery_gate: exact-public-identity-and-six-scopes
candidate_b_rescue_signal: single-SIGTERM-no-SIGKILL
candidate_b_listener_closure_required: true
candidate_b_unknown_state: fail-closed
candidate_controller_tests: 17/17-pass
oauth_scope_tests: 10/10-pass
oauth_generation_continuity_tests: 5/5-pass
wrapper_registry_tests: 13/13-pass
focused_regressions: 45/45-pass
coding_tools_mcp_modified: false
v4_enabled: false
~~~

## Ninety-day project refresh-family lifetime (2026-08-25)

The Candidate-Final downstream OAuth project refresh-family absolute lifetime
is now 90 days instead of 14 days. Access tokens remain bounded to 600 seconds,
the refresh credential remains project-bound and stable, the six-scope contract
is unchanged, and `offline_access` behavior is unchanged.

Existing active project-bound stable refresh credentials issued under the old
14-day policy are migrated on their next normal refresh. The migration extends
only the exact current project refresh record and anchors the new absolute
expiry to that record's original `issued_at + 90 days`; later refreshes do not
move the deadline, so the policy is not a sliding or perpetual refresh window.
Expired legacy credentials are not revived, legacy task-bound migration/replay
rules remain unchanged, and refresh-family configuration above 90 days is
rejected fail-closed.

Task-local generation continuity passes 6/6 plus compileall and
`git diff --check`. Dependency-complete E5 verification passes Candidate
controller 17/17, OAuth scope semantics 10/10, OAuth generation continuity
6/6, and wrapper registry 13/13: 46/46 focused tests total.

~~~text
change_origin: chatgpt-web-through-harness
implementation_scope: ninety-day-project-refresh-family
access_token_seconds: 600
refresh_family_seconds: 7776000
existing_project_refresh_migration: one-time-on-next-refresh
refresh_family_anchor: original-issued-at-plus-90-days
sliding_refresh_expiry: false
legacy_expired_refresh_revived: false
oauth_scope_contract_changed: false
oauth_generation_continuity_tests: 6/6-pass
candidate_controller_tests: 17/17-pass
oauth_scope_tests: 10/10-pass
wrapper_registry_tests: 13/13-pass
focused_regressions: 46/46-pass
coding_tools_mcp_modified: false
v4_enabled: false
~~~

## Authenticated ingress rate-bucket correction (2026-08-26)

The Candidate-Final ingress limiter now distinguishes temporary pre-auth
admission from the per-IP unauthenticated request budget. A successfully
verified MCP request removes its own in-memory admission marker by object
identity while holding the limiter lock, so valid requests sharing the Tunnel
peer cannot accumulate into the unauthenticated 30-per-minute limit. Requests
that remain unauthenticated, fail verification, time out, or are CORS
preflight requests retain the existing bounded marker and are still rate
limited. Stale-marker pruning cannot underflow active or pre-auth counters.

No OAuth/DCR, authority, catalog, storage schema, wrapper, CTM, Coding Tools
MCP, public endpoint, or V4 behavior changes. Focused ingress tests pass
10/10; the complete suite passes 695 tests with 39 existing skips; compileall
and `git diff --check` pass before sealed successor staging.

~~~text
change_origin: codex-bootstrap
implementation_scope: authenticated-ingress-rate-bucket-hotfix
per_ip_unauthenticated_limit: 30-per-60-seconds
successful_authenticated_request_charged_to_unauth_bucket: false
identity_exact_marker_removal: true
schema_impact: none
focused_tests: 10/10-pass
complete_tests: 695-pass-39-existing-skips
coding_tools_mcp_modified: false
v4_enabled: false
~~~

## Upstream OAuth ambiguous-result recovery (2026-08-26)

Candidate-Final now has bounded recovery for the real reconnect failure
`upstream_oauth_result_unknown`. Upstream DCR may be repeated once when the
transport reports a retry-safe or post-dispatch ambiguous registration result.
Authorization-code token exchange remains strictly non-replayable: when its
request was sent but the result is unknown, Candidate-Final discards that
code/verifier and redirects through one fresh PKCE authorization state instead
of resending the old code. A second ambiguous token result fails closed.

The repair changes no OAuth scope vocabulary, downstream project refresh
semantics, token lifetime, DCR redirect contract, authority, catalog, storage
schema, CTM backend, Coding Tools MCP service, or V4 behavior. The connector
was unavailable while repairing its own OAuth bridge, so the accepted
ADR-0001/self-iteration rescue path was used for this bounded source change.
Dependency-complete E5 verification passes controller 17/17, OAuth
scope/recovery 13/13, generation continuity 6/6, compileall, and
`git diff --check` before release staging.

~~~text
change_origin: chatgpt-web-adr0001-connector-recovery-rescue
implementation_scope: upstream-oauth-ambiguous-result-recovery
dcr_ambiguous_retry_limit: 1
authorization_code_replay: denied
fresh_pkce_restart_limit: 1
second_ambiguous_result: fail-closed
focused_regressions: 36/36-pass
coding_tools_mcp_modified: false
schema_impact: none
v4_enabled: false
~~~

## GitHub offsite release gate (2026-08-27)

The Harness self-iteration release path now has an explicit offsite Git gate
before Candidate materialization. `research/offsite_git_backup.py` uses Git's
native transport to push every local head and tag from the sealed central bare
repository, then reads the remote refs and requires every local ref to resolve
to the identical object ID. The required release ref must already equal the
sealed full `worktree_commit` before any push begins.

`candidate_handoff_runner.py` requires `--offsite-remote` and runs this gate
before loading deployment authority runtime or calling `prepare_worktree()`.
Push or verification failure therefore terminates the new handoff without
touching the existing predecessor Candidate. Candidate-Final control passes the
fixed repository-local remote name `github`; the central bare repository now
maps that name to `https://github.com/MisakiSenpa1/harness-gateway.git` without
embedding credentials in source or the remote URL.

Focused TDD verification passes the standalone real-Git mirror test 1/1, the
candidate handoff runner tests 5/5, and Candidate controller tests 18/18. Host
Git write authentication for unattended pushes remains deployment
configuration: the remote is configured, while the operator credential helper
still needs a non-interactive Git credential before the first automated
Candidate handoff can pass the offsite gate.

~~~text
change_origin: chatgpt-web-through-harness
implementation_scope: github-offsite-release-gate
source_branch: task/offsite-backup-release-closure
offsite_remote_name: github
offsite_remote_url: https://github.com/MisakiSenpa1/harness-gateway.git
offsite_push_heads: all
offsite_push_tags: all
offsite_verification: exact-local-ref-object-id
candidate_handoff_before_offsite_success: denied
predecessor_runtime_modified_on_offsite_failure: false
focused_offsite_tests: 1/1-pass
candidate_handoff_runner_tests: 5/5-pass
candidate_controller_tests: 18/18-pass
unattended_git_write_auth: pending-host-credential-configuration
coding_tools_mcp_modified: false
v4_enabled: false
~~~
