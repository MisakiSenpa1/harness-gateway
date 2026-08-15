# Harness Gateway

Harness Gateway is an MCP-native, model-free Harness Core for ChatGPT Web.

The frozen target architecture is:

```text
ChatGPT Web / Mobile
        |
        | MCP
        v
Harness Gateway
  - Pi-inspired narrow-waist core
  - Hermes-inspired durable state and capability systems
        |
        | MCP client
        v
Coding Tools MCP
        |
        v
Workspace, Git, commands, tests
```

ChatGPT Web remains the only primary reasoning and decision-making agent. The
Gateway does not contain a model adapter, autonomous agent loop, hidden planner,
or automatic delegation policy.

## Status

V1.0 persistent core skeleton was reviewed and accepted by ChatGPT at commit
`76ce55a65522a8adf75304de76404394ae784bca`. It provides immutable contracts,
ordered SQLite migrations, an optimistic Task Store, an append-only Event Log,
restart recovery, and an offline health command. All 19 deterministic offline
tests and the authoritative Tokyo VPS verification passed.

`task/v1-core-skeleton` remains at the accepted implementation commit and
`experiment/v1` is frozen there. `main`, `stable`, and `bootstrap/codex` now
carry the accepted V1 runtime, accepted V2.0 Context Foundation, accepted V2.1
Memory Service, accepted V2.2 Skill Registry, V2.3 closeout history through
`9e55d3ba9503e4e2531c0e3514191632dcb5fc62`, and the accepted V3.3
documentation closeout through `3a5cb39c2d7cd72272a10ce06079eb3d65146eb6`. The original V2.3
documentation closeout is `aa78b7104adc117a4e2852aab3509093daa0c07f`; the
accepted V2.3 implementation is `b4166d30e9190f98c9210266c007f0f0e37e045b`.
The V1
implementation and its
limits are documented in:

```text
docs/architecture/V1_CORE.md
```

The verified upstream Coding Tools MCP V0 comparison baseline lives in the
separate `adaptive-coding-mcp` repository at `experiment/v0`.

Harness Gateway has not been deployed as a production service. The accepted
permanent-ref V2/V3 runtime remains model-free and has no MCP transport, Coding
Tools MCP client, Tool Broker, delegation, or second model loop. The active
`task/post-v3-tool-broker-authority` worktree separately contains the local
replacement-E1 candidate described below; it has not been merged or deployed.

## Accepted V2 capability plan

The documentation-only V2 plan is at:

```text
docs/exec-plans/active/v2-capability-layer.md
```

ChatGPT has reviewed and accepted the plan. It defines four separately reviewed
slices: V2.0 deterministic bounded
context assembly, V2.1 scoped/versioned memory with SQLite FTS5 and
CJK-compatible lexical search, V2.2 deterministic local/administrator
`SKILL.md` validation and snapshots, and V2.3 exact-reference cross-session
recovery.

The user subsequently authorized V2.0 implementation, and ChatGPT accepted the
deterministic task/event Context Foundation at
`1b5a089b4395dee4d04f9dbe50f89f2e8dcdf732`. It is documented in:

```text
docs/architecture/V2_CONTEXT.md
```

V2.0 is accepted on `main`, `stable`, and `bootstrap/codex`; its 49 focused
tests and the complete 68-test deterministic offline suite passed. It keeps
schema version `1`, adds no migration or dependency, and is not deployed.

The historical `task/v2-context-foundation` implementation branch was deleted
after the accepted fast-forward; its accepted commit remains reachable from
all three permanent refs above. `CONTEXT_PACKET_SCHEMA_VERSION = 1` remains the
public compatibility constant for task/event-only packets. Existing
`ContextPacket.create(...)` and `ContextService.build_context(task_id)` remain
schema 1 with unchanged canonical bytes and digests. The V2.1 plan proposes
separate memory/supported/latest schema constants plus separately named
schema-2 factory and service operations; the accepted V2.1 implementation uses
that path without repurposing the accepted constant or existing APIs.

## Accepted V2.1 Memory Service

The accepted V2.1 plan is at:

```text
docs/exec-plans/active/v2-memory-service.md
```

ChatGPT accepted the substantive plan at
`9bae07eb4dc91a7722b0d17ce50a26484b4b4dd4`. The user subsequently authorized
V2.1-only implementation from exact base
`176fb0df34d743370b39af41bca9e4bed99c4b19`. ChatGPT reviewed and accepted the
implementation at `3684f5176fa48fed7bc3a4b91db6f1e6cd120887`.

V2.1 adds the five-operation Memory Service, additive `0002_memory.sql`,
external-content FTS5 search, immutable revisions, and explicit schema-2 memory
context while preserving schema-1 bytes and APIs. No dependency was added. The
focused Memory suite passed 82/82 and the complete offline suite passed
150/150. The accepted database schema version is `2`, with immutable migrations
`0001_core.sql` and `0002_memory.sql`.

`main`, `stable`, and `bootstrap/codex` were fast-forwarded to the accepted
implementation commit. The merged historical `task/v2-memory-service` branch
was deleted. No production deployment or experiment reference was created.
The V2.2 plan and separately authorized implementation are accepted. The user
authorized V2.3-only implementation after the accepted documentation closeout
on 2026-08-04; the accepted implementation and closeout are recorded in the
V2.3 section below. Accepted V2.1 state is
`plan_review_status: accepted`,
`accepted_plan_candidate: 9bae07eb4dc91a7722b0d17ce50a26484b4b4dd4`,
`implementation_authorized: v2.1-only`,
`implementation_review_status: accepted`,
`accepted_implementation_commit: 3684f5176fa48fed7bc3a4b91db6f1e6cd120887`,
`merge_status: merged`, `implementation_scope: v2.1-only`, and
`experiment_eligible: false`.

The accepted V2.1 runtime still has no MCP transport, Coding Tools MCP client,
Tool Broker, production deployment, code/symbol indexing,
embeddings/vector search, automatic context compression, delegation,
additional model calls, Pi/Hermes Agent loops, network skill installation, or
arbitrary plugin execution.

## Accepted V2.2 Skill Registry

ChatGPT Web accepted the substantive V2.2 plan at
`0f751bbdd972a9921f2d41485be7e0ce3325eba1`. The user separately authorized
V2.2-only implementation from exact plan-closeout base
`985b3e0f51d679f3de00734f15037f8f14a6cb5b`.

ChatGPT Web reviewed the initial candidate at
`7ad012f71e926307ab694f504fd28e3a74185fa2`, requested two bounded P1 fixes,
then accepted the linear implementation at
`79c832388e0cc13bf71db0828d980eaf8a529993` with no remaining P0/P1 findings.

The accepted implementation adds inert Skill contracts and a
restricted `SKILL.md` parser, explicit configured roots, capability-gated
Linux/Windows handle-relative discovery, immutable snapshots/observations/
registry builds, additive `0003_skill_snapshots.sql`, exact registry reads,
and separately named schema-3 skill context. It adds no dependency, execution,
network installation, MCP transport, model/Agent loop, delegation, V2.3,
experiment, or deployment.

The accepted schema version is `3`; `0001_core.sql` and `0002_memory.sql`
remain immutable. Authoritative trusted-mode Linux passed 232/232 with zero
skips and exercised the real native loader/link cases. Windows executed all 232
tests on CPython 3.11.15 and 3.14.6: 231 passed and one native directory-link
fixture skipped because this account lacks link-creation privilege. Native
Windows traversal and hard-link rejection pass.

`main`, `stable`, and `bootstrap/codex` were fast-forwarded to the accepted
V2.2 closeout history. The review branch `task/v2-skill-registry` is retained
under central repository policy. Accepted state is
`implementation_review_status: accepted`,
`accepted_implementation_commit: 79c832388e0cc13bf71db0828d980eaf8a529993`,
`implementation_authorized: v2.2-only`, `merge_status: merged`,
`implementation_scope: v2.2-only`, `experiment_eligible: false`,
`deployed: false`, and
`v2_3_authorized: v2.3-only-after-plan-acceptance`.

## Accepted V2.3 Cross-session Recovery

The V2.3 exact-reference cross-session recovery plan was substantively accepted
at `650c4906fad66efd2bfd9dab457f475a684e31d9` and its documentation closeout
was accepted at `23653056b053c76496fbff68824c13fdb0d48300`. ChatGPT Web then
accepted implementation `b4166d30e9190f98c9210266c007f0f0e37e045b` after the
linear review fixes. It adds schema 4 through `0004_recovery.sql`, immutable
task snapshots, explicit UUID-addressed manifests, exact ordered
references/omissions, bounded task/manifest keyset listing, and deterministic
capture/recovery for packet schemas 1, 2, and 3.

V2.3 remains model-free and does not add MCP transport, a Coding Tools MCP
client, Tool Broker, deployment, live Skill reads, FTS recovery, automatic
resume, a second Agent loop, or delegation. The documentation-only closeout
was accepted at `aa78b7104adc117a4e2852aab3509093daa0c07f`; the V2.3
historical post-closeout synchronization was
`9e55d3ba9503e4e2531c0e3514191632dcb5fc62`. The current permanent refs are at
the accepted V3.3 documentation closeout
`3a5cb39c2d7cd72272a10ce06079eb3d65146eb6`. No post-V1 experiment ref was
created.

Accepted state is `implementation_review_status: accepted`,
`accepted_implementation_commit: b4166d30e9190f98c9210266c007f0f0e37e045b`,
`implementation_authorized: v2.3-only`,
`closeout_review_status: accepted`,
`closeout_sha: aa78b7104adc117a4e2852aab3509093daa0c07f`,
`permanent_ref_state_sha: 9e55d3ba9503e4e2531c0e3514191632dcb5fc62`,
`merge_status: merged`,
`implementation_scope: v2.3-only`, `experiment_eligible: false`, and
`deployed: false`.

The implementation-specific boundary and verification record are documented in
`docs/architecture/V2_RECOVERY.md`.

## Accepted V3.0 Code Snapshots, V3.1 Code Graph, V3.2 Impact Analysis, and V3.3 Code Context

The V3 code-intelligence plan is accepted at
`81f50823c29e98c388e52d007897f5f09dc17b55`; its narrowly scoped V3.0
capture-provenance amendment is accepted at
`36e50ec0aa6c045af1aece5c9e84948ae904ef83` and freezes the identifier bound
at 128 UTF-8 bytes. ChatGPT Web accepted V3.0 implementation
`fe72aee0823d773f2af3110e9f8b816187f97e9d` and documentation closeout
`87592cad2c68288ff546972d4850a31542a9c583`.

The separately authorized V3.1 implementation
`7047fd5d583da528d393f0f8398d67b874454303` adds deterministic exact-runtime
AST symbols, closed syntactic edges, finite omissions, immutable schema-6 graph
facts, and bounded exact reads without live workspace scans or raw-source
persistence. Trusted Linux CPython 3.11.15 passed focused `31/31`, full
`304/304` with zero skips, and `compileall`. ChatGPT Web accepted its corrected
documentation-only closeout at
`bfe277e28c94d1c94854c3be65811d0f8b0dd045`.

The separately authorized V3.2 implementation
`06e7329764dbdcb7616bda311bc411bb8c03d7a7` adds deterministic bounded
forward/reverse impact analysis over one caller-selected exact graph build.
ChatGPT Web accepted that exact commit under
`implementation-v3.2-fix2-06e7329764db-3` with no P0, P1, or P2 findings;
trusted Linux passed focused `47/47`, full `320/320` with zero skips, and
`compileall`. Its documentation-only closeout `8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1` was accepted under
`closeout-v3.2-8a25c83c6104-1`, and `main`, `stable`, and `bootstrap/codex` were atomically
normalized to that exact SHA under `permanent-ref-v3.2-normalize-8a25c83-1`.

The V3.3 implementation `fd9489e6c689bea04e3c143680ff01f53a583d94` on
`task/v3-code-context` is the direct child
of `8a25c83c6104e4238a8a665e7c1bc50c29ebd8b1`. It adds the independent schema-1 `CodeContextPacket`, frozen
request and exact tagged fact contracts, complete-wrapper byte accounting,
canonical digests, mandatory caller-ranked roots, closed candidate construction,
exact V3.2 result replay, and deterministic item-before-byte prefix selection.
`SQLiteStorage.build_code_context(...)` reads one exact verified schema-6 graph
in a single transaction. It never selects a latest build, reads source,
persists a context packet or result, changes a task, executes code, or calls a
model.

ChatGPT Web accepted `fd9489e6c689bea04e3c143680ff01f53a583d94` under request
`implementation-v3.3-fd9489e6c689-1` with no P0, P1, or P2 findings. Trusted Linux CPython 3.11.15 passed focused `62/62`; bounded full
partitions totalled `404/404` with zero skips, and `compileall` passed. The Web
environment explicitly could not reproduce the local handoff's single
`335`-test full-suite shape. Local CPython 3.11.15 passed focused `62/62`,
complete `335` with the one existing Windows directory-link privilege skip,
and `compileall`.

ChatGPT Web accepted the V3.3 documentation-only closeout
`3a5cb39c2d7cd72272a10ce06079eb3d65146eb6` under
`closeout-v3.3-3a5cb39c2d7c-1`; `main`, `stable`,
`bootstrap/codex`, and `task/v3-code-context` were atomically normalized to
that SHA under `permanent-ref-v3.3-normalize-3a5cb39-1`. Schema remains `6`;
no V3.3 migration, dependency, deployment, or experiment exists.

## Post-V3 execution-plane implementation

The accepted execution-plane plan is
`docs/exec-plans/active/post-v3-execution-plane.md`. The active replacement-E1
implementation plan is
`docs/exec-plans/active/post-v3-tool-broker-authority.md` on
`task/post-v3-tool-broker-authority`, based on the E0-R permanent state
`b25cc7c476a76609b4051231a8da7a304d22c341`. The frozen staged sequence is:

1. E1 transport-free Tool Broker and schema-7 invocation audit;
2. E2 fixed Coding Tools MCP VPS outbound adapter and raw catalog drift gate;
3. E3 inbound Gateway MCP read-only vertical MVP;
4. E4 durable idempotent task lifecycle writes plus separately authenticated,
   one-use approved mutating coding alpha; and
5. E5 isolated canary, compatible rollback, and first restricted release.

The required coding backend is exactly
`https://mcp.oceanode.space/mcp`. The plan stores no raw tool
arguments/results or credentials, performs no automatic retry/replay, and maps
every ambiguous post-dispatch result to `outcome_unknown`. V4 delegation,
models, autonomous continuation, alternate backends, and Coding Tools MCP
service modification remain outside this sequence.

On 2026-08-16 the user removed ChatGPT Web and intermediate user review from the
development gate and authorized continuous local development through E4.
Replacement-E1 Slices A-C are complete in the local worktree: deterministic
authority and Tool contracts, additive schema 7 with exact SQLite
readiness/transactions, and a transport-free Tool Broker. The real offline
`offline.echo` vertical path runs AuthorityService -> SQLite dispatch claim ->
post-commit fake adapter -> terminal persistence without storing raw
arguments/results or replaying the adapter. Slice D factual documentation,
concurrency/crash verification, semantic reopen checks, containment,
trust-boundary hardening, and transaction artifacts are complete locally. The
intermediate candidate identity is `pending-local-commit` and nothing is pushed
remotely. The same linear local work now proceeds to E2, E3, and E4;
those slices are authorized next but are not yet implemented. Push and VPS
delivery occur only after E4 is complete and verified. E5, deployment,
experiment, and V4 remain inactive.

## Planned module boundary

```text
src/harness_gateway/
├── server.py
├── core/
│   ├── contracts.py
│   ├── tasks.py
│   ├── events.py
│   ├── context.py
│   ├── code_graph.py
│   ├── code_impact.py
│   ├── code_context.py
│   └── extensions.py
├── memory/
│   ├── store.py
│   └── search.py
├── skills/
│   ├── loader.py
│   └── registry.py
├── tools/
│   ├── broker.py
│   └── coding_tools_client.py
├── delegation/
│   ├── service.py
│   └── hermes_worker.py
└── storage/
    ├── sqlite.py
    └── migrations/
```

Only modules required by an accepted active execution plan may be created.

## Offline verification

Run the complete suite from the repository root:

```bash
python -m unittest tests.test_context -v
python -m unittest discover -s tests -p 'test_*.py' -v
python -m compileall -q src tests
```

Run the health entrypoint without installing the package:

```bash
cd src
python -m harness_gateway.server --db ../runtime/harness.db health
```

## Development model

- The user owns architecture and delivery gates; ChatGPT Web review is not a
  current development gate.
- Desktop Codex implements the established local sequence continuously through
  E4 on task history.
- Intermediate E1-E4 state is local only; remote push and VPS delivery wait for
  verified E4 completion.
- Permanent branches are never used as scratch directories.
- No permanent-ref move or deployment occurs without explicit user direction.
