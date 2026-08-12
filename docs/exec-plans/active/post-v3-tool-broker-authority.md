# Replacement E1: Transport-free Tool Broker and Single Policy Authority

Status: linear correction candidate after ChatGPT Web plan review

Date: 2026-08-12

Required base: `b25cc7c476a76609b4051231a8da7a304d22c341`

Branch: `task/post-v3-tool-broker-authority`

Scope: replacement-E1 only

Implementation present: `false`

Experiment eligible: `false`

Deployed: `false`

## Purpose and activation gate

This is the activating implementation plan required by accepted ADR-0003 and
the accepted E0-R authority rebaseline. It freezes the exact contracts, bounds,
schema-7 inventory, digest graph, transactions, recovery rules, and verification
matrix for replacement E1 before runtime or migration code is created.

The user has separately authorized replacement-E1 implementation. That
authorization activates this planning gate, not an unreviewed migration. Runtime
implementation begins only after ChatGPT Web accepts the exact plan commit.

The historical dirty `task/post-v3-tool-broker` worktree remains a read-only
salvage source. No source file is copied wholesale. The accepted E0 reliability
mechanisms are selectively adapted under ADR-0003; every prior OAuth-scope,
`policy_sha256`, approval-as-authority, or operational `lease` meaning is
removed.

## Exact slice boundary

Replacement E1 adds only:

- model-free deterministic authority and Tool contracts;
- an `authority/service.py` business service behind private repository,
  evidence-provider, and trusted-clock Protocols;
- an offline trusted authority fixture and an `offline.echo` binding for tests;
- immutable `TaskCapabilityLease` lifecycle and exact-head CAS;
- transport-free Tool Broker prepare, dispatch, terminal, and recovery paths;
- additive `0007_tool_invocations.sql` and exact SQLite readiness;
- append-only authority, authorization, admission, Tool, denial, observation,
  and containment audit facts;
- a deterministic offline fake adapter; and
- deterministic offline tests and factual architecture/state documentation.

It adds no MCP/HTTP transport, socket, listener, endpoint, bearer validator,
production provider/key loader, Coding Tools client, network call, dependency,
deployment, experiment, model, Agent loop, automatic escalation, automatic
continuation, delegation, E2-E5 behavior, V4 behavior, or production Coding
Tools MCP change. It does not reimplement file, shell, Git, PTY, or sandbox
execution.

`coding_tools_vps` remains a closed adapter identifier for future E2 rows, but
E1 readiness rejects it in the offline composition. `mutating` and
`session_control` effects, every process/session/network wrapper, containment
backend I/O, and task creation remain unavailable.

## Closed capability and resource vocabulary

The schema-1 `TaskCapability` vocabulary is exactly:

```text
harness.task.read
harness.task.write
coding.workspace.read
coding.workspace.write
coding.git.read
coding.git.write
coding.process.exec
coding.process.session
coding.network.outbound
```

The schema-1 resource kinds are exactly:

```text
operation_task
execution_target
workspace_root
```

A grant is exactly one tuple
`(capability, resource_kind, resource_identity_digest)`. Every component uses
its exact lowercase spelling; the resource identity is a lowercase SHA-256.
Grants are sorted lexicographically by the UTF-8 bytes of all three fields,
duplicates are invalid, and tuple subset is exact member inclusion. There is no
wildcard, prefix, implication, inherited union, delta merge, or caller/provider
declared requirement.

The capability-to-resource matrix is exact:

| Capability | Required resource kinds |
| --- | --- |
| `harness.task.read`, `harness.task.write` | `operation_task` only |
| `coding.workspace.read`, `coding.workspace.write` | `workspace_root` only |
| `coding.git.read`, `coding.git.write` | `workspace_root` only |
| `coding.process.exec`, `coding.process.session`, `coding.network.outbound` | one `execution_target` grant plus one `workspace_root` grant |

The only activated E1 binding is:

| Wrapper | Adapter | Effect | Exact required grant tuple |
| --- | --- | --- | --- |
| `offline.echo` | `offline_fake` | `read_only` | `harness.task.read` at the exact operation-task digest |

All other wrappers are absent from the binding provider and therefore
`invalid_tool`; the remaining vocabulary is frozen for storage validation but
grants no executable E1 operation.

### Normative resource-identity preimages

The three resource digests are not opaque implementation choices. Each is the
lowercase hexadecimal SHA-256 of exactly the UTF-8 bytes of one compact,
sorted-key JSON object, with no BOM, trailing newline, or alternate encoding.
The JSON serializer is the contract in this plan (`ensure_ascii=false`,
`sort_keys=true`, `separators=(',', ':')`); all values below are strings except
the literal integer `schema_version: 1`. Construction is exactly
`sha256(canonical_json_bytes).hexdigest()` with no prefix or suffix bytes;
domain separation is solely the exact `digest_domain` JSON member.

| Resource kind | Canonical input and normalization | Exact JSON members (before sorted-key serialization) | Domain tag |
| --- | --- | --- | --- |
| `operation_task` | `operation_task_id` must be canonical lowercase hyphenated UUID text; parse with the repository UUID validator and re-emit `str(UUID(value))` | `schema_version=1`, `digest_domain`, `operation_task_id` | `harness.gateway.resource.operation_task.v1` |
| `execution_target` | `execution_target_id` is trusted ToolBinding text, encoded as UTF-8, restricted to ASCII lower-case `[a-z0-9][a-z0-9._:-]{0,255}`; no trimming, case-folding, or path interpretation occurs | `schema_version=1`, `digest_domain`, `execution_target_id` | `harness.gateway.resource.execution_target.v1` |
| `workspace_root` | Raw input is first passed through the existing `core.tasks.normalize_workspace_root` contract: `os.fspath`, text-only, nonempty/no-NUL, `Path(raw).resolve(strict=False)`, UTF-8 encoding, and the existing byte bound. The resulting exact `tasks.workspace_root` text is the only hash input; callers cannot supply a digest in its place | `schema_version=1`, `digest_domain`, `workspace_root` | `harness.gateway.resource.workspace_root.v1` |

The preimage object uses the exact canonical value named in the second column
under the exact key named in the third column;
the domain tag is never inferred from a caller, provider, adapter, path, or
capability. Implementations must recompute all three digests from the stored
task/binding values during prepare, dispatch, and readiness and reject any
parity failure. A conformance vector is fixed as follows: for
`operation_task_id="00000000-0000-4000-8000-000000000001"`, the literal
preimage bytes are
`{"digest_domain":"harness.gateway.resource.operation_task.v1","operation_task_id":"00000000-0000-4000-8000-000000000001","schema_version":1}`;
its byte count is `140` and its lowercase SHA-256 is exactly
`d342a915b293b5b7923d3dfde66848a02dd20c939b81f7bc3a71e8390ef01827`.
Tests freeze this exact vector. Execution-target and workspace-root tests likewise freeze
literal platform-appropriate canonical preimages and digests.

## Frozen contract and byte bounds

All persisted contract schema versions in this slice are `1`. UUID values use
canonical lowercase hyphenated text. SHA-256 values are lowercase hexadecimal.
Canonical timestamps are exactly 27 ASCII bytes in
`YYYY-MM-DDTHH:MM:SS.ffffffZ` form and must round-trip through the UTC parser.
Canonical JSON is UTF-8, sorted-key, compact, rejects duplicate keys and
non-finite values, and permits no semantically equivalent alternate bytes.

```text
MAX_TASK_CAPABILITY_GRANTS = 32
MAX_TASK_CAPABILITY_GRANTS_JSON_BYTES = 8_192
MAX_CAPABILITY_BYTES = 64
MAX_RESOURCE_KIND_BYTES = 32
MAX_TASK_CAPABILITY_LEASE_SECONDS = 3_600
MAX_AUTHORITY_CLOCK_SKEW_SECONDS = 30

MAX_AUTHORITY_PROVIDER_ID_BYTES = 128
MAX_AUTHORITY_PROVIDER_KEY_ID_BYTES = 128
MAX_STABLE_PRINCIPAL_BINDING_ID_BYTES = 256
MAX_PRINCIPAL_HMAC_KEY_ID_BYTES = 64
MAX_PROJECT_ID_BYTES = 256
MAX_EXECUTION_TARGET_ID_BYTES = 256
MAX_AUTHORITY_RECEIPT_REFERENCE_BYTES = 2_048
MAX_AUTHORITY_AUDIT_PAYLOAD_BYTES = 16_384

MAX_TOOL_ADAPTER_ID_BYTES = 64
MAX_TOOL_NAME_BYTES = 128
MAX_TOOL_ACTOR_BYTES = 256
MAX_TOOL_TRACE_ID_BYTES = 256
MAX_TOOL_ARGUMENT_BYTES = 1_048_576
MAX_TOOL_ARGUMENT_DEPTH = 32
MAX_TOOL_ARGUMENT_VALUES = 16_384
MAX_TOOL_ARGUMENT_KEYS = 8_192
MAX_TOOL_RESULT_BYTES = 8_388_608
MAX_TOOL_RESULT_ITEMS = 256
MAX_TOOL_CONTENT_ITEM_BYTES = 4_194_304
MAX_TOOL_ERROR_METADATA_BYTES = 4_096
MAX_TOOL_AUDIT_PAYLOAD_BYTES = 16_384

MAX_PREPARED_PER_TASK = 32
MAX_GLOBAL_ADAPTER_CALLS = 4
MAX_TASK_ADAPTER_CALLS = 1
MAX_TOOL_INVOCATIONS_PER_TASK = 10_000
TOOL_QUEUE_CAPACITY = 0
PREPARED_TTL_SECONDS = 300
DISPATCH_CLAIM_SECONDS = 660
MAX_DISPATCH_CLAIM_SECONDS = 1_260
HARD_CALL_TIMEOUT_SECONDS = 600
CANCEL_GRACE_SECONDS = 2
TERMINAL_COMMIT_GRACE_SECONDS = 30
DISPATCH_CLAIM_SAFETY_SECONDS = 28
```

Configuration may lower admission/count/result limits but cannot change
canonical schema bytes, raise the compiled maxima, make a value unbounded, or
change E1's exact 660-second claim. Startup requires:

```text
DISPATCH_CLAIM_SECONDS == 660
DISPATCH_CLAIM_SECONDS <= MAX_DISPATCH_CLAIM_SECONDS
DISPATCH_CLAIM_SECONDS >= HARD_CALL_TIMEOUT_SECONDS
  + CANCEL_GRACE_SECONDS
  + TERMINAL_COMMIT_GRACE_SECONDS
  + DISPATCH_CLAIM_SAFETY_SECONDS
```

Schema accepts a positive claim duration through 1,260 seconds for future
compatible readers; E1-E3 runtime rows are exactly 660 seconds. Claim ownership
is half-open: a worker owns it only while
`effective_now < dispatch_claim_expires_at`.

## Trusted authority channel and lifecycle

E1 defines a private `TrustedAuthorityProvider` Protocol and a deterministic
offline implementation. The provider returns a closed, validated
`AuthorityEvidence` value containing provider/key IDs, exact action, binding,
expected-head facts, complete proposed grant tuple where applicable,
evidence-issued/expiry times, evidence ID digest, nonce digest, and either an
embedded canonical receipt payload or exact signed-receipt reference. Its
validated value also carries `presented_evidence_sha256`, the SHA-256 of the
exact one-use signed/embedded evidence bytes as received before parsing; this is
the persisted `presented_bytes_sha256` used for duplicate/conflict comparison.
The provider never
returns a ready-made authorization decision, action classification, resource
identity, or merged grants.

Production authentication, signatures, key loading, and external receipt
retrieval are outside E1. E1 tests use retained verify-only in-memory keys and
prove provider/key rotation behavior. The provider validates the evidence ID as
the schema-defined identity from the trusted envelope, validates the nonce as a
separate one-use 32-byte value whose persisted form is SHA-256, and rejects any
noncanonical provider/key/action/binding/time/receipt projection before the
repository identity lookup. No raw key, credential, token, grant message, path,
or resource plaintext is persisted or logged.

The stable family key is the exact canonical tuple:

```text
(project_id, operation_task_id, stable_principal_binding_id,
 execution_target_id, workspace_root_sha256)
```

It has at most one current-head row. Persisted head kinds are exactly `active`,
`revoked`, and `expired_observed`; `empty` is only the nonpersisted expected
absence sentinel.

Version-creating actions are `issue`, `replace`, `grant`, `restrict`, `renew`,
and `reissue`. They require a nonempty complete tuple and Harness-derived
`issued_at == not_before == effective_authority_now`, with
`effective_authority_now < expires_at <= effective_authority_now + 3600s`.
These checks precede classification. `revoke` accepts no tuple/window/version.
`observe_expiry` is a system observation, not user evidence.

For an effective active head, equality is rejected; a proper tuple superset
with no earlier expiry is `grant`; a tuple subset with no later expiry and at
least one strict dimension is `restrict`; equal tuple with later expiry is
`renew`; every other valid mixed/incomparable change is `replace`. `issue` is
absence to active. `reissue` is terminal or time-expired active to a fresh
version. No old version is ever selected again.

Every head change supplies exact expected family, head ordinal, head kind,
head transition ID/digest, selected lease version ID/digest, or the canonical
expected-empty sentinel. The transaction uses `BEGIN IMMEDIATE`, reconstructs
the exact history, captures one source time, performs exact-head CAS, and writes
the new immutable version when applicable, receipt/system observation,
transition, audit event, head projection last, and high-water mark atomically.

## Trusted time

`authority_time_high_water` has exactly one singleton row with key `1` once the
first authority-time-consuming fact commits. Absence means no prior mark.
Every authority transaction invokes the injected trusted clock exactly once.
If the source is unavailable or noncanonical, it fails closed. If
`source_now + 30s < high_water_before`, positive authority operations and new
prepare/dispatch authorization fail closed. Otherwise:

```text
effective_authority_now = max(source_now, high_water_before)
high_water_after = effective_authority_now
```

All lifecycle, expiry, decision, and claim comparisons use the effective value.
The before/effective/after timestamps are bound into their appropriate facts.
The high-water write is in the same transaction as every accepted authority
change, authorization, authenticated denial, conflict/replay pair, duplicate
observation, expiry observation, or containment request that consumes authority
time. Readiness reconstructs every referenced before/after edge and rejects
regression, gaps, noncanonical times, or a stored mark unequal to the maximum
committed after mark. Equality at `expires_at` is expired.

## Canonical digest graph

Every digest hashes UTF-8 bytes of a compact canonical JSON object beginning
with exact `schema_version` and `digest_domain`. Absent optional fields use
JSON `null`; absent tuple facts use canonical `[]` plus its digest/count.
Storage-generated integer sequences and mutable projections never enter a
semantic digest.

The acyclic order is:

```text
grants_sha256
  -> lease_sha256 (binds preallocated receipt_id, not receipt_sha256)
  -> receipt_sha256 (binds lease/transition/audit identities and lease digests)
  -> authority_transition_sha256 (binds receipt_sha256)
  -> authority_audit_sha256 (binds transition_sha256)

request_sha256 + tool_binding_sha256 + transition_intent_sha256
  + lease/head/grants/time evidence
  -> authorization_sha256
  -> tool_transition_sha256 (binds completed authorization_sha256)
  -> Tool audit payload bytes

admission inputs -> admission_sha256 -> tool_transition_sha256

presented evidence bytes -> authority_evidence_observation_sha256
  -> authority_block_audit_sha256 when atomically paired
```

`request_sha256` binds caller-owned request semantics plus trusted task,
principal-HMAC, target/workspace, adapter/tool/effect, tool-binding digest,
required-grant digest/count, arguments digest/counts, fixed deadline and
prepared expiry, retry identity, actor, and trace. It does not bind mutable
lease/head/time/authorization/admission facts.

`tool_binding_sha256` binds only the binding schema, adapter, tool, effect,
integration/enforcement-envelope digests, and exact required grants. It is
non-authorizing. `authorization_sha256` is phase-separated (`prepare` or
`dispatch`), non-transferable, and binds invocation/request/phase, task and
invocation versions, intended transition identity/digest, tool binding,
family/version/lease/grants, required/effective grants, head transition, and
effective authority time. `admission_sha256` independently binds the same
transition intent plus finite task/kill-switch/integration/enforcement/quota/
deadline/cancellation/adapter-budget decisions. Neither digest depends on the
final transition digest.

## Schema 7 exact inventory

Migration `0007_tool_invocations.sql` is additive and contains only `CREATE`
statements. Migrations `0001` through `0006` remain byte-immutable. Schema 7 has
these exact seventeen tables:

```text
task_capability_lease_versions
task_capability_lease_heads
task_capability_transitions
authority_receipts
authority_expiry_observations
authority_evidence_observations
principal_binding_observations
authority_time_high_water
task_authorization_decisions
tool_admission_decisions
authority_block_audits
containment_requests
containment_attempts
tool_invocations
tool_invocation_transitions
tool_invocation_outcomes
tool_dispatch_claims
```

### Authority tables

`task_capability_lease_versions` stores the immutable lease binding listed in
ADR-0003, complete grants JSON/digest/count, validity, receipt identity,
previous lease digest, and `lease_sha256`. Primary key is `lease_version_id`;
`UNIQUE(lease_family_id, lease_version)` and `UNIQUE(lease_sha256)` prevent gaps
and duplicate semantic versions. It references the exact task. Update/delete
triggers reject all mutation.

`task_capability_lease_heads` stores one row per family: the full stable family
key, selected lease ID/digest/version, head kind, head ordinal, transition
ID/digest, and updated time. Primary key is `lease_family_id`; the stable family
key is unique. Only the repository's exact CAS statement may insert or advance
one ordinal. Triggers reject ordinal gaps, binding drift, old-version selection,
and non-CAS updates; delete is forbidden.

`task_capability_transitions` is append-only with a global integer sequence,
UUID, family, zero-based contiguous head ordinal, from/to head kind (nullable
only for issue), action, expected and result lease/head facts, receipt or expiry
observation linkage, effective time, actor/trace, Harness event ID/sequence,
previous transition digest, and transition digest. It is unique by
`(lease_family_id, head_ordinal)`, event, receipt/system-observation identity,
and digest.

`authority_receipts` stores the exact ADR-0003 successful user-receipt fields,
including the four complete selected/effective tuple JSON/digest/count triples,
old/new/result-selected lease digests, evidence/time facts, transition/audit
identities, `accepted_once`, optional external reference, and receipt digest.
The primary key is `receipt_id`; `evidence_id_sha256` is independently unique
among successful receipts, and `(provider_id, provider_key_id, nonce_sha256)`
is independently unique among successful receipts. The first authenticated,
trusted-provider-validated presentation of an evidence identity is its
immutable original record: either
the successful receipt or a `rejected_original` evidence observation if no
receipt committed. Malformed, unauthenticated, wrong-provider/key, or
untrusted-signature inputs never reserve evidence/nonce identity. Before head
lookup/validation, the repository resolves by
`evidence_id_sha256` alone across receipt and rejected-original indexes,
then compares exact provider/key, nonce, presented-bytes digest, action, and
binding facts. Equal bytes and facts are an idempotent duplicate; changed bytes,
nonce, or identity facts become `conflicting_reuse`. Independently, it resolves
`(provider_id, provider_key_id, nonce_sha256)` across the same two original
record domains; a nonce already bound to another evidence ID is
`replay_rejected`. `BEGIN IMMEDIATE` serializes original-record creation, and
insert triggers reject a receipt when a rejected-original observation exists
or a rejected-original observation when a receipt/original observation exists.
A
composite evidence/nonce uniqueness key cannot substitute for these two
lookups. The receipt is immutable and references the exact transition after
mutually preallocated rows are inserted with deferred foreign keys. Every
successful receipt and every rejected-original/denial pair is linked to the
storage-owned audit row and reserved Harness event declared in the DDL; the
event payload contains only canonical digests/counts and finite codes. No
authority fact is complete until event identity/sequence and payload parity
pass same-transaction and reopen checks.

`authority_expiry_observations` stores the separately typed system
`observe_expiry` fact: expected/result head facts, selected/effective grant
digests/counts, expired lease digest, before/effective/after authority time,
transition/audit identities, previous observation digest, and observation
digest. It contains no provider, user-evidence, nonce, or proposed-grant field
and is immutable.

`authority_evidence_observations` stores immutable `rejected_original`,
`idempotent_duplicate`, `conflicting_reuse`, or `replay_rejected` facts:
receipt/evidence/nonce/
presented-bytes digests, effective time, per-evidence ordinal, previous
observation digest, optional linked authority-block identity, and observation
digest. It is unique by observation ID and
`(evidence_id_sha256, evidence_ordinal)`. Observation ordinals are contiguous
from zero independent of whether the original is a receipt; when the first
authenticated attempt fails after trusted evidence validation, ordinal zero is
exactly `rejected_original` and is atomically paired with its authority-change
denial. When a receipt is the original, ordinal zero may instead be the first
later duplicate/conflict/replay observation. Only `rejected_original` becomes
an original identity/nonce binding; all other observation kinds are audit facts
and never authority.

`principal_binding_observations` stores authority-neutral exact old/new HMAC
key IDs/HMAC digests for one stable binding, effective time, previous
observation digest, and observation digest. It cannot reference or change a
head/version/grant.

`authority_time_high_water` stores singleton key `1`, canonical high-water
timestamp, last consuming fact kind/ID/digest, and monotonically increasing
version. Readiness reconstructs it from the linked facts; direct delete or
regression is forbidden.

### Decision and block tables

`task_authorization_decisions` is immutable and phase-separated. It stores the
exact decision and transition-intent fields defined above, the complete
effective/required grant digests and counts, decision time, and
`authorization_sha256`. It has `UNIQUE(invocation_id, phase)` and cannot be
created by a caller/provider/adapter.

`tool_admission_decisions` is immutable and phase-separated. It stores only
finite operational decision codes and their evidence digests/counts plus
`admission_sha256`; it contains no lease or missing-grant tuple and has
`UNIQUE(invocation_id, phase)`.

`authority_block_audits` is append-only and typed. It stores record shape
(`full`, `delta`, or `saturation`), fixed UTC window start, stable aggregation
key digest, per-key ordinal, finite public/internal reason, proven binding
digests, previous record and global chain digests, occurrence/count, typed Tool
or authority-change fields, optional paired evidence-observation digest, and
record digest. CHECK/trigger guards require exactly the correct fields for
`tool_authorization_denial` versus `authority_change_denial` and for each shape.

`containment_requests` stores one immutable exact-bound negative request with
closed trigger, operation/claim/binding/required-grant/head/time evidence,
timestamps, previous digest, and request digest. Its unique key is the exact
live operation/session stop identity, not the trigger; converging triggers
resolve to the existing request. `containment_attempts` is a separate
append-only fact family with request ID, backend-attempt claim digest, state
(`already_terminal`, `confirmed_stopped`, or `outcome_unknown`), attempt
ordinal, timestamps, and outcome digest. It has a unique
`(operation_id, session_owner_or_claim_digest)` stop-claim key, so different
triggers cannot create multiple backend attempts for one live operation. For a
Tool dispatch, `operation_id` is the exact invocation UUID and
`session_owner_or_claim_digest` is the live `DispatchClaim.claim_sha256`; for a
future session it is the root invocation UUID plus the exact owner/fence digest.
The no-session sentinel is valid only for the kill-switch scan before a live
claim/session is identified and cannot own an attempt row. A recovered later
claim is a different live operation instance and therefore a different stop
identity even if the invocation ID is retained.
E1 creates only the request and, for an already-terminal operation, an
`already_terminal` fact; it makes zero backend stop calls. The
`confirmed_stopped` and `outcome_unknown` rows are schema-compatible inert
storage states only; no E2/E3 runtime or consumer is implemented or authorized
by E1. A later separately accepted plan may append such a fact without updating
the immutable request.

Both containment tables persist the complete restart-proof binding surface:
`project_id`, `operation_task_id`, `stable_principal_binding_id`,
`execution_target_id`, `workspace_root_sha256`, dispatch claim ID/digest,
required-grants digest/count, trigger head-transition ID/digest, and effective
authority time. `binding_sha256` and `head_evidence_sha256` are derived checks,
not substitutes for those columns. Requests chain globally by
`previous_request_sha256` in `(requested_at, request_id)` order; attempts chain
per request by contiguous `attempt_ordinal` and `previous_attempt_sha256`.
Readiness reconstructs both chains.

### Tool reliability tables

`tool_invocations`, `tool_invocation_transitions`, and
`tool_invocation_outcomes` retain the accepted finite E0 reliability model with
these replacements:

- `policy_sha256` becomes non-authorizing `tool_binding_sha256`;
- required scopes become complete required-grants JSON/digest/count;
- request identity removes token/scope authority and separates principal
  authentication evidence;
- prepare and dispatch authorization/admission IDs and digests are distinct;
- the invocation binds prepare lease/head evidence, while dispatch binds its
  independently current lease/head evidence in the dispatch decision;
- no operational field contains `lease` in its name; and
- offline-fake outcomes are restricted to `none` or `normalized_result` with
  null transport/session correlation.

The Tool tables use `operation_task_id` consistently as their physical and
semantic task binding; no second task identity column exists. The retained Tool
state/version/current ordinal, terminal timestamps, complete-result digest/
byte/item counts, failure/unknown codes, `tool_is_error`, and actor/trace facts
are exact columns in the appendix and retain the complete E0 matrices.

`tool_dispatch_claims` is a separate immutable ownership history, rather than a
mutable authority field. It stores claim ID, invocation, worker-instance HMAC,
nonce digest, exact 660-second duration, claimed/expires/released times, release
kind, transition linkage, previous claim digest, and claim digest. An invocation
has at most one claim in E1. Release fields are written only by the repository's
matching-claim terminal/recovery CAS and are reconstructible from transitions.

The retained Tool state vocabulary is exactly `prepared`, `dispatching`,
`rejected`, `cancelled`, `timed_out`, `succeeded`, `tool_error`,
`protocol_error`, and `outcome_unknown`. The retained reason/proof/failure/
unknown/digest-kind vocabularies and the complete edge/nullability matrix are
the accepted E0 definitions in `post-v3-execution-plane.md` lines 176-295 and
685-717, except the literal unknown reason `dispatch_lease_expired` is replaced
byte-for-byte by `dispatch_claim_expired`, OAuth/approval authority failures are
unreachable in E1, and capability shortage is the nonterminal
`ToolAuthorizationBlock(capability_required)` rather than a Tool failure code.
No other enum value or edge is admitted. The appendix columns realize that
matrix directly.

### Exact indexes and trigger families

The plan freezes these indexes; implementation uses these exact names and the
key order/predicates frozen below:

```text
ux_task_capability_lease_versions_family_version
ux_task_capability_lease_versions_digest
ux_task_capability_lease_heads_binding
ux_task_capability_transitions_family_ordinal
ux_task_capability_transitions_event
ux_authority_receipts_evidence_identity
ux_authority_receipts_provider_key_nonce
ux_authority_receipts_transition
ux_authority_expiry_observations_transition
ux_authority_evidence_observations_evidence_ordinal
ux_authority_evidence_observations_original_identity
ux_authority_evidence_observations_original_provider_key_nonce
ux_principal_binding_observations_binding_ordinal
idx_authority_block_audits_window_kind_binding
ux_authority_block_audits_aggregation_ordinal
idx_authority_block_audits_global_sequence
ux_task_authorization_decisions_invocation_phase
ux_tool_admission_decisions_invocation_phase
ux_containment_requests_operation_session
ux_containment_attempts_operation_session
idx_containment_requests_state_order
idx_tool_invocations_task_state_order
idx_tool_invocations_state_order
idx_tool_invocations_retry
ux_tool_invocations_task_mutating_root_nonterminal
ux_tool_invocation_transitions_invocation_ordinal
ux_tool_invocation_transitions_event
idx_tool_invocation_transitions_task_sequence
ux_tool_invocation_outcomes_transition
ux_tool_dispatch_claims_invocation
idx_tool_dispatch_claims_expiry
```

Their exact table/key/predicate mappings are:

```text
ux_task_capability_lease_versions_family_version = task_capability_lease_versions(lease_family_id ASC, lease_version ASC)
ux_task_capability_lease_versions_digest = task_capability_lease_versions(lease_sha256 ASC)
ux_task_capability_lease_heads_binding = task_capability_lease_heads(project_id ASC, operation_task_id ASC, stable_principal_binding_id ASC, execution_target_id ASC, workspace_root_sha256 ASC)
ux_task_capability_transitions_family_ordinal = task_capability_transitions(lease_family_id ASC, head_ordinal ASC)
ux_task_capability_transitions_event = task_capability_transitions(event_id ASC)
ux_authority_receipts_evidence_identity = authority_receipts(evidence_id_sha256 ASC)
ux_authority_receipts_provider_key_nonce = authority_receipts(provider_id ASC, provider_key_id ASC, nonce_sha256 ASC)
ux_authority_receipts_transition = authority_receipts(transition_id ASC)
ux_authority_expiry_observations_transition = authority_expiry_observations(transition_id ASC)
ux_authority_evidence_observations_evidence_ordinal = authority_evidence_observations(evidence_id_sha256 ASC, evidence_ordinal ASC)
ux_authority_evidence_observations_original_identity = authority_evidence_observations(evidence_id_sha256 ASC) WHERE observation_kind = 'rejected_original'
ux_authority_evidence_observations_original_provider_key_nonce = authority_evidence_observations(provider_id ASC, provider_key_id ASC, nonce_sha256 ASC) WHERE observation_kind = 'rejected_original'
ux_principal_binding_observations_binding_ordinal = principal_binding_observations(stable_principal_binding_id ASC, observation_ordinal ASC)
idx_authority_block_audits_window_kind_binding = authority_block_audits(window_start ASC, record_shape ASC, binding_sha256 ASC, aggregation_key_sha256 ASC)
ux_authority_block_audits_aggregation_ordinal = authority_block_audits(aggregation_key_sha256 ASC, aggregation_ordinal ASC)
idx_authority_block_audits_global_sequence = authority_block_audits(global_sequence ASC)
ux_task_authorization_decisions_invocation_phase = task_authorization_decisions(invocation_id ASC, phase ASC)
ux_tool_admission_decisions_invocation_phase = tool_admission_decisions(invocation_id ASC, phase ASC)
ux_containment_requests_operation_session = containment_requests(operation_id ASC, session_owner_or_claim_sha256 ASC)
ux_containment_attempts_operation_session = containment_attempts(operation_id ASC, session_owner_or_claim_sha256 ASC)
idx_containment_requests_state_order = containment_requests(requested_at ASC, request_id ASC)
idx_tool_invocations_task_state_order = tool_invocations(operation_task_id ASC, state ASC, created_at ASC, invocation_id ASC)
idx_tool_invocations_state_order = tool_invocations(state ASC, prepared_expires_at ASC, invocation_id ASC)
idx_tool_invocations_retry = tool_invocations(retry_of_invocation_id ASC, invocation_id ASC) WHERE retry_of_invocation_id IS NOT NULL
ux_tool_invocations_task_mutating_root_nonterminal = tool_invocations(operation_task_id ASC) WHERE effect = 'mutating' AND state IN ('prepared','dispatching')
ux_tool_invocation_transitions_invocation_ordinal = tool_invocation_transitions(invocation_id ASC, ordinal ASC)
ux_tool_invocation_transitions_event = tool_invocation_transitions(event_id ASC)
idx_tool_invocation_transitions_task_sequence = tool_invocation_transitions(operation_task_id ASC, transition_sequence ASC)
ux_tool_invocation_outcomes_transition = tool_invocation_outcomes(transition_id ASC)
ux_tool_dispatch_claims_invocation = tool_dispatch_claims(invocation_id ASC)
idx_tool_dispatch_claims_expiry = tool_dispatch_claims(expires_at ASC, invocation_id ASC)
```

Every immutable/append-only table has exact `no_update` and `no_delete`
triggers. The four mutable projections (`task_capability_lease_heads`,
`authority_time_high_water`, `tool_invocations`, and released claim fields)
have insert and exact-state/CAS guards plus no-delete triggers. Insert guards
validate canonical JSON/digests/counts, finite vocabularies, nullability
matrices, contiguous ordinals, binding parity, phase separation, claim duration,
offline-fake restrictions, and parent linkage. Generic event append rejects all
reserved schema-7 event types; storage-only transactions create them.

All cyclic creation references use explicitly `DEFERRABLE INITIALLY DEFERRED`
foreign keys and are checked before commit. Every other foreign key is
`ON UPDATE RESTRICT ON DELETE RESTRICT`.

### Normative schema-7 DDL appendix

The following is the complete schema surface consumed by migration 0007. It is
the normative column order and constraint inventory; the migration may use
equivalent SQLite formatting but may not add, remove, rename, reorder, or
retype a column. `T` means SQLite `TEXT`, `I` means SQLite `INTEGER`, and `?`
means nullable. IDs are canonical lowercase UUID text unless named as a digest;
digest columns are lowercase hexadecimal SHA-256 text with the frozen length
and alphabet checks. JSON columns are compact canonical UTF-8 and have matching
digest/count checks.

```text
task_capability_lease_versions:
  lease_version_id T PK; lease_schema_version I; lease_family_id T; lease_version I; project_id T;
  operation_task_id T FK tasks(task_id); stable_principal_binding_id T;
  execution_target_id T; workspace_root_sha256 T; grants_json T;
  grants_sha256 T; grants_count I; issued_at T; not_before T; expires_at T;
  receipt_id T? FK authority_receipts(receipt_id); previous_lease_sha256 T?;
  lease_sha256 T U; U(lease_family_id,lease_version)
task_capability_lease_heads:
  lease_family_id T PK; head_schema_version I; project_id T; operation_task_id T FK tasks(task_id);
  stable_principal_binding_id T; execution_target_id T; workspace_root_sha256 T;
  selected_lease_version_id T? FK task_capability_lease_versions(lease_version_id);
  selected_lease_sha256 T?; selected_lease_version I?; head_kind T;
  head_ordinal I; head_transition_id T; head_transition_sha256 T; updated_at T;
  U(project_id,operation_task_id,stable_principal_binding_id,execution_target_id,workspace_root_sha256)
task_capability_transitions:
  transition_id T PK; transition_schema_version I; sequence I U; lease_family_id T FK task_capability_lease_heads(lease_family_id);
  operation_task_id T FK tasks(task_id); head_ordinal I; from_head_kind T?; to_head_kind T; action T;
  expected_head_json T; result_head_json T; selected_lease_sha256 T?;
  receipt_id T? FK authority_receipts(receipt_id); expiry_observation_id T?
    FK authority_expiry_observations(observation_id); effective_at T; actor T;
  trace_id T; event_id T U; event_sequence I; previous_sha256 T?;
  transition_sha256 T U; U(lease_family_id,head_ordinal)
  FK(event_sequence,event_id,operation_task_id)
    harness_events(sequence,event_id,task_id)
authority_receipts:
  receipt_id T PK; receipt_schema_version I; evidence_id_sha256 T U; nonce_sha256 T; provider_id T;
  provider_key_id T; action T; family_json T; prior_selected_json T;
  prior_selected_sha256 T; prior_selected_count I; prior_effective_json T;
  prior_effective_sha256 T; prior_effective_count I; result_selected_json T;
  result_selected_sha256 T; result_selected_count I; result_effective_json T;
  result_effective_sha256 T; result_effective_count I; old_lease_sha256 T?;
  new_lease_sha256 T?; result_lease_sha256 T?; evidence_issued_at T;
  evidence_expires_at T; presented_bytes_sha256 T; transition_id T U;
  audit_id T U FK authority_block_audits(audit_id); accepted_once I;
  external_reference T?; receipt_sha256 T U;
  U(provider_id,provider_key_id,nonce_sha256)
authority_expiry_observations:
  observation_id T PK; observation_schema_version I; lease_family_id T FK task_capability_lease_heads(lease_family_id);
  expected_head_json T; result_head_json T; selected_grants_json T;
  selected_grants_sha256 T; selected_grants_count I; effective_grants_json T;
  effective_grants_sha256 T; effective_grants_count I; expired_lease_sha256 T;
  before_at T; effective_at T; after_at T; transition_id T U;
  audit_id T U FK authority_block_audits(audit_id);
  previous_sha256 T?; observation_sha256 T U
authority_evidence_observations:
  observation_id T PK; observation_schema_version I; evidence_id_sha256 T; nonce_sha256 T; provider_id T;
  provider_key_id T; presented_bytes_sha256 T; observation_kind T; effective_at T;
  evidence_ordinal I; previous_sha256 T?; linked_block_audit_id T?
    FK authority_block_audits(audit_id);
  observation_sha256 T U; U(evidence_id_sha256,evidence_ordinal)
principal_binding_observations:
  observation_id T PK; observation_schema_version I; stable_principal_binding_id T; old_key_id T;
  old_hmac_sha256 T; new_key_id T; new_hmac_sha256 T; effective_at T;
  observation_ordinal I; previous_sha256 T?; observation_sha256 T U;
  U(stable_principal_binding_id,observation_ordinal)
authority_time_high_water:
  singleton I PK CHECK(singleton=1); high_water_schema_version I; high_water_at T; last_fact_kind T;
  last_fact_id T; last_fact_sha256 T; version I
task_authorization_decisions:
  authorization_id T PK; authorization_schema_version I; invocation_id T FK tool_invocations(invocation_id);
  phase T; request_sha256 T; tool_binding_sha256 T; transition_intent_sha256 T;
  lease_family_id T; lease_version_id T?; lease_sha256 T?;
  required_grants_json T; required_grants_sha256 T; required_grants_count I;
  effective_grants_json T; effective_grants_sha256 T; effective_grants_count I;
  head_transition_sha256 T; effective_at T; authorization_sha256 T U;
  U(invocation_id,phase)
tool_admission_decisions:
  admission_id T PK; admission_schema_version I; invocation_id T FK tool_invocations(invocation_id); phase T;
  decision_code T; evidence_json T; evidence_sha256 T; evidence_count I;
  admission_sha256 T U; U(invocation_id,phase)
authority_block_audits:
  audit_id T PK; audit_schema_version I; record_shape T; window_start T; aggregation_key_sha256 T;
  aggregation_ordinal I; public_reason T; internal_reason T; operation_task_id T FK tasks(task_id);
  binding_sha256 T;
  previous_sha256 T?; global_sequence I U; occurrence_count I; payload_json T;
  payload_sha256 T; evidence_observation_sha256 T?; created_at T;
  event_id T U; event_sequence I; record_sha256 T U;
  FK(event_sequence,event_id,operation_task_id)
    harness_events(sequence,event_id,task_id)
containment_requests:
  request_id T PK; request_schema_version I; operation_id T; project_id T;
  operation_task_id T FK tasks(task_id); stable_principal_binding_id T;
  execution_target_id T; workspace_root_sha256 T; dispatch_claim_id T?;
  session_owner_or_claim_sha256 T; trigger_kind T; trigger_sha256 T;
  binding_sha256 T; required_grants_sha256 T; required_grants_count I;
  trigger_head_transition_id T?; trigger_head_transition_sha256 T?;
  head_evidence_sha256 T; effective_authority_at T; requested_at T;
  event_id T U; event_sequence I;
  previous_request_sha256 T?; request_sha256 T U;
  U(operation_id,session_owner_or_claim_sha256);
  FK(event_sequence,event_id,operation_task_id)
    harness_events(sequence,event_id,task_id)
containment_attempts:
  attempt_id T PK; attempt_schema_version I; request_id T FK containment_requests(request_id); operation_id T;
  project_id T; operation_task_id T FK tasks(task_id); execution_target_id T;
  workspace_root_sha256 T; session_owner_or_claim_sha256 T; attempt_ordinal I;
  backend_attempt_claim_sha256 T?; state T; attempted_at T;
  previous_attempt_sha256 T?; outcome_sha256 T U;
  U(operation_id,session_owner_or_claim_sha256)
tool_invocations:
  invocation_id T PK; invocation_schema_version I; operation_task_id T FK tasks(task_id);
  operation_task_version I; project_id T; stable_principal_binding_id T;
  principal_binding_hmac_key_id T; principal_binding_hmac_sha256 T;
  execution_target_id T; workspace_root_sha256 T; adapter_id T; tool_name T;
  effect T; arguments_sha256 T; arguments_byte_count I; arguments_item_count I;
  request_sha256 T; tool_binding_sha256 T; required_grants_json T;
  required_grants_sha256 T; required_grants_count I; deadline_at T;
  prepared_expires_at T; retry_of_invocation_id T? FK tool_invocations(invocation_id);
  prepare_authorization_id T? FK task_authorization_decisions(authorization_id);
  prepare_admission_id T? FK tool_admission_decisions(admission_id); state T;
  state_version I; created_at T; updated_at T; dispatched_at T?; terminal_at T?;
  actor T; trace_id T; current_transition_ordinal I
tool_invocation_transitions:
  transition_id T PK; transition_schema_version I; transition_sequence I U;
  invocation_id T FK tool_invocations(invocation_id); operation_task_id T FK tasks(task_id);
  ordinal I; from_state T?; to_state T; reason T; dispatch_proof T?;
  authorization_id T? FK task_authorization_decisions(authorization_id);
  authorization_sha256 T?; admission_id T? FK tool_admission_decisions(admission_id);
  admission_sha256 T?; occurred_at T; actor T; trace_id T;
  harness_event_id T; harness_event_sequence I; previous_transition_sha256 T?;
  outcome_sha256 T?; transition_sha256 T U; U(invocation_id,ordinal);
  FK(harness_event_sequence,harness_event_id,operation_task_id)
    harness_events(sequence,event_id,task_id)
tool_invocation_outcomes:
  invocation_id T PK FK tool_invocations(invocation_id); outcome_schema_version I;
  operation_task_id T FK tasks(task_id); terminal_transition_id T U
    FK tool_invocation_transitions(transition_id); terminal_state T;
  result_schema_version I?; digest_kind T; failure_code T?; tool_is_error I?;
  complete_response_sha256 T?; complete_response_byte_count I?;
  complete_response_item_count I?; untrusted_fragment_sha256 T?;
  untrusted_fragment_byte_count I?; protocol_code I?; unknown_reason T?;
  http_status_class I?; upstream_session_id_sha256 T?; json_rpc_id_sha256 T?;
  adapter_id T; completed_at T; outcome_sha256 T U
tool_dispatch_claims:
  claim_id T PK; claim_schema_version I; invocation_id T FK tool_invocations(invocation_id);
  worker_instance_hmac_sha256 T; nonce_sha256 T; claim_seconds I; claimed_at T;
  expires_at T; released_at T?; release_kind T?;
  transition_id T FK tool_invocation_transitions(transition_id); previous_claim_sha256 T?;
  claim_sha256 T U; U(invocation_id)
```

No-session containment uses the non-null all-zero digest sentinel `0{64}`;
SQLite NULL-unique behavior therefore cannot weaken at-most-once. Cross-table
evidence identity and provider/key nonce collisions are enforced by the exact
storage triggers `trg_authority_receipts_evidence_conflict`,
`trg_authority_evidence_observations_evidence_conflict`,
`trg_authority_receipts_nonce_conflict`, and
`trg_authority_evidence_observations_nonce_conflict`; an index cannot span two
SQLite tables. The two observation-original unique indexes are partial indexes
with exact predicates `WHERE observation_kind = 'rejected_original'`, keyed respectively by
`(evidence_id_sha256)` and `(provider_id, provider_key_id, nonce_sha256)`.
Exact trigger names are
`trg_<table>_no_update` and `trg_<table>_no_delete` for each immutable table in
the inventory (the angle-bracket production is normative mechanical naming;
mutable tables use only their specifically named CAS/no-delete guards),
`trg_task_capability_lease_heads_insert_cas`,
`trg_task_capability_lease_heads_update_cas`,
`trg_authority_time_high_water_advance`, `trg_tool_invocations_state_cas`,
`trg_tool_dispatch_claims_release_cas`, and
`trg_<table>_canonical_checks` for each table. The allowed mutation matrix is:
lease heads: insert/one exact-head CAS update only; high-water: singleton
insert/monotonic advance only; invocations: repository state CAS only; claims:
matching-owner release fields only; all other tables: insert only. Any other
INSERT/UPDATE/DELETE path aborts with the storage-owned error.

The foreign-key inventory is exact. All references shown in the appendix use
`ON UPDATE RESTRICT ON DELETE RESTRICT`. Only these cycles are deferred:
`task_capability_lease_versions.receipt_id -> authority_receipts.receipt_id`,
`task_capability_transitions.receipt_id -> authority_receipts.receipt_id`,
`task_capability_transitions.expiry_observation_id ->
authority_expiry_observations.observation_id`,
`authority_receipts.transition_id -> task_capability_transitions.transition_id`,
`authority_expiry_observations.transition_id ->
task_capability_transitions.transition_id`, and the prepare decision/admission
references between `tool_invocations`, `task_authorization_decisions`, and
`tool_admission_decisions`; each is `DEFERRABLE INITIALLY DEFERRED`. Every other
listed FK is immediate. `prepare_authorization_id` and `prepare_admission_id`
are deferred FKs to their respective tables; their nullability is permitted
only during the mutually preallocated transaction and the commit-time insert
guards require both non-null on every persisted prepared-or-later invocation.

CHECK matrices are likewise closed: every `*_schema_version` equals integer
`1`; every count is an integer within its named
compiled bound; `accepted_once` is exactly `1`; head kinds, actions, phases,
states, effects, reason/proof/outcome/record/trigger codes use only the retained
closed E0 sets and ADR-0003 replacements explicitly named in this plan; nullable
fields follow the retained complete edge/reason/proof/outcome matrix plus this
plan's authorization/admission replacements; claim
seconds are `1..1260` and E1 rows equal `660`; head/version/transition/evidence
ordinals are nonnegative and contiguous. These checks, the canonical/digest
triggers, and the mutation triggers above are the complete migration surface.

## Authority-block quotas

The fixed UTC aggregation window is 60 seconds. Window start is the canonical
floor of effective authority time to a minute. Quotas are compiled maxima and
apply independently to both record kinds unless stated:

```text
AUTHORITY_BLOCK_WINDOW_SECONDS = 60
MAX_AUTHORITY_BLOCK_FULL_PER_KEY_PER_WINDOW = 1
MAX_AUTHORITY_BLOCK_DELTAS_PER_KEY_PER_WINDOW = 8
MAX_AUTHORITY_BLOCK_DUPLICATES_PER_DELTA = 255
MAX_AUTHORITY_BLOCK_UNIQUE_KEYS_PER_PRINCIPAL_TASK_WINDOW = 64
MAX_TOOL_AUTHORIZATION_DENIALS_PER_PRINCIPAL_TASK_WINDOW = 256
MAX_AUTHORITY_CHANGE_DENIALS_PER_PRINCIPAL_TASK_WINDOW = 128
MAX_AUTHORITY_BLOCK_ROWS_PER_WINDOW = 4_096
MAX_AUTHORITY_BLOCK_ROWS_GLOBAL = 100_000
MAX_AUTHORITY_BLOCK_RECORD_BYTES = 8_192
MAX_AUTHORITY_BLOCK_RETENTION_SECONDS = 2_592_000
```

Rows are append-only and are never deleted by E1; the retention value is an
admission/readiness bound, not a purge authorization. When the database contains
rows older than 30 days, readiness remains valid but new denial facts fail
closed as `authority_unavailable` until a separately accepted archival design
exists. A key admits one full row, up to eight count-deltas of at most 255 each,
then exactly one saturation row. After saturation, later occurrences append
nothing and return generic `authority_unavailable`. A quota that cannot admit
the first saturation pair fails the whole transaction. Global/window/unique/
per-kind counts and byte sizes are reconstructed at reopen from rows alone.

## Broker precedence and transactions

The shared public precedence is:

1. validate bounded envelope plus exact Host/Origin fixture;
2. validate current authentication, revocation, issuer, audience, and client;
3. enforce principal/project/task/target/workspace negative confinement;
4. perform bounded invocation lookup and prove ownership;
5. only a proven owner may read a receipt, receive `idempotency_conflict`, or
   learn exact missing grants.

Unproven, cross-bound, unknown-ID, and foreign-ID calls return the same bounded
`operation_unavailable` and create no task-bound pre-auth audit.

For a new prepare, Broker validates the entire caller request, resolves a
trusted typed `ToolBinding`, derives its exact required grants, and evaluates
admission separately. Missing authority commits the bounded Tool-denial audit
and returns `capability_required`; it creates no invocation, transition,
outcome, decision, admission row, claim, or adapter call. Audit failure returns
`authority_unavailable` without exact grants.

An authorized prepare uses one `BEGIN IMMEDIATE`: repeat new-ID resolution,
capture one authority time, recheck active task/version and admission, persist
prepare authorization and admission evidence, insert invocation and reserved
event/ordinal-0 transition, update high water, reconstruct touched history,
run targeted foreign-key checks, and commit. Fixed prepared expiry is derived
once and never renewed.

An explicit continuation of a prepared invocation first validates injected,
resolved, and persisted adapter IDs as equal and validates provider types before
field access. Current authority shortage writes only a denial audit and returns
`capability_required`; the invocation remains exactly `prepared`. After an
explicit grant it may continue while request/task/binding/deadline/TTL still
match.

Dispatch uses one `BEGIN IMMEDIATE`: capture one authority time; recheck the
current exact lease/head/subset; separately recheck task/version, root/target,
kill switch, binding/enforcement readiness, deadline/cancellation, concurrency,
and positive adapter budget; persist dispatch authorization and admission;
append dispatching transition/event; create the one 660-second
`DispatchClaim`; update invocation projection and high water last; reconstruct
and commit. The adapter call occurs after the transaction closes.

Terminal persistence requires matching invocation/version/claim/nonce and
`effective_now < claim_expires_at`. It appends outcome, event, transition,
claim release, and projection atomically. Current authority is not rechecked for
this matching historical commit. A late worker cannot commit. Claim expiry
recovery writes `dispatch_claim_expired`/`outcome_unknown`, never replays the
adapter, and invokes no backend.

After any ambiguous terminal transaction result, Broker closes/reopens the
repository and performs one bounded read-first reconciliation for both
normalized and unknown outcomes. A valid terminal history wins. A still
dispatching row may be terminalized as `terminal_persistence_failed` only by a
still-valid matching claim; otherwise recovery owns expiry. No path calls the
adapter twice. Raw arguments/results/provider evidence never enter SQLite or
logs.

## Events and readiness

Reserved schema-7 event types are exactly:

```text
authority.lifecycle_transitioned
authority.principal_binding_observed
authority.evidence_observed
authority.block_recorded
authority.containment_requested
tool.invocation_transitioned
```

Each event is created in the same transaction as its source fact. Payloads are
compact canonical digest/count/finite-code objects; readiness reconstructs
their exact bytes. No event payload stores raw arguments, results, grant tuples,
paths, credentials, evidence, provider messages, external references, or
exception text.

Initialization and every reopen verify:

- exact migration checksum and complete table/index/trigger/autoindex/foreign-
  key inventory, including exact canonical SQL identity;
- all canonical JSON, count, digest, timestamp, UUID, vocabulary, field-matrix,
  and raw-column exclusions;
- lease-family binding uniqueness, consecutive versions/head ordinals,
  version/action classifier, expected/result CAS parity, old-version
  non-reactivation, selected/effective tuple semantics, and current head parity;
- receipt/transition/audit digest DAG, evidence idempotency and observation
  chains, HMAC rotation neutrality, and absence of observation-only or denial-
  only conflict/replay pairs;
- high-water reconstruction and every consuming fact's before/effective/after
  edge;
- denial aggregation, delta counts, unique/rate/window/global/byte/retention
  quotas, saturation uniqueness, global digest chain, and typed-field guards;
- prepare/dispatch authorization and admission phase, transition-intent,
  invocation/task/version/binding/lease/head/time parity and non-transferability;
- Tool state/transition/outcome/event parity, contiguous ordinals, exact digest
  chains, one outcome per terminal row, and none for nonterminal rows;
- claim half-open ownership, duration, one-claim rule, release/transition parity,
  late-worker fencing, and no operational `dispatch_lease` identifier;
- offline-fake rows/outcomes contain only the activated binding, `none` or
  `normalized_result`, and null transport/session correlation; and
- containment trigger/binding/required-grant/claim evidence, at-most-once key,
  state, and zero E1 backend attempts.

Any mismatch prevents readiness. Schema-version health reports `7` only after
all checks pass.

## Verification matrix and file allowlist

The implementation must close all thirteen E0-R authority groups plus the E0
state/crash/corruption/bounds matrix. Focused tests are split into:

```text
tests/test_authority_contracts.py
tests/test_authority_storage.py
tests/test_authority_service.py
tests/test_containment.py
tests/test_events.py
tests/test_tool_contracts.py
tests/test_tool_storage.py
tests/test_tool_broker.py
```

They cover grant canonicalization and exact subset, lifecycle classifier cross-
product, trusted time and restart, CAS/races/forks/gaps/partial rollback,
provider/HMAC rotation, receipt and replay facts, digest non-transferability,
authority/admission separation, disclosure precedence, both denial kinds and
all quotas, claim recovery and zero replay, binding/enforcement drift,
authority-loss containment, and explicit absence of task-create/E4 APIs.

The implementation also runs every existing deterministic test, compileall,
`git diff --check`, strict UTF-8/fence checks, schema/FK/readiness and targeted
corruption injection, close/reopen, migration from exact schema 1-6 fixtures,
raw-storage/log negative scans, duplicate concurrency, every crash point before
and after adapter entry/return/terminal commit, and independent P0/P1/P2 audits.

The exact implementation allowlist is:

```text
AGENTS.md
README.md
docs/architecture/ARCHITECTURE.md
docs/exec-plans/active/post-v3-tool-broker-authority.md
research/DEVLOG.md
research/PROJECT_STATE.md
src/harness_gateway/core/__init__.py
src/harness_gateway/core/contracts.py
src/harness_gateway/core/events.py
src/harness_gateway/authority/__init__.py
src/harness_gateway/authority/service.py
src/harness_gateway/storage/sqlite.py
src/harness_gateway/storage/migrations/0007_tool_invocations.sql
src/harness_gateway/tools/__init__.py
src/harness_gateway/tools/broker.py
src/harness_gateway/tools/offline_fake.py
tests/test_authority_contracts.py
tests/test_authority_storage.py
tests/test_code_graph.py
tests/test_code_snapshots.py
tests/test_context.py
tests/test_memory_storage.py
tests/test_recovery_storage.py
tests/test_server.py
tests/test_skill_storage.py
tests/test_storage.py
tests/test_tool_broker.py
tests/test_tool_contracts.py
tests/test_tool_storage.py
```

No dependency, server entry-point, MCP, deployment, experiment, or production
configuration file is in the allowlist.

## Implementation and review sequence

1. Submit this documentation-only plan commit for exact-SHA ChatGPT Web review.
2. After acceptance, selectively port only authority-neutral E0 reliability
   helpers and implement the new contracts/schema/transactions linearly.
3. Close all historical WIP findings: three-way adapter identity, both uncertain
   terminal reconciliations, schema 1,260/runtime 660 claim bounds, half-open
   ownership, provider-type validation, offline-fake guards, full matrix, and
   removal of every operational `lease` identifier.
4. Run focused and complete deterministic suites plus compileall and all
   storage/security checks.
5. Materialize baseline, modified, diff, verification, and executable rollback
   artifacts; test rollback on another copy while leaving the modified artifact
   changed.
6. Update factual state documents, create one scoped implementation commit, and
   push only `task/post-v3-tool-broker-authority`.
7. Submit its exact SHA for ChatGPT Web implementation review; address findings
   only as linear children.

Plan acceptance does not accept implementation, move permanent refs, activate
E2+, authorize deployment/canary/experiment, or activate V4. Implementation
acceptance is followed by a documentation-only closeout and a separately named
permanent-ref operation before any next slice.

## Candidate handoff state

```text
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
next_action: exact-SHA plan review; do not create migration 7 or runtime code before acceptance
```
