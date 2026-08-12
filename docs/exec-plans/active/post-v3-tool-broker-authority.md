# Replacement E1: Transport-free Tool Broker and Single Policy Authority

Status: second linear correction candidate after ChatGPT Web plan rereview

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
Tests freeze this exact vector. For
`execution_target_id="offline-local"`, the literal preimage is
`{"digest_domain":"harness.gateway.resource.execution_target.v1","execution_target_id":"offline-local","schema_version":1}`,
its byte count is `121`, and its digest is
`d1bda997ad943cadaadec1b4c3c872c89138ebe7ac2b9d186a7bdcd3f524bb78`.
The POSIX workspace fixture `/harness/workspace` serializes as
`{"digest_domain":"harness.gateway.resource.workspace_root.v1","schema_version":1,"workspace_root":"/harness/workspace"}`
with `119` bytes and digest
`264a666e700260b611df97b0cfc3a407992b22fccaaa919d81badab4286c4b47`.
The Windows canonical fixture `C:\\harness\\workspace` serializes with JSON
value `"C:\\\\harness\\\\workspace"`, has `123` bytes, and digest
`21919218e57b4229efce47195d21ebcc6c9d8edf784ee2452f4eb286718cf865`.
The Windows vector starts from the already normalized stored value and therefore
does not depend on the test process's current drive or directory.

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
compatible readers; E1 runtime rows are exactly 660 seconds. Claim ownership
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
the SHA-256 of the compact sorted-key UTF-8 JSON object with members
`schema_version=1`, `digest_domain="harness.gateway.authority.evidence-id.v1"`,
`provider_id`, `provider_key_id`, `action`, `lease_family_id`,
`expected_head_transition_sha256`, `project_id`, `operation_task_id`,
`stable_principal_binding_id`, `principal_binding_hmac_key_id`,
`principal_binding_hmac_sha256`, `execution_target_id`, `workspace_root_sha256`,
`proposed_grants_sha256`, `proposed_grants_count`, `evidence_issued_at`,
`evidence_expires_at`, and `nonce_sha256`, serialized with no prefix/suffix.
The nonce is exactly a 32-byte value whose persisted form is
`sha256(nonce_bytes).hexdigest()`. The provider rejects any noncanonical
provider/key/action/binding/time/receipt projection before repository identity
lookup. No raw key, credential, token, grant message, path, or resource
plaintext is persisted or logged.

The fixed evidence-ID conformance vector uses `provider_id="offline-provider"`,
`provider_key_id="offline-key-1"`, action `issue`, family UUID
`00000000-0000-4000-8000-000000000010`, expected-head digest `0{64}`, project
`project-a`, operation-task UUID
`00000000-0000-4000-8000-000000000001`, binding `binding-a`, HMAC key
`hmac-key-1`, HMAC digest `1{64}`, target `offline-local`, workspace digest
`2{64}`, proposed-grants digest `3{64}`/count `1`, issued time
`2026-08-12T00:00:00.000000Z`, expiry
`2026-08-12T00:10:00.000000Z`, and nonce digest `4{64}`. Its sorted compact
preimage is `1023` UTF-8 bytes and its SHA-256 is
`e57b755933acd944ff6e73379f5c0a502347b23daa2f766866417e957803d13f`.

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
the exact history, captures one source time, preallocates the event and source
fact identities, and writes the lifecycle Harness event first, then the receipt
or system observation, then the new lease-version row when the action creates
one, then its transition, then the head projection last, and
finally the high-water mark atomically. Immediate event FKs therefore never
depend on a later event insert.

## Trusted time

`authority_time_high_water` has exactly one singleton row with key `1` once the
first authority-time-consuming fact commits. Absence means no prior mark. The
genesis transaction stores `authority_time_high_water_before=source_now`,
`effective_authority_at=source_now`, `authority_time_high_water_after=source_now`,
and `authority_time_version=1`; it inserts singleton version 1 with that after
mark and its deterministic primary fact. Every later transaction requires the
singleton and increments version by exactly one.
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

Every consuming transaction has one `authority_time_version`; every
authority-time-bearing fact emitted by that transaction carries the same version
and the exact four-tuple
`source_now`, `authority_time_high_water_before`, `effective_authority_at`, and
`authority_time_high_water_after`. A batch that emits several facts advances the
singleton once: its deterministic primary fact is the `last_fact_*` row and all
other authority-time-bearing rows are checked against the same tuple/version.
For prepare/dispatch, `last_fact_kind=authorization_decision` and
`last_fact_id=authorization_id`; the linked admission row and nonterminal Tool
transition reference that same version. For terminal/recovery, the primary is
`last_fact_kind=tool_transition` and `last_fact_id=transition_id`.
Prepare/dispatch admission rows carry only the linked authorization
`authority_time_version` and `evaluated_at`; they do not consume a second clock.
The closed primary map is: receipt for a successful lifecycle batch; expiry
observation for `observe_expiry`; `authorization_id` for prepare/dispatch;
`observation_id` for an unpaired duplicate; `audit_id` for every paired
denial/conflict/replay batch (including its evidence observation);
`observation_id` for a principal-binding observation; `request_id` for a
standalone direct-expiry or restart containment request; and `transition_id`
for terminal or recovery Tool facts. Same-transaction containment requests are
subordinate to their lifecycle receipt/expiry primary or Tool recovery primary
and share its tuple/version. Restart scans commit exactly one request per
`BEGIN IMMEDIATE` in ascending invocation ID, so no batch-primary ambiguity
exists. `last_fact_id` and `last_fact_sha256` always identify that primary row,
never the companion event or subordinate fact.
A terminal or recovery
transaction follows the same rule rather than a read-only clock shortcut:

```text
BEGIN IMMEDIATE
  read-first: if a terminal outcome already exists, return it without a clock call
  prove invocation/version/dispatch-transition and exact claim owner+nonce
  call TrustedClock exactly once; reject unavailable/noncanonical values
  load high_water_before; if source_now + 30s < before, make no mutation
  effective_now = max(source_now, before); after = effective_now
  if effective_now < dispatch_claim_expires_at, matching worker may commit its result
  if effective_now >= dispatch_claim_expires_at, recovery commits outcome_unknown
    with reason=dispatch_outcome_ambiguous, proof=ambiguous,
    unknown_reason/release_kind=dispatch_claim_expired, claim release,
    transition/event, projection, and mark
COMMIT
```

The worker path never rechecks current authority after the dispatch claim was
matched. At equality it is fenced and recovery owns the row. An unavailable or
too-far-backward clock returns `terminal_time_unavailable` or
`recovery_deferred`, performs no database mutation, and never retries the
adapter. An ambiguous commit is resolved by close/reopen/read-first; a valid
terminal history wins, a still-dispatching row is retried only while its exact
claim remains valid, and an expired row is converted once to `outcome_unknown`.
Terminal/recovery transitions persist the four-tuple and the high-water version;
the released claim points at that transition. This is the only E1 terminal clock
algorithm.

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
  -> receipt_sha256 (binds lease/transition/lifecycle-event identities and lease digests)
  -> authority_transition_sha256 (binds receipt_sha256)
  -> lifecycle-event payload (binds transition/receipt IDs and digests; it is not
     itself a semantic digest input)

request_sha256 + tool_binding_sha256 + transition_intent_sha256
  + lease/head/grants/time evidence
  -> authorization_sha256
  -> tool_transition_sha256 (binds completed authorization_sha256)
  -> Tool audit payload bytes

admission inputs -> admission_sha256 -> tool_transition_sha256

presented evidence bytes -> authority_evidence_observation_sha256
  -> authority_block_audit_sha256 when atomically paired with a denial
```

`request_sha256` binds caller-owned request semantics plus trusted task,
principal-HMAC, target/workspace, adapter/tool/effect, tool-binding digest,
required-grant digest/count, arguments digest/counts, fixed deadline and
prepared expiry, retry identity, actor, and trace. It does not bind mutable
lease/head/time/authorization/admission facts.

`tool_binding_sha256` binds only the binding schema, adapter, tool, effect,
integration/enforcement-envelope digests, and exact required grants. It is
non-authorizing. `authorization_sha256` is phase-separated (`prepare` or
`dispatch`), non-transferable, and binds the complete E0-R field list reproduced
in the decision-table appendix: operation-task/version, expected/authorized
invocation state/version, preallocated transition identity/intent, stable
principal and principal-HMAC key/digest, target/workspace,
lease family/version/number/digest, current-head ordinal/identity/digest,
required/effective grants, trusted-time four-tuple, finite `allow` decision,
and phase. `admission_sha256` independently binds the same operation/transition
intent, task/version, phase, trusted-time reference, and its finite
task/kill-switch/integration/enforcement/quota/deadline/cancellation/
adapter-budget evidence. Neither digest depends on the final transition digest.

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
ADR-0003: the complete stable family, task version, principal-HMAC key/digest,
complete grants JSON/digest/count, validity, receipt identity, previous lease
digest, and `lease_sha256`. Every version-created row has a non-null
`receipt_id`; `UNIQUE(lease_family_id, lease_version)` and
`UNIQUE(lease_sha256)` prevent gaps and duplicate semantic versions. Update and
delete are rejected.

`task_capability_lease_heads` stores one persisted row only after the first
successful issue. A persisted row always has non-null selected lease ID/digest/
version and head transition ID/digest; the never-issued expected-empty value is
never represented by a placeholder row. It stores the full stable family key,
head kind, zero-based ordinal, and update time. The repository's single exact
CAS statement is the only insert/advance operation; ordinal gaps, binding drift,
old-version selection, and non-CAS updates abort.

`task_capability_transitions` is append-only. It stores the expected and result
head snapshots, selected result lease, action, an XOR linkage to either a user
receipt or a typed expiry observation, the four trusted-time fields, actor/trace,
and one storage-owned lifecycle event. `from_head_kind` is NULL only for
`issue`; `receipt_id` is non-NULL exactly when `expiry_observation_id` is NULL,
and the converse holds for `observe_expiry`. The family/head ordinal and event
identity are unique, and the transition digest is computed before the event
payload.

Initial `issue` has an exact no-placeholder transaction order. The service
preallocates all UUIDs, computes all semantic digests, and computes the event
payload from those already-known digests. Inside one `BEGIN IMMEDIATE` it inserts
the lifecycle event, the receipt, the lease version, the transition, the head
projection, and the high-water row/update in that order, then runs targeted
foreign-key/readiness checks before commit. The receipt-to-transition edge and
the transition's lease-family-to-head edge are `DEFERRABLE INITIALLY DEFERRED`;
the head's transition-to-transition edge is immediate and succeeds because the
transition is inserted first. The head selected-version, version-receipt,
transition-receipt, and event composite keys are valid at insertion time.
Replace/grant/restrict/renew/revoke use the same
preallocation and order against an existing head. `observe_expiry` inserts its
lifecycle event first, then the expiry observation, then its transition, and
advances the existing head through the same exact CAS. There is never a zero-row
or synthetic head used to
satisfy a foreign key.

`authority_receipts` is the successful, user-evidence lifecycle record and never
a denial row. It persists the complete E0-R receipt vector as typed columns:
receipt/schema identity, provider/key/action, lease family, expected-head
transition digest, project/task/stable-principal/HMAC-key/HMAC/target/workspace
binding, four complete selected/effective grant JSON/digest/count triples plus
the exact proposed-grants JSON/digest/count projection, old/
new/result lease digests, source/evidence/high-water times, evidence ID/nonce/
presented-byte and comparison digests, immutable `consumption_outcome=accepted_once`,
authority transition ID, lifecycle Harness event ID/sequence, optional external
reference, and `receipt_sha256`. Its digest is immutable and references the
preallocated transition/event identities but never a denial digest. The action
nullability matrix is frozen below.

`authority_expiry_observations` is the separately typed system `observe_expiry`
fact. It stores the same complete selected/effective before/result tuple
projections, expired lease, expected/result head, source/high-water four-tuple,
authority-time version, transition ID, and the shared lifecycle Harness event
identity. It has no provider, user-evidence, nonce, or proposed-grant fields and
never references `authority_block_audits`.

`authority_evidence_observations` stores immutable
`rejected_original`, `idempotent_duplicate`, `conflicting_reuse`, or
`replay_rejected` facts. The row carries the presented evidence identity and
provider/nonce/bytes/action/family/task/principal/target/root projection,
`presented_comparison_sha256`, the original-record kind/identity/comparison
reference, effective trusted-time four-tuple, authority-time version, per-
evidence ordinal, previous digest, optional deferred linked denial audit, one
`authority.evidence_observed` event, and observation digest. The exact comparison
preimage is the compact sorted-key JSON object with members
`schema_version`, `digest_domain`, `provider_id`, `provider_key_id`,
`evidence_id_sha256`, `nonce_sha256`, `presented_bytes_sha256`, `action`,
`lease_family_id`, `expected_head_transition_sha256`, `project_id`,
`operation_task_id`, `stable_principal_binding_id`, `principal_binding_hmac_key_id`,
`principal_binding_hmac_sha256`, `execution_target_id`, `workspace_root_sha256`,
`proposed_grants_sha256`, `proposed_grants_count`, `evidence_issued_at`, and
`evidence_expires_at`. `presented_comparison_sha256` is
`sha256(canonical_json_bytes).hexdigest()` over exactly those keys; receipt and
observation rows must recompute it identically on reopen.

Provider signature/envelope canonicality, binding, and trusted-time validation
complete before identity reservation. Under the same `BEGIN IMMEDIATE`, the
repository first looks up `evidence_id_sha256` across successful receipts and
`rejected_original` rows, compares the complete comparison projection, and then
looks up the independent `(provider_id, provider_key_id, nonce_sha256)` domain.
Evidence-ID equality with changed facts wins as `conflicting_reuse`; only when
that identity is absent does a nonce bound to another evidence ID become
`replay_rejected`; exact equality is `idempotent_duplicate`. Malformed,
unauthenticated, wrong-key, cross-bound, or noncanonical presentations reserve
nothing. A trusted canonical presentation that is admitted to the authority
transaction but fails the explicitly listed business/CAS boundary may, in the
separate atomic denial transaction, become `rejected_original` ordinal zero and
must be paired with its denial. That denial transaction preallocates both
source-fact events, inserts the evidence event, then the observation, then the
denial event and block-audit row, and commits only when both rows and their
digests match. The same event -> observation -> denial-event -> block-audit
order applies to `conflicting_reuse` and `replay_rejected` pairs. Malformed,
unauthenticated, wrong-key, cross-bound, and
noncanonical failures remain denial-only. Trigger collisions are re-read and
classified, never surfaced as a
storage error. Allocation of every later ordinal and its `previous_sha256` is
`SELECT MAX(evidence_ordinal)+1` under the same write lock; no gaps or forks are
accepted. A successful receipt is the original record but is not an observation
row, so its first later observation is ordinal zero. A `rejected_original` is an
observation ordinal-zero original and later observations start at one. The
cross-table triggers apply only to `rejected_original` and successful receipts,
never to later observation kinds.

`principal_binding_observations` is authority-neutral and append-only. E1 records
one only after the referenced lease-family head already exists; the E0
expected-empty-head sentinel is not represented by a row. A pre-head request
returns the bounded `authority_unavailable` result and writes no observation.
It stores
stable binding, project/task/family/target/root, old and new provider IDs,
provider-key IDs, principal-HMAC key IDs and HMAC digests, trusted equality
evidence, exact current-head JSON/digest/ordinal/transition snapshot, source and
high-water four-tuple, actor/trace, observation ordinal/previous digest, and the
storage-owned `authority.principal_binding_observed` event. It cannot reference
or change a head/version/grant. The event is created in the same transaction,
its task binding and payload digest are checked, and the family/ordinal chain is
reconstructed on reopen.

`authority_time_high_water` has one singleton key `1`, canonical high-water
value, last consuming fact kind/ID/digest, and monotonic version. Closed
`last_fact_kind` values are `receipt`, `expiry_observation`,
`authorization_decision`, `evidence_observation`, `principal_binding_observation`,
`authority_block_audit`, `containment_request`, and `tool_transition`. The
fact's `authority_time_version` and four-tuple reconstruct the singleton without
polymorphic foreign keys; readiness verifies the closed identity map and digest.

### Decision and block tables

`task_authorization_decisions` is immutable, phase-separated, and repository-
created only. Its appendix lists every E0-R allow-decision field: domain/schema,
phase, invocation/request, operation-task/version, expected and authorized state/
version, preallocated invocation-transition ID and intent digest, stable
principal/HMAC key/digest, target/workspace, capability lease family/version ID/
number/digest, current-head ordinal/ID/digest, tool binding, required/effective
grant JSON/digest/count, source/high-water/effective time, the finite `decision=allow`,
authority-time version, and authorization digest. `prepare` is exactly
`absent/-1 -> prepared/0` at transition ordinal zero; `dispatch` is exactly
`prepared/N -> dispatching/N+1`. All fields are non-null for an allow row, and
phase/transition parity is trigger-checked. `UNIQUE(invocation_id, phase)` and
`UNIQUE(invocation_transition_id)` prevent transfer or duplicate phase rows.

`tool_admission_decisions` is separately immutable and phase-separated. It
stores invocation/task/version, expected/authorized state/version, transition
ID/intent, one canonical `evaluated_at` captured by the same authority
transaction, finite operational decision codes, canonical evidence
JSON/digest/count, and `admission_sha256`; it contains no lease or missing-grant
tuple. `evaluated_at` is a reference to the transaction's shared authority-time
version, not a second clock capture; the persisted `authority_time_version`
must equal the linked authorization row's version and carries no independent
clock tuple. It has `UNIQUE(invocation_id, phase)` and a
unique transition link. Authorization and admission are both preallocated before
the invocation row and their invocation/transition foreign keys are deferred
until commit.

`authority_block_audits` is append-only and **denial-only**. Its explicit
`record_kind` is exactly `tool_authorization_denial` or
`authority_change_denial`; successful lifecycle receipts and expiry observations
use the shared `authority.lifecycle_transitioned` event instead. The table
persists typed shared binding digests, effective/time four-tuples, record shape,
window/aggregation sequence, finite public/internal reason, typed Tool or
authority-change fields, optional paired evidence-observation digest, one
`authority.block_recorded` event, and record digest. CHECKs reject fields from
the wrong record kind and independently count both kinds. A
`rejected_original`, `conflicting_reuse`, or `replay_rejected` pair may link an
evidence observation; every such row requires a non-null paired
`linked_block_audit_id`, while `idempotent_duplicate` requires it to be NULL.
Ordinary malformed or untrusted failures are denial-only.

`containment_requests` is the immutable exact-bound negative request. In E1 it
is restricted to `operation_kind=tool_invocation`, an existing invocation, and
one exact current or historical DispatchClaim plus an invocation that is live
or has a reliable terminal proof for that same claim. Pre-dispatch terminals
have no physical execution to contain and create no request. There is no
caller-supplied session ID or NULL-claim branch. It stores the
complete binding carrier: invocation state/version/transition, project/task,
stable principal and HMAC projection, target/root, claim ID/digest/expiry,
lease family/version/head snapshot, required-grants JSON/digest/count, closed
trigger/head evidence, source/high-water/effective time, monotonic request
sequence, event identity, predecessor, and request digest. Its unique key is
`(operation_id, dispatch_claim_sha256)`; converging internal triggers resolve
that immutable row only after stable-carrier parity. Converging internal triggers
first use that exact non-null pair. If the stable carrier
(invocation/task/binding/claim/required-grants and operation identity) is equal,
they return the first request without mutation. The first request retains its
head snapshot, trigger kind/digest, and trusted-time evidence as immutable
first-trigger facts; a later head snapshot is not part of convergence identity.
A different trigger kind, trigger digest, head snapshot, or effective trigger
evidence is a bounded no-op in E1 (a future trigger-observation table may record
it); it never overwrites or creates a second request. A stable-carrier mismatch
fails closed. E1 never creates a request until it has resolved the exact current
or historical claim. A later claim cannot reuse an invocation because
`tool_dispatch_claims` has `UNIQUE(invocation_id)` and a retry uses a new
invocation UUID.

`containment_attempts` is an append-only **single-fact** subordinate family, not
a second binding carrier. It has one `UNIQUE(request_id)` and one
`attempt_ordinal=0` row at most, copies `request_sha256`, operation/claim
identity, and stores only attempt state/timestamp, optional backend stop-claim,
terminal proof and outcome/attempt digests. `already_terminal` requires a
non-null terminal transition/outcome proof and a null backend stop claim;
`confirmed_stopped` and `outcome_unknown` require a non-null backend claim and
are storage-compatible future states only. E1 writes only `already_terminal`,
never calls a backend stop, and exposes no attempt-insertion API for the other
states. The request event is the canonical containment event; attempts are
subordinate eventless facts and readiness follows their request FK/digest. A
separate future observation family is required before more than one attempt row
or ordinal is allowed.

`containment_requests` is therefore the sole restart-proof binding surface;
attempts prove exact parity through `request_id` plus `request_sha256`. There is
no global request ordering by timestamp/UUID: `request_sequence` is allocated
under `BEGIN IMMEDIATE` and `previous_request_sha256` points to sequence-1. The
single attempt has ordinal zero and no predecessor. Readiness reconstructs these
facts and rejects any orphan, parity drift, duplicate stable carrier, a second
attempt row, a different claim, or an attempt whose terminal proof is not the
request's operation transition or its unique contiguous terminal descendant.
The outcome's dispatch claim must equal the request claim and its state must be
terminal; `outcome_unknown` is not a terminal proof. The one allowed
`already_terminal` row is itself the terminal proof; it is not rejected merely
because it follows that proof. Its `attempted_at` copies the proven terminal
transition's `occurred_at` and consumes no additional clock/high-water mark.

Containment digests use the same compact sorted-key UTF-8 serializer. The exact
domains and member sets are:

- `head_evidence_sha256`, domain `harness.gateway.containment.head.v1`: exact
  keys `current_head_kind`, `current_head_ordinal`,
  `current_head_transition_id`, `current_head_transition_sha256`,
  `capability_lease_family_id`, `capability_lease_version_id`,
  `capability_lease_sha256`, `required_grants_sha256`, `required_grants_count`,
  `source_fact_kind`, `source_fact_id`, `source_fact_sha256`, and
  `authority_time_version`. Every member is non-null for an E1 request.
- `request_sha256`, domain `harness.gateway.containment.request.v1`: exact keys
  `request_schema_version`, `operation_kind`, `operation_id`, `operation_state`,
  `operation_state_version`, `operation_transition_id`,
  `operation_transition_sha256`, `project_id`, `operation_task_id`,
  `operation_task_version`, `stable_principal_binding_id`,
  `principal_binding_hmac_key_id`, `principal_binding_hmac_sha256`,
  `execution_target_id`, `workspace_root_sha256`, `dispatch_claim_id`,
  `dispatch_claim_sha256`, `dispatch_claim_expires_at`,
  `capability_lease_family_id`, `capability_lease_version_id`,
  `capability_lease_sha256`, `current_head_kind`, `current_head_ordinal`,
  `current_head_transition_id`, `current_head_transition_sha256`,
  `required_grants_sha256`, `required_grants_count`, `trigger_kind`,
  `source_fact_kind`, `source_fact_id`, `source_fact_sha256`,
  `trigger_sha256`, `head_evidence_sha256`, `source_now`,
  `authority_time_high_water_before`, `effective_authority_at`,
  `authority_time_high_water_after`, `authority_time_version`, and
  `requested_at`. Storage sequence, event identity, predecessor, JSON bytes,
  and the digest itself are excluded.
- `outcome_sha256`, domain `harness.gateway.containment.outcome.v1`: attempt
  state, attempted time, backend-claim digest, terminal transition ID, terminal
  outcome digest, request ID/digest, operation ID, and dispatch-claim ID/digest,
  with nullable members present as JSON `null`.
- `attempt_sha256`, domain `harness.gateway.containment.attempt.v1`: exact keys
  `attempt_schema_version`, `attempt_id`, `request_id`, `request_sha256`,
  `operation_id`, `dispatch_claim_id`, `dispatch_claim_sha256`,
  `attempt_ordinal`, `backend_attempt_claim_sha256`, `state`, `attempted_at`,
  `terminal_transition_id`, `terminal_outcome_sha256`, and `outcome_sha256`.
  Nullable values are present as JSON `null`; `attempt_sha256` excludes itself.

Readiness recomputes all four digests from their typed columns. A direct
selected-head expiry proof first computes an independent
`selected_head_expiry_proof_sha256` with domain
`harness.gateway.containment.selected-head-expiry-proof.v1` over the exact
sorted-key members `schema_version=1`, `digest_domain`, `source_fact_id`,
`operation_id`, `capability_lease_family_id`, `capability_lease_version_id`,
`capability_lease_sha256`, `current_head_kind`, `current_head_ordinal`,
`current_head_transition_id`, `current_head_transition_sha256`, `source_now`,
`authority_time_high_water_before`, `effective_authority_at`,
`authority_time_high_water_after`, and `authority_time_version`. That digest is
persisted as `source_fact_sha256`; only then is `head_evidence_sha256` computed
over its own member set including that already-final source digest. The two
digests are independently computed; equality is not an accepted semantic
shortcut, and no digest preimage is self-referential.

### Closed containment-trigger matrix

Containment is created only by repository-owned facts, never by a caller. The
closed E1 `trigger_kind` vocabulary is exactly
`kill_switch`, `authority_grant_loss`, `authority_time_expired`,
`dispatch_claim_expired`, and `restart_orphan`; the request persists
`source_fact_kind`, `source_fact_id`, and `source_fact_sha256` for every trigger.
`trigger_sha256` is
`sha256(canonical_json_bytes).hexdigest()` over the exact sorted-key members
`schema_version=1`, `digest_domain="harness.gateway.containment.trigger.v1"`,
`trigger_kind`, `source_fact_kind`, `source_fact_id`, `source_fact_sha256`,
`operation_id`, `dispatch_claim_id`, `dispatch_claim_sha256`,
`current_head_transition_id`, `current_head_transition_sha256`, and
`authority_time_version`; missing IDs/digests are JSON `null` and never omitted.
The preimage keys map one-for-one to the request columns of the same names.
The closed `source_fact_kind` vocabulary is exactly `kill_switch_state`,
`authority_transition`, `authority_expiry_observation`,
`selected_head_expiry_proof`, `tool_transition`, and `restart_scan`.
`kill_switch` is schema-compatible but unreachable in E1: no accepted
global/task kill-switch transition table or producer exists, so its repository
guard rejects insertion until a separately accepted slice defines that source
fact. `authority_grant_loss` requires the winning `authority_transition` and
uncovered-required-grants digest; `authority_time_expired` requires exactly one
of an already materialized `authority_expiry_observation` or a direct
`selected_head_expiry_proof`. The direct proof uses a storage-preallocated UUID
and the independently domain-separated digest defined above over the request's
operation, lease, current-head, and trusted-time fields, so it remains reopenable
without a parent row. `dispatch_claim_expired`
requires the recovery transition/outcome; and `restart_orphan` requires the
startup scan identity and current claim/head snapshot. The four activated codes
are repository event driven and produce a request with no E1 backend attempt;
only a proven terminal outcome can produce `already_terminal`.
For `authority_grant_loss`, the same `BEGIN IMMEDIATE` that wins the head
grant-removal CAS enumerates matching `dispatching` invocations in ascending
`invocation_id` and inserts each immutable request's Harness event then request
row. A live claim gets a request and no attempt. `authority_time_expired` using
an already materialized observation follows that same authority transaction;
the direct selected-head expiry proof instead locks and rechecks the same
head/time tuple, inserts event then request without mutating the head, and
advances high water once. `kill_switch` has no E1 producer or source table and
therefore has no E1 transaction path. For `dispatch_claim_expired`,
recovery first commits its
event -> transition -> `outcome_unknown` sequence, then inserts the matching
request event/request in that same transaction; it never calls a backend. A
`restart_orphan` scan reads only exact claim/binding identities in deterministic
order and applies the same event -> request rule. If a reliable terminal proof
already exists, it appends the sole ordinal-zero `already_terminal` fact instead.
Reissue/restoration is a read-first no-op on an existing stable carrier; it may
not create a second request or attempt. All trigger rows use the request's
stable carrier and trusted-time tuple, and no trigger accepts caller-supplied
session, claim, or trigger identifiers.

### Tool reliability tables

`tool_invocations`, `tool_invocation_transitions`, and
`tool_invocation_outcomes` retain the accepted finite E0 reliability model with
these replacements:

- `policy_sha256` becomes non-authorizing `tool_binding_sha256`;
- required scopes become complete required-grants JSON/digest/count;
- request identity removes token/scope authority and separates principal
  authentication evidence;
- prepare and dispatch authorization/admission IDs and digests are distinct;
- the invocation stores separate prepare and dispatch authorization/admission
  IDs/digests plus each phase's lease family/version/head snapshot; dispatch
  evidence is never inferred from prepare evidence;
- no Tool-operational state, claim, outcome, reason, or public identifier
  contains the historical lease-role name; authority evidence columns retain
  the explicit `capability_lease_*` vocabulary required by ADR-0003; and
- offline-fake outcomes are restricted to `none` or `normalized_result` with
  null transport/session correlation.

The Tool tables use `operation_task_id` consistently as their physical and
semantic task binding; no second task identity column exists. The retained Tool
state/version/current ordinal, terminal timestamps, complete-result digest/
byte/item counts, failure/unknown codes, `tool_is_error`, and actor/trace facts
are exact columns in the appendix and retain the complete E0 matrices.

`tool_dispatch_claims` is a separate ownership history, rather than a mutable
authority field. It stores claim ID, invocation, worker-instance HMAC, nonce
digest, exact 660-second duration, claimed/expires/released times, release kind,
dispatch-transition linkage, optional release-transition linkage, previous claim
digest, and claim digest. An invocation has at most one claim in E1. Release
fields are written only by the repository's matching-claim terminal/recovery CAS
and are reconstructible from the release transition; a released claim can never
be reused for a second invocation or containment stop.

E1 permits one claim per invocation, so `previous_claim_sha256` is always NULL.
`claim_sha256` is `sha256(canonical_json_bytes).hexdigest()` over the immutable
issue members `claim_schema_version`, `claim_id`, `invocation_id`,
`worker_instance_hmac_sha256`, `nonce_sha256`, `claim_seconds`, `claimed_at`,
`dispatch_claim_expires_at`, `dispatch_transition_id`, and
`dispatch_transition_sha256`, under digest domain
`harness.gateway.tool.dispatch-claim.v1`. Mutable release fields are excluded
and validated as the separate one-time CAS projection. A worker-result path
must prove its presented owner HMAC and nonce; expiry recovery reconstructs the
stored claim and wins only its storage CAS, without requiring a live worker.

The retained Tool state vocabulary is exactly `prepared`, `dispatching`,
`rejected`, `cancelled`, `timed_out`, `succeeded`, `tool_error`,
`protocol_error`, and `outcome_unknown`. The retained reason/proof/failure/
unknown/digest-kind vocabularies and the complete edge/nullability matrix are
the accepted E0 definitions in the immutable blob
`post-v3-execution-plane.md` SHA-1
`14596ed6dac5eeda1354bfa7b57195aa2125b659` (line ranges 176-295 and 685-717
are navigation aids), except the historical E0 expiry label is replaced
byte-for-byte by `dispatch_claim_expired`, OAuth/approval authority failures are
unreachable in E1, and capability shortage is the nonterminal
`ToolAuthorizationBlock(capability_required)` rather than a Tool failure code.
No other enum value or edge is admitted. The appendix columns realize that
matrix directly.

### Exact indexes and trigger families

The plan freezes the following **named** indexes. The implementation must create
these names in this order; inline primary-key/UNIQUE constraints additionally
produce SQLite autoindexes whose `(table, origin, columns, partial predicate)`
readiness projection is frozen, while their engine-generated names are not a
semantic input.

```text
ux_task_capability_lease_versions_family_version
ux_task_capability_lease_versions_digest
ux_task_capability_lease_heads_binding
ux_task_capability_transitions_family_ordinal
ux_task_capability_transitions_event
ux_authority_receipts_evidence_identity
ux_authority_receipts_provider_key_nonce
ux_authority_receipts_transition
ux_authority_receipts_event
ux_authority_expiry_observations_family_ordinal
ux_authority_expiry_observations_transition
ux_authority_expiry_observations_event
ux_authority_evidence_observations_evidence_ordinal
ux_authority_evidence_observations_original_identity
ux_authority_evidence_observations_original_provider_key_nonce
ux_authority_evidence_observations_event
ux_principal_binding_observations_family_ordinal
ux_principal_binding_observations_event
idx_authority_block_audits_window_kind_binding
ux_authority_block_audits_aggregation_ordinal
ux_authority_block_audits_event
idx_authority_block_audits_global_sequence
ux_task_authorization_decisions_invocation_phase
ux_task_authorization_decisions_transition
ux_tool_admission_decisions_invocation_phase
ux_tool_admission_decisions_transition
ux_containment_requests_operation_claim
ux_containment_requests_event
idx_containment_requests_sequence
ux_containment_attempts_request
ux_containment_attempts_operation_claim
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
ux_authority_receipts_transition = authority_receipts(authority_transition_id ASC)
ux_authority_receipts_event = authority_receipts(authority_audit_event_id ASC)
ux_authority_expiry_observations_family_ordinal = authority_expiry_observations(lease_family_id ASC, observation_ordinal ASC)
ux_authority_expiry_observations_transition = authority_expiry_observations(authority_transition_id ASC)
ux_authority_expiry_observations_event = authority_expiry_observations(authority_audit_event_id ASC)
ux_authority_evidence_observations_evidence_ordinal = authority_evidence_observations(evidence_id_sha256 ASC, evidence_ordinal ASC)
ux_authority_evidence_observations_original_identity = authority_evidence_observations(evidence_id_sha256 ASC) WHERE observation_kind = 'rejected_original'
ux_authority_evidence_observations_original_provider_key_nonce = authority_evidence_observations(provider_id ASC, provider_key_id ASC, nonce_sha256 ASC) WHERE observation_kind = 'rejected_original'
ux_authority_evidence_observations_event = authority_evidence_observations(event_id ASC)
ux_principal_binding_observations_family_ordinal = principal_binding_observations(lease_family_id ASC, observation_ordinal ASC)
ux_principal_binding_observations_event = principal_binding_observations(event_id ASC)
idx_authority_block_audits_window_kind_binding = authority_block_audits(window_start ASC, record_kind ASC, record_shape ASC, binding_sha256 ASC, aggregation_key_sha256 ASC)
ux_authority_block_audits_aggregation_ordinal = authority_block_audits(window_start ASC, record_kind ASC, aggregation_key_sha256 ASC, aggregation_ordinal ASC)
ux_authority_block_audits_event = authority_block_audits(event_id ASC)
idx_authority_block_audits_global_sequence = authority_block_audits(global_sequence ASC)
ux_task_authorization_decisions_invocation_phase = task_authorization_decisions(invocation_id ASC, authorization_phase ASC)
ux_task_authorization_decisions_transition = task_authorization_decisions(invocation_transition_id ASC)
ux_tool_admission_decisions_invocation_phase = tool_admission_decisions(invocation_id ASC, phase ASC)
ux_tool_admission_decisions_transition = tool_admission_decisions(invocation_transition_id ASC)
ux_containment_requests_operation_claim = containment_requests(operation_id ASC, dispatch_claim_sha256 ASC)
ux_containment_requests_event = containment_requests(event_id ASC)
idx_containment_requests_sequence = containment_requests(request_sequence ASC)
ux_containment_attempts_request = containment_attempts(request_id ASC)
ux_containment_attempts_operation_claim = containment_attempts(operation_id ASC, dispatch_claim_sha256 ASC)
idx_tool_invocations_task_state_order = tool_invocations(operation_task_id ASC, state ASC, created_at ASC, invocation_id ASC)
idx_tool_invocations_state_order = tool_invocations(state ASC, prepared_expires_at ASC, invocation_id ASC)
idx_tool_invocations_retry = tool_invocations(retry_of_invocation_id ASC, invocation_id ASC) WHERE retry_of_invocation_id IS NOT NULL
ux_tool_invocations_task_mutating_root_nonterminal = tool_invocations(operation_task_id ASC) WHERE effect = 'mutating' AND state IN ('prepared','dispatching')
ux_tool_invocation_transitions_invocation_ordinal = tool_invocation_transitions(invocation_id ASC, ordinal ASC)
ux_tool_invocation_transitions_event = tool_invocation_transitions(harness_event_id ASC)
idx_tool_invocation_transitions_task_sequence = tool_invocation_transitions(operation_task_id ASC, transition_sequence ASC)
ux_tool_invocation_outcomes_transition = tool_invocation_outcomes(terminal_transition_id ASC)
ux_tool_dispatch_claims_invocation = tool_dispatch_claims(invocation_id ASC)
idx_tool_dispatch_claims_expiry = tool_dispatch_claims(dispatch_claim_expires_at ASC, invocation_id ASC)
```

`ux_tool_invocations_task_mutating_root_nonterminal` is retained for schema
compatibility but is inert because E1 activates only `offline.echo` with a
`read_only` effect. `idx_containment_requests_sequence`, rather than a
requested-at/UUID ordering, is the canonical request-chain index.

All columns without `?` in the DDL appendix are explicit `NOT NULL`, including
TEXT primary keys. `PK`, `U`, `FKI`, and `FKD` are normative shorthand: `PK` is a
named primary-key constraint, `U` is a table-level UNIQUE constraint, `FKI` is an
immediate `FOREIGN KEY ... ON UPDATE RESTRICT ON DELETE RESTRICT`, and `FKD` is
that same clause followed by `DEFERRABLE INITIALLY DEFERRED`. The existing
immutable `ux_harness_events_recovery_identity(sequence,event_id,task_id)` from
migration 0004 is a required parent key for every composite Harness-event FK;
0007 does not create a duplicate parent index.

Trigger attachment is deterministic. Every literal name below ending in
`_insert_guard` is `BEFORE INSERT` on the table spelled between its `trg_`
prefix and suffix, except that
`trg_harness_events_schema7_reserved_insert_guard` is explicitly `BEFORE INSERT
ON harness_events`. Every literal name ending in `_no_update` or `_no_delete`
is `BEFORE UPDATE` or `BEFORE DELETE` on that same explicitly named table. Each
projection `*_update_cas`/`*_release_cas` is `BEFORE UPDATE ON` its named table,
and the four evidence-conflict triggers are `BEFORE INSERT` on the table named
after `trg_`.

The exact remaining attachment map is (there is no implicit attachment rule for
names outside this table):

```text
AFTER INSERT ON authority_receipts:
  trg_authority_receipts_transition_event_parity
AFTER INSERT ON authority_expiry_observations:
  trg_authority_expiry_observations_transition_event_parity
AFTER INSERT ON authority_evidence_observations:
  trg_authority_evidence_observations_pair_parity
AFTER INSERT ON principal_binding_observations:
  trg_principal_binding_observations_head_event_parity
BEFORE INSERT ON authority_block_audits:
  trg_authority_block_audits_record_kind_matrix
AFTER INSERT ON task_authorization_decisions:
  trg_task_authorization_decisions_phase_parity
AFTER INSERT ON tool_admission_decisions:
  trg_tool_admission_decisions_phase_parity
AFTER INSERT ON containment_requests:
  trg_containment_requests_parent_parity
AFTER INSERT ON containment_attempts:
  trg_containment_attempts_request_parity
AFTER INSERT ON tool_invocation_transitions:
  trg_tool_invocation_transitions_parent_parity
AFTER INSERT ON task_capability_transitions:
  trg_task_capability_transitions_receipt_expiry_after_insert
AFTER INSERT ON tool_invocation_outcomes:
  trg_tool_invocation_outcomes_parent_parity
AFTER UPDATE ON tool_dispatch_claims:
  trg_tool_dispatch_claims_release_parity
AFTER INSERT ON tool_invocations:
  trg_tool_invocations_authorization_after_insert
AFTER INSERT ON authority_block_audits:
  trg_authority_block_audits_evidence_after_insert
```

Child-side parity triggers never query a deferred parent that has not yet been
inserted. The receipt and expiry child triggers validate only local canonical
shape plus their already-inserted lifecycle event; the transition parent trigger
later validates both child/transition directions. The evidence-observation child
trigger validates local/original/event shape but not a deferred denial row; the
block-audit parent trigger validates the pair after the block row exists. The
authorization and admission child triggers validate their local phase,
authority, head, grant, and time projections but not the preallocated invocation
or transition; the invocation-after-insert and Tool-transition parent triggers
validate those deferred links after each parent exists. All other parity triggers
query only immediate parents already required by their insertion order. Their
`WHEN` clauses are exactly the closed matrices below. Canonical-shape and
parent-parity failures use the literal SQL body
`SELECT RAISE(ABORT, 'schema7 canonical invariant failed')`; append-only
failures use `SELECT RAISE(ABORT, 'schema7 append-only invariant failed')`;
evidence identity failures use the three literal messages
`schema7 evidence conflict`, `schema7 evidence replay`, and
`schema7 evidence duplicate` as classified above. A successful parity trigger
performs no write. Migration implementation review freezes the literal expanded
SQL and normalized AST; no repository-provenance claim is delegated to a
trigger.

Every immutable/append-only table has a literal insert, no-update, and
no-delete trigger. The four projections have literal insert/CAS guards and
no-delete guards. The exact trigger names are:

```text
trg_task_capability_lease_versions_insert_guard
trg_task_capability_lease_versions_no_update
trg_task_capability_lease_versions_no_delete
trg_task_capability_lease_heads_insert_guard
trg_task_capability_lease_heads_update_cas
trg_task_capability_lease_heads_no_delete
trg_task_capability_transitions_insert_guard
trg_task_capability_transitions_no_update
trg_task_capability_transitions_no_delete
trg_authority_receipts_insert_guard
trg_authority_receipts_no_update
trg_authority_receipts_no_delete
trg_authority_expiry_observations_insert_guard
trg_authority_expiry_observations_no_update
trg_authority_expiry_observations_no_delete
trg_authority_evidence_observations_insert_guard
trg_authority_evidence_observations_no_update
trg_authority_evidence_observations_no_delete
trg_principal_binding_observations_insert_guard
trg_principal_binding_observations_no_update
trg_principal_binding_observations_no_delete
trg_authority_time_high_water_insert_guard
trg_authority_time_high_water_update_cas
trg_authority_time_high_water_no_delete
trg_task_authorization_decisions_insert_guard
trg_task_authorization_decisions_no_update
trg_task_authorization_decisions_no_delete
trg_tool_admission_decisions_insert_guard
trg_tool_admission_decisions_no_update
trg_tool_admission_decisions_no_delete
trg_authority_block_audits_insert_guard
trg_authority_block_audits_no_update
trg_authority_block_audits_no_delete
trg_containment_requests_insert_guard
trg_containment_requests_no_update
trg_containment_requests_no_delete
trg_containment_attempts_insert_guard
trg_containment_attempts_no_update
trg_containment_attempts_no_delete
trg_tool_invocations_insert_guard
trg_tool_invocations_update_cas
trg_tool_invocations_no_delete
trg_tool_invocation_transitions_insert_guard
trg_tool_invocation_transitions_no_update
trg_tool_invocation_transitions_no_delete
trg_tool_invocation_outcomes_insert_guard
trg_tool_invocation_outcomes_no_update
trg_tool_invocation_outcomes_no_delete
trg_tool_dispatch_claims_insert_guard
trg_tool_dispatch_claims_release_cas
trg_tool_dispatch_claims_no_delete
trg_harness_events_schema7_reserved_insert_guard
trg_authority_receipts_evidence_conflict
trg_authority_evidence_observations_evidence_conflict
trg_authority_receipts_nonce_conflict
trg_authority_evidence_observations_nonce_conflict
trg_authority_receipts_transition_event_parity
trg_authority_expiry_observations_transition_event_parity
trg_authority_evidence_observations_pair_parity
trg_principal_binding_observations_head_event_parity
trg_authority_block_audits_record_kind_matrix
trg_task_authorization_decisions_phase_parity
trg_tool_admission_decisions_phase_parity
trg_containment_requests_parent_parity
trg_containment_attempts_request_parity
trg_tool_invocation_transitions_parent_parity
trg_task_capability_transitions_receipt_expiry_after_insert
trg_tool_invocation_outcomes_parent_parity
trg_tool_dispatch_claims_release_parity
trg_tool_invocations_authorization_after_insert
trg_authority_block_audits_evidence_after_insert
```

Each `*_insert_guard` performs the listed canonical JSON/digest/count,
finite-vocabulary, nullability, ordinal, and parent-parity checks and raises
`ABORT` with the stable message `schema7 canonical invariant failed`. The
`*_no_update`/`*_no_delete` guards raise `schema7 append-only invariant failed`.
The four CAS guards validate OLD/NEW shape on rows actually matched by the
repository-owned key comparison. SQLite cannot fire a row trigger for a
zero-row UPDATE, so the repository must check `cursor.rowcount == 1`; a zero
count maps to the bounded `stale_cas` result and no trigger-error claim is made.
Release CAS permits only
`released_at`, `release_kind`, `release_transition_id`, and
`release_transition_sha256`, guarded by the matching owner, nonce, claim digest,
current state, and one-time NULL-to-value transition. The parent parity triggers
run `AFTER INSERT` on each deferred parent and raise the same canonical invariant
message when the child row is absent or its preallocated digest/event/phase tuple
is not exact. Cross-table evidence
triggers run before either insert inside the same `BEGIN IMMEDIATE`; they issue
`schema7 evidence conflict`, `schema7 evidence replay`, or
`schema7 evidence duplicate` only after the deterministic lookup precedence
above. Reserved events are insertable only through the repository API/SQLite
authorizer path; SQL triggers validate their shape and parity but do not claim
to distinguish caller provenance.

The foreign-key inventory is exact and appears inline in the appendix. The only
`FKD` edges are explicitly: `task_capability_transitions.lease_family_id ->
task_capability_lease_heads.lease_family_id`,
`authority_receipts.authority_transition_id -> task_capability_transitions.transition_id`,
`authority_expiry_observations.authority_transition_id ->
task_capability_transitions.transition_id`,
`task_capability_transitions.expiry_observation_id ->
authority_expiry_observations.observation_id`,
`authority_evidence_observations.linked_block_audit_id -> authority_block_audits.audit_id`,
`task_authorization_decisions.invocation_id/invocation_transition_id -> their
invocation/transition parents`, and the corresponding
`tool_admission_decisions` links. Every other marked `FKI` edge is checked
before its row insert. The initial issue is therefore executable without a
placeholder head, and all cyclic creation references are checked at commit.
`authority_audit_event_id/sequence` is the shared lifecycle Harness-event
identity, never a denial-audit row. `PRAGMA foreign_keys=ON` is required, but
it does not change immediate constraints into deferred ones.

### Normative schema-7 DDL appendix

The following is the complete schema surface consumed by migration 0007. It is
an exact, line-ordered schema DSL, not an invitation to choose equivalent
columns or constraints. The implementation must translate each row one-for-one;
its committed migration SQL and normalized `sqlite_master` AST are frozen and
hashed at implementation review. No column may be added, removed, renamed,
reordered, retyped, or made nullable. `T` means SQLite `TEXT`, `I` means
SQLite `INTEGER`, and `?` means nullable. `PK`/`U` mean explicit primary-key /
table-UNIQUE constraints; `FKI` and `FKD` mean immediate and
`DEFERRABLE INITIALLY DEFERRED` foreign keys, respectively, both with
`ON UPDATE RESTRICT ON DELETE RESTRICT`. All unmarked columns are explicit
`NOT NULL`.

```text
task_capability_lease_versions:
  lease_version_id T PK; lease_schema_version I; lease_family_id T; lease_version I; project_id T;
  operation_task_id T FKI tasks(task_id); stable_principal_binding_id T;
  principal_binding_hmac_key_id T; principal_binding_hmac_sha256 T;
  execution_target_id T; workspace_root_sha256 T; grants_json T; grants_sha256 T; grants_count I;
  issued_at T; not_before T; expires_at T; receipt_id T FKI authority_receipts(receipt_id);
  previous_lease_sha256 T?; lease_sha256 T U; U(lease_family_id,lease_version)

task_capability_lease_heads:
  lease_family_id T PK; head_schema_version I; project_id T; operation_task_id T FKI tasks(task_id);
  stable_principal_binding_id T; execution_target_id T; workspace_root_sha256 T;
  selected_lease_version_id T FKI task_capability_lease_versions(lease_version_id);
  selected_lease_sha256 T; selected_lease_version I; head_kind T; head_ordinal I;
  head_transition_id T FKI task_capability_transitions(transition_id); head_transition_sha256 T; updated_at T;
  U(project_id,operation_task_id,stable_principal_binding_id,execution_target_id,workspace_root_sha256)

task_capability_transitions:
  transition_id T PK; transition_schema_version I; sequence I U;
  lease_family_id T FKD task_capability_lease_heads(lease_family_id); operation_task_id T FKI tasks(task_id);
  head_ordinal I; from_head_kind T?; to_head_kind T; action T;
  expected_head_json T; expected_head_sha256 T; result_head_json T; result_head_sha256 T;
  selected_lease_version_id T FKI task_capability_lease_versions(lease_version_id);
  selected_lease_sha256 T; receipt_id T? FKI authority_receipts(receipt_id);
   expiry_observation_id T? FKD authority_expiry_observations(observation_id);
  source_now T; authority_time_high_water_before T; effective_authority_at T;
  authority_time_high_water_after T; authority_time_version I; actor T; trace_id T;
  event_id T; event_sequence I; previous_sha256 T?; transition_sha256 T U;
  U(lease_family_id,head_ordinal);
  FK(event_sequence,event_id,operation_task_id) FKI harness_events(sequence,event_id,task_id)

authority_receipts:
  receipt_id T PK; receipt_schema_version I; provider_id T; provider_key_id T; action T;
  lease_family_id T; expected_head_transition_sha256 T; project_id T; operation_task_id T FKI tasks(task_id);
  stable_principal_binding_id T; principal_binding_hmac_key_id T; principal_binding_hmac_sha256 T;
  execution_target_id T; workspace_root_sha256 T;
  prior_selected_grants_json T; prior_selected_grants_sha256 T; prior_selected_grants_count I;
  prior_effective_grants_json T; prior_effective_grants_sha256 T; prior_effective_grants_count I;
   result_selected_grants_json T; result_selected_grants_sha256 T; result_selected_grants_count I;
   result_effective_grants_json T; result_effective_grants_sha256 T; result_effective_grants_count I;
   proposed_grants_json T; proposed_grants_sha256 T; proposed_grants_count I;
  old_lease_sha256 T?; new_lease_sha256 T?; result_selected_lease_sha256 T;
  source_now T; authority_time_high_water_before T; effective_authority_at T;
  authority_time_high_water_after T; authority_time_version I;
  evidence_issued_at T; evidence_expires_at T; evidence_id_sha256 T U; nonce_sha256 T;
  presented_bytes_sha256 T; evidence_comparison_sha256 T; consumption_outcome T;
  authority_transition_id T FKD task_capability_transitions(transition_id);
  authority_audit_event_id T; authority_audit_event_sequence I; external_reference T?; receipt_sha256 T U;
  U(provider_id,provider_key_id,nonce_sha256);
  FK(authority_audit_event_sequence,authority_audit_event_id,operation_task_id) FKI
    harness_events(sequence,event_id,task_id)

authority_expiry_observations:
  observation_id T PK; observation_schema_version I; lease_family_id T FKI task_capability_lease_heads(lease_family_id);
  operation_task_id T FKI tasks(task_id); expected_head_json T; expected_head_sha256 T;
  result_head_json T; result_head_sha256 T;
  prior_selected_grants_json T; prior_selected_grants_sha256 T; prior_selected_grants_count I;
  prior_effective_grants_json T; prior_effective_grants_sha256 T; prior_effective_grants_count I;
  result_selected_grants_json T; result_selected_grants_sha256 T; result_selected_grants_count I;
  result_effective_grants_json T; result_effective_grants_sha256 T; result_effective_grants_count I;
  expired_lease_sha256 T; source_now T; authority_time_high_water_before T;
   effective_authority_at T; authority_time_high_water_after T; authority_time_version I;
  observation_ordinal I; previous_sha256 T?; authority_transition_id T FKD task_capability_transitions(transition_id);
  authority_audit_event_id T; authority_audit_event_sequence I; observation_sha256 T U;
  U(lease_family_id,observation_ordinal);
  FK(authority_audit_event_sequence,authority_audit_event_id,operation_task_id) FKI
    harness_events(sequence,event_id,task_id)

authority_evidence_observations:
  observation_id T PK; observation_schema_version I; evidence_id_sha256 T; nonce_sha256 T;
  provider_id T; provider_key_id T; presented_bytes_sha256 T; action T; lease_family_id T;
  project_id T; operation_task_id T FKI tasks(task_id); stable_principal_binding_id T;
  execution_target_id T; workspace_root_sha256 T; expected_head_transition_sha256 T;
  presented_comparison_sha256 T; original_match_domain T; original_record_kind T;
  original_receipt_id T? FKI authority_receipts(receipt_id);
  original_observation_id T? FKI authority_evidence_observations(observation_id);
  original_comparison_sha256 T; proposed_grants_sha256 T; proposed_grants_count I;
  evidence_issued_at T; evidence_expires_at T; principal_binding_hmac_key_id T;
  principal_binding_hmac_sha256 T; observation_kind T; source_now T;
   authority_time_high_water_before T; effective_authority_at T; authority_time_high_water_after T;
  authority_time_version I; evidence_ordinal I; previous_sha256 T?;
  linked_block_audit_id T? FKD authority_block_audits(audit_id); event_id T; event_sequence I;
  observation_sha256 T U; U(evidence_id_sha256,evidence_ordinal);
  FK(event_sequence,event_id,operation_task_id) FKI harness_events(sequence,event_id,task_id)

principal_binding_observations:
  observation_id T PK; observation_schema_version I; lease_family_id T FKI task_capability_lease_heads(lease_family_id);
  project_id T; operation_task_id T FKI tasks(task_id); stable_principal_binding_id T;
  execution_target_id T; workspace_root_sha256 T;
  old_provider_id T; old_provider_key_id T; old_principal_binding_hmac_key_id T; old_principal_binding_hmac_sha256 T;
  new_provider_id T; new_provider_key_id T; new_principal_binding_hmac_key_id T; new_principal_binding_hmac_sha256 T;
  trusted_equality_evidence_sha256 T; current_head_json T; current_head_sha256 T;
  current_head_ordinal I; current_head_transition_id T FKI task_capability_transitions(transition_id);
  current_head_transition_sha256 T; source_now T; authority_time_high_water_before T;
   effective_authority_at T; authority_time_high_water_after T; authority_time_version I; actor T; trace_id T;
  observation_ordinal I; previous_sha256 T?; event_id T; event_sequence I; observation_sha256 T U;
  U(lease_family_id,observation_ordinal);
  FK(event_sequence,event_id,operation_task_id) FKI harness_events(sequence,event_id,task_id)

authority_time_high_water:
  singleton I PK CHECK(singleton=1); high_water_schema_version I; high_water_at T;
  last_fact_kind T; last_fact_id T; last_fact_sha256 T; version I U

task_authorization_decisions:
  authorization_id T PK; authorization_domain T; authorization_schema_version I; authorization_phase T;
  invocation_id T FKD tool_invocations(invocation_id); request_sha256 T;
  operation_task_id T FKI tasks(task_id); operation_task_version I;
  invocation_expected_state T; invocation_expected_version I; invocation_authorized_state T; invocation_authorized_version I;
  invocation_transition_id T FKD tool_invocation_transitions(transition_id); authorized_transition_intent_sha256 T;
  stable_principal_binding_id T; principal_binding_hmac_key_id T; principal_binding_hmac_sha256 T;
  execution_target_id T; workspace_root_sha256 T; capability_lease_family_id T;
  capability_lease_version_id T FKI task_capability_lease_versions(lease_version_id);
  capability_lease_version I; capability_lease_sha256 T; current_head_ordinal I;
  current_head_transition_id T FKI task_capability_transitions(transition_id); current_head_transition_sha256 T;
  tool_binding_sha256 T; required_grants_json T; required_grants_sha256 T; required_grants_count I;
  effective_grants_json T; effective_grants_sha256 T; effective_grants_count I;
  source_now T; authority_time_high_water_before T; effective_authority_at T;
  authority_time_high_water_after T; authority_time_version I; decision T; authorization_sha256 T U;
  U(invocation_id,authorization_phase); U(invocation_transition_id)

tool_admission_decisions:
  admission_id T PK; admission_schema_version I; invocation_id T FKD tool_invocations(invocation_id);
  phase T; request_sha256 T; operation_task_id T FKI tasks(task_id); operation_task_version I;
  invocation_expected_state T; invocation_expected_version I; invocation_authorized_state T; invocation_authorized_version I;
  invocation_transition_id T FKD tool_invocation_transitions(transition_id); transition_intent_sha256 T;
   evaluated_at T; authority_time_version I; decision_code T; evidence_json T; evidence_sha256 T; evidence_count I;
  admission_sha256 T U; U(invocation_id,phase); U(invocation_transition_id)

authority_block_audits:
  audit_id T PK; audit_schema_version I; record_kind T; record_shape T; window_start T;
  aggregation_key_sha256 T; aggregation_ordinal I; public_reason T; internal_reason T;
  project_sha256 T; operation_task_sha256 T; stable_principal_binding_sha256 T;
   execution_target_sha256 T; workspace_root_sha256 T; operation_task_id T FKI tasks(task_id);
   binding_sha256 T; source_now T; authority_time_high_water_before T; effective_authority_at T;
   authority_time_high_water_after T; authority_time_version I; previous_sha256 T?; global_sequence I U;
  occurrence_count I; invocation_id_sha256 T?; request_sha256 T?; tool_binding_sha256 T?;
  required_grants_sha256 T?; required_grants_count I?; missing_grants_sha256 T?; missing_grants_count I?;
  authority_action T?; provider_id_sha256 T?; provider_key_id_sha256 T?; expected_head_transition_sha256 T?;
  receipt_id_sha256 T?; presented_receipt_sha256 T?; evidence_id_sha256 T?; nonce_sha256 T?;
  evidence_observation_sha256 T?; created_at T; event_id T; event_sequence I; record_sha256 T U;
  FK(event_sequence,event_id,operation_task_id) FKI harness_events(sequence,event_id,task_id)

containment_requests:
  request_id T PK; request_schema_version I; request_sequence I U; operation_kind T;
  operation_id T FKI tool_invocations(invocation_id); operation_state T; operation_state_version I;
  operation_transition_id T FKI tool_invocation_transitions(transition_id); operation_transition_sha256 T;
  project_id T; operation_task_id T FKI tasks(task_id); operation_task_version I;
  stable_principal_binding_id T; principal_binding_hmac_key_id T; principal_binding_hmac_sha256 T;
   execution_target_id T; workspace_root_sha256 T; dispatch_claim_id T FKI tool_dispatch_claims(claim_id);
   dispatch_claim_sha256 T; dispatch_claim_expires_at T; capability_lease_family_id T;
  capability_lease_version_id T FKI task_capability_lease_versions(lease_version_id);
  capability_lease_sha256 T; current_head_kind T; current_head_ordinal I;
  current_head_transition_id T FKI task_capability_transitions(transition_id); current_head_transition_sha256 T;
  required_grants_json T; required_grants_sha256 T; required_grants_count I;
   trigger_kind T; source_fact_kind T; source_fact_id T; source_fact_sha256 T;
   trigger_sha256 T; head_evidence_sha256 T; source_now T;
  authority_time_high_water_before T; effective_authority_at T; authority_time_high_water_after T;
  authority_time_version I; requested_at T; event_id T; event_sequence I; previous_request_sha256 T?;
   request_sha256 T U;
  FK(event_sequence,event_id,operation_task_id) FKI harness_events(sequence,event_id,task_id)

containment_attempts:
  attempt_id T PK; attempt_schema_version I; request_id T FKI containment_requests(request_id);
  request_sha256 T; operation_id T FKI tool_invocations(invocation_id);
   dispatch_claim_id T FKI tool_dispatch_claims(claim_id); dispatch_claim_sha256 T;
  attempt_ordinal I; backend_attempt_claim_sha256 T?; state T; attempted_at T;
  terminal_transition_id T? FKI tool_invocation_transitions(transition_id);
  terminal_outcome_sha256 T?; outcome_sha256 T U; attempt_sha256 T U;
   U(request_id)

tool_invocations:
  invocation_id T PK; invocation_schema_version I; operation_task_id T FKI tasks(task_id);
  operation_task_version I; project_id T; stable_principal_binding_id T;
  principal_binding_hmac_key_id T; principal_binding_hmac_sha256 T; execution_target_id T;
  workspace_root_sha256 T; adapter_id T; tool_name T; effect T;
  arguments_sha256 T; arguments_byte_count I; arguments_item_count I; request_sha256 T;
  tool_binding_sha256 T; required_grants_json T; required_grants_sha256 T; required_grants_count I;
  deadline_at T; prepared_expires_at T; retry_of_invocation_id T? FKI tool_invocations(invocation_id);
  prepare_authorization_id T FKI task_authorization_decisions(authorization_id); prepare_authorization_sha256 T;
  prepare_admission_id T FKI tool_admission_decisions(admission_id); prepare_admission_sha256 T;
  prepare_capability_lease_family_id T; prepare_capability_lease_version_id T; prepare_capability_lease_version I;
  prepare_capability_lease_sha256 T; prepare_current_head_ordinal I; prepare_current_head_transition_id T;
  prepare_current_head_transition_sha256 T;
  dispatch_authorization_id T? FKI task_authorization_decisions(authorization_id); dispatch_authorization_sha256 T?;
  dispatch_admission_id T? FKI tool_admission_decisions(admission_id); dispatch_admission_sha256 T?;
  dispatch_capability_lease_family_id T?; dispatch_capability_lease_version_id T?; dispatch_capability_lease_version I?;
  dispatch_capability_lease_sha256 T?; dispatch_current_head_ordinal I?; dispatch_current_head_transition_id T?;
  dispatch_current_head_transition_sha256 T?; state T; state_version I; created_at T; updated_at T;
  dispatched_at T?; terminal_at T?; actor T; trace_id T; current_transition_ordinal I

tool_invocation_transitions:
  transition_id T PK; transition_schema_version I; transition_sequence I U;
  invocation_id T FKI tool_invocations(invocation_id); operation_task_id T FKI tasks(task_id);
  ordinal I; from_state T?; to_state T; reason T; dispatch_proof T?;
  authorization_id T? FKI task_authorization_decisions(authorization_id); authorization_sha256 T?;
  admission_id T? FKI tool_admission_decisions(admission_id); admission_sha256 T?;
  occurred_at T; claim_source_now T?; claim_high_water_before T?; claim_effective_at T?;
  claim_high_water_after T?; claim_authority_time_version I?; actor T; trace_id T;
  harness_event_id T; harness_event_sequence I; previous_transition_sha256 T?;
  outcome_sha256 T?; transition_sha256 T U; U(invocation_id,ordinal);
  FK(harness_event_sequence,harness_event_id,operation_task_id) FKI harness_events(sequence,event_id,task_id)

tool_invocation_outcomes:
  invocation_id T PK FKI tool_invocations(invocation_id); outcome_schema_version I;
  operation_task_id T FKI tasks(task_id); terminal_transition_id T U FKI tool_invocation_transitions(transition_id);
  dispatch_claim_id T? FKI tool_dispatch_claims(claim_id); dispatch_claim_sha256 T?;
  terminal_state T; result_schema_version I?; digest_kind T; failure_code T?; tool_is_error I?;
  complete_response_sha256 T?; complete_response_byte_count I?; complete_response_item_count I?;
  untrusted_fragment_sha256 T?; untrusted_fragment_byte_count I?; protocol_code I?; unknown_reason T?;
  http_status_class I?; upstream_session_id_sha256 T?; json_rpc_id_sha256 T?; adapter_id T; completed_at T; outcome_sha256 T U

tool_dispatch_claims:
  claim_id T PK; claim_schema_version I; invocation_id T FKI tool_invocations(invocation_id);
   worker_instance_hmac_sha256 T; nonce_sha256 T; claim_seconds I; claimed_at T; dispatch_claim_expires_at T;
  released_at T?; release_kind T?; dispatch_transition_id T FKI tool_invocation_transitions(transition_id);
  release_transition_id T? FKI tool_invocation_transitions(transition_id); release_transition_sha256 T?;
  previous_claim_sha256 T?; claim_sha256 T U; U(invocation_id)
```

#### Exact nullability, CHECK, and parity matrices

- All schema versions equal `1`; all digest columns are exactly 64 lowercase
  ASCII hex bytes; all UUID columns are canonical lowercase hyphenated UUIDs;
  bounded identifiers use the named byte limits; canonical JSON has the frozen
  UTF-8/sorted-key/no-duplicate-key serializer and its byte/count/digest parity.
- A persisted head has all selected/head-transition fields non-null. A lease
  version has a non-null receipt; `previous_lease_sha256` is NULL iff
  `lease_version=1`. A transition has non-null selected lease and exact
  receipt/expiry XOR; `from_head_kind` is NULL iff `action='issue'`, and
  `previous_sha256` is NULL iff `head_ordinal=0`.
- Receipt action matrix:

  | action | old lease | new lease | prior selected/effective | result selected/effective |
  | --- | --- | --- | --- | --- |
  | `issue` | NULL | non-NULL | `[]` / `[]` | nonempty / nonempty |
  | `replace`,`grant`,`restrict`,`renew` | non-NULL | non-NULL | selected / selected | new / new |
  | `reissue` | non-NULL | non-NULL | selected / `[]` | new / new |
  | `revoke` | non-NULL | NULL | selected / selected-or-`[]` | selected / `[]` |

   `result_selected_lease_sha256` is non-null in every row; `consumption_outcome`
   is exactly `accepted_once`; issue uses the expected-empty head digest sentinel.
   `proposed_grants_json` is the canonical provider proposal for every
   user-evidence action (for `issue`, `replace`, `grant`, `restrict`, `renew`,
   and `reissue` it equals the result-selected grant projection; for `revoke`
   it is canonical `[]`). Its digest and count are always recomputed and stored,
   so the receipt and observation comparison preimages are independently
   reopenable.
- Authorization phase matrix is exact: `prepare` uses
  `absent/-1 -> prepared/0`, ordinal 0; `dispatch` uses
  `prepared/N -> dispatching/N+1`; `decision=allow`; all task/version,
  principal/HMAC, lease/head, grant, and time fields are non-null and parity
  checked against the corresponding invocation/transition. Admission uses the
  same two state edges but only its finite operational decision/evidence fields.
- Principal observations require both old and new provider/key/HMAC projections,
  a non-empty trusted equality digest, one current-head snapshot, and event/task
  parity. `previous_sha256` is NULL iff ordinal zero; no observation may alter a
  head. Evidence `original_record_kind` is closed to exactly `receipt`,
  `rejected_original_observation`, and `self`; `original_match_domain` is closed
  to exactly `evidence_id`, `provider_key_nonce`, and `self`. A
  `rejected_original` row must use kind/domain `self/self`, ordinal zero, NULL
  `original_receipt_id` and `original_observation_id`,
  `original_comparison_sha256=presented_comparison_sha256`, and a non-null paired
  `linked_block_audit_id`. Every other observation has exactly one (XOR) non-null
  original link: `original_record_kind=receipt` requires
  `original_receipt_id` and NULL `original_observation_id`, while
  `original_record_kind=rejected_original_observation` requires
  `original_observation_id` pointing to an ordinal-zero `rejected_original` and
  NULL `original_receipt_id`. In both cases `original_comparison_sha256` equals
  the linked original's comparison digest: for a receipt link this is exactly
  `authority_receipts.evidence_comparison_sha256`, and for an observation link
  it is exactly `authority_evidence_observations.presented_comparison_sha256`.
  `idempotent_duplicate` and
  `conflicting_reuse` use `original_match_domain=evidence_id`; the former requires
  equal presented/original comparison digests and NULL `linked_block_audit_id`,
  while the latter requires unequal comparison digests and a non-null paired
  audit. `replay_rejected` uses `provider_key_nonce`, requires the presented
  evidence ID to differ from the linked original's evidence ID, and requires a
  non-null paired audit. Later facts allocate ordinal `MAX+1` and the exact prior
  digest under the same write lock. No later fact becomes authority.
- Containment matrix is exact: request operation kind is `tool_invocation`,
  invocation FK is non-null and request sequence is monotonic. A live request
  has a non-null claim ID/digest/expiry and no attempt. A request that loses the
  terminal race retains the same non-null historical claim triple; its unique
  `already_terminal` attempt has ordinal zero, NULL backend claim, and a reliable
  non-null terminal transition plus outcome proof. A dispatching terminal proof
  has that same claim triple copied from the request. A pre-dispatch terminal
  has no physical execution and cannot create either row. An
  `outcome_unknown` is never converted into `already_terminal`. Future
  confirmed/unknown require a non-null backend claim and are blocked by E1 API
  guards. Attempt operation/claim/request digest parity is enforced by trigger.
- Trusted-time rows carry one shared `authority_time_version` and the exact
  source/before/effective/after tuple. High-water version increments once per
  consuming transaction and `last_fact_*` points to its deterministic primary.
  Dispatching-to-terminal and expiry-recovery transition claim-time columns and
  release-transition fields are all non-null together; pre-dispatch terminal
  transitions have no claim and keep that group entirely NULL. Nonterminal
  transitions also keep it entirely NULL. `released_at`/`release_kind` and
  release-transition ID/digest are either
  all NULL or all non-null and parity-checked. `release_kind` is NULL exactly
when the claim is unreleased; a release uses only `worker_result` or
`dispatch_claim_expired`, and its reason/transition parity is exact. The expiry
tuple is exactly transition reason `dispatch_outcome_ambiguous`, dispatch proof
`ambiguous`, terminal state `outcome_unknown`, failure code
`internal_bounded_error`, digest kind `none`, and unknown reason/release kind
`dispatch_claim_expired`. A
  missing/nonconsecutive high
  water mark yields `recovery_deferred` with no mutation. Reopen rejects any
  group mismatch, regression, gap, or orphan fact.
  Authority-block aggregation chains are scoped by
  `(window_start, record_kind, aggregation_key_sha256)`; ordinals start at zero,
  increment contiguously under `BEGIN IMMEDIATE`, and `previous_sha256` is NULL
  iff ordinal zero, otherwise the exact prior row digest. `global_sequence` is
  a unique monotonically increasing storage insertion order; it is checked for
  order/uniqueness only and does not claim a second global digest predecessor.

#### Exact event and FK parity

The one lifecycle transaction creates one `authority.lifecycle_transitioned`
event referenced by its receipt or expiry observation and transition. Principal,
evidence, block, containment-request, and Tool-transition rows each reference
their same-transaction event with the composite
`(event_sequence,event_id,operation_task_id)` FK. Containment attempts are
subordinate eventless facts by design; their request FK/digest is their audit
link. Event task/type/payload and source-fact digest parity are trigger-checked.
The existing migration-0004 composite parent key is required as stated above.

#### Mutation matrix

`INSERT` is repository-only for every table. Heads permit exactly one
expected-head insert/CAS update; high-water permits singleton insert or
monotonic advance; invocations permit only repository state/version/phase
projection CAS; claims permit only matching-owner NULL-to-release CAS. All
other UPDATE/DELETE operations abort. Foreign keys are checked at the exact
`FKI`/`FKD` timing above, and readiness compares every named index, inline
UNIQUE/PK autoindex origin/key/predicate, trigger name/timing/event/WHEN/body,
column order/affinity/nullability, and normalized SQL AST against migration 7.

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
capture one authority time, recheck active task/version and admission, and
preallocate the invocation, authorization, admission, transition, and event
identities. It then inserts the `tool.invocation_transitioned` event, the
deferred-FK authorization and admission rows, the invocation carrying their
now-existing IDs, and the ordinal-0 transition carrying the immediate event
and phase links. It updates high water, reconstructs touched history, runs
targeted foreign-key checks, and commits. Fixed prepared expiry is derived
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
and positive adapter budget. It preallocates the dispatch transition, event,
and claim identities and all intent/digest projections before persisting any
phase row; inserts the `tool.invocation_transitioned` event, then dispatch
authorization and admission (their deferred transition links), then the
dispatching transition (its event/auth/admission FKs are now valid), then the
one 660-second `DispatchClaim` (its dispatch-transition FK is now valid), and
finally the invocation projection and high-water mark. It reconstructs and
commits before the adapter call, which occurs only after the transaction closes.

Terminal persistence and claim-expiry recovery use the one trusted-time
algorithm frozen above. In one `BEGIN IMMEDIATE`, Broker first resolves an
existing outcome; a committed terminal row wins without another clock call. If
the row is still `dispatching`, it proves invocation/version/current transition,
claim ID/digest/nonce, and matching worker owner, calls the trusted clock once,
loads the high-water mark, and fails closed without mutation on an unavailable,
noncanonical, or beyond-skew source. With
`effective_now=max(source_now,high_water_before)`, a worker result commits only
when `effective_now < dispatch_claim_expires_at`; equality is fenced. A valid
result preallocates outcome/transition/event identities and computes the
complete outcome fields/digest first, including the preallocated terminal
transition ID. It then computes `transition.outcome_sha256` and the full
`transition_sha256` before inserting the `tool.invocation_transitioned` event,
the terminal transition (including the four time fields), and the outcome whose
terminal-transition FK is now valid, followed by release-transition linkage,
claim release, projection, and high-water mark atomically.
`completed_at`, `terminal_at`, and the terminal transition's `occurred_at` are
all repository-written copies of the same `claim_effective_at`; worker/adapter
timestamps are never accepted. The outcome, transition, and invocation
projection parity trigger rejects any mismatch.
When `effective_now >= dispatch_claim_expires_at`, recovery preallocates one
`dispatch_outcome_ambiguous` transition, `outcome_unknown`, and event, computes the complete
`outcome_unknown` digest and both transition digests first, then inserts the
`tool.invocation_transitioned` event, the recovery transition, and
`outcome_unknown` in that order before releasing the claim and updating the
projection/high-water mark. Recovery writes the same `claim_effective_at` into
`completed_at` and `terminal_at`; it never replays or calls an adapter.
The bounded failure results are `terminal_time_unavailable` and
`recovery_deferred`; neither changes durable state.

After any ambiguous terminal transaction result, Broker closes/reopens and
performs one bounded read-first reconciliation. A valid terminal history wins;
a still-dispatching row is terminalized only by its still-valid matching claim,
or is owned by expiry recovery after the same clock/CAS check. No path calls the
adapter twice, creates a second claim for one invocation, or turns
`outcome_unknown` into a retry. Raw arguments/results/provider evidence never
enter SQLite or logs.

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

Every immediate composite event FK uses one order: preallocate IDs and digests,
insert the reserved Harness event, then insert its source fact, then advance
the high-water/projection and commit. The evidence conflict/replay denial pair
is the explicit deferred-parent exception: insert its evidence event and
observation first, then the denial event and `authority_block_audits` parent;
the listed `AFTER INSERT` parity guard must pass before commit. Containment
requests use event then request; attempts remain subordinate eventless facts.

Initialization and every reopen verify:

- exact migration checksum and complete table/index/trigger/autoindex/foreign-
  key inventory, including exact canonical SQL identity;
- all canonical JSON, count, digest, timestamp, UUID, vocabulary, field-matrix,
  and raw-column exclusions;
- lease-family binding uniqueness, consecutive versions/head ordinals,
  version/action classifier, expected/result CAS parity, old-version
  non-reactivation, selected/effective tuple semantics, and current head parity;
- receipt/transition/lifecycle-event digest DAG, evidence idempotency and observation
  chains, HMAC rotation neutrality, and absence of observation-only or denial-
  only conflict/replay pairs;
- high-water reconstruction and every consuming fact's before/effective/after
  edge;
- denial aggregation, delta counts, unique/rate/window/global/byte/retention
  quotas, saturation uniqueness, monotonic global sequence, per-key digest
  chains, and typed-field guards;
- prepare/dispatch authorization and admission phase, transition-intent,
  invocation/task/version/binding/lease/head/time parity and non-transferability;
- Tool state/transition/outcome/event parity, contiguous ordinals, exact digest
  chains, one outcome per terminal row, and none for nonterminal rows;
- claim half-open ownership, duration, one-claim rule, release/transition parity,
  late-worker fencing, and no operational `dispatch_lease` identifier;
- offline-fake rows/outcomes contain only the activated binding, `none` or
  `normalized_result`, and null transport/session correlation; and
- containment trigger/binding/required-grant/claim evidence, request sequence/
  digest parity, at-most-once key, state matrix, and zero E1 backend attempts.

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
tests/test_authority_service.py
tests/test_containment.py
tests/test_events.py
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
   removal of every historical operational `dispatch_lease` identifier; the
   authority-owned `TaskCapabilityLease` vocabulary remains normative.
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
predecessor_plan_candidate: e5153e5bc0abe64595306634b90d1381efceafd9
predecessor_plan_parent: ca045b97202aea50acd60b33b0baa2f83195f047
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
next_action: exact-SHA third plan review; do not create migration 7 or runtime code before acceptance
```
