# Codex Plan: E0-R Execution Authority Rebaseline

Status: accepted E0-R authority rebaseline; documentation-only closeout candidate pending ChatGPT review

Change origin: `codex-bootstrap`

Required base: `5c347341fdbfd70d731de1e1c2598368f38a16d3`

Planning branch: `task/post-v3-authority-rebaseline`

Plan scope: `e0r-single-policy-authority-documentation-only`

User authorization: `e0r-documentation-only`

Plan review status: `accepted`

Accepted plan candidate: `0d1aa2b6239485ccc28ffaaba344ee0a2cd9879f`

Accepted plan SHA-256: `68cfeb7c7fef27c60a75df58d318503f976be0ff8b7a37496656a26f767aef6e`

Accepted plan Git blob: `b3478a9f4ee160ab09b66ec9fd99758d10a87147`

Plan review request: `plan-review-e0r-0d1aa2b62394-1`

Plan review findings: `P0=0; P1=0; P2=0`

Closeout review status: `pending-chatgpt-review`

Implementation present: `false`

Implementation review status: `not-started`

Merge status: `unmerged`

Permanent-ref operation authorization: `not-granted`

Live canary/deployment authorization: `not-granted`

Experiment eligible: `false`

Deployed: `false`

## Purpose and gate

The accepted post-V3 E0 plan correctly freezes the execution reliability core,
but its authority model treats fresh OAuth scopes, local tool policy, and a
second one-use mutation approval as operation-authorizing domains. The desired
runtime instead has one positive policy authority: Harness Gateway, acting on
explicit user authority through a durable task capability lease.

This E0-R plan is a documentation-only architecture amendment. It freezes that
authority boundary before schema 7 becomes an accepted migration. It adds no
runtime source, test, migration, dependency, MCP transport, network call,
listener, deployment, experiment, model, Agent loop, delegation, or Coding
Tools MCP modification.

E1 is paused. Its current local uncommitted worktree on
`task/post-v3-tool-broker` is a read-only salvage source, not an implementation
candidate and not an accepted schema. No E1 work resumes until this plan is
accepted, closed out, normalized to the permanent refs through a separately
authorized operation, and the user separately authorizes the replacement E1
authority-model implementation scope.

## Exact base and repository state

- ChatGPT Web accepted the prior E0 execution-plane plan and its documentation
  closeout is `5c347341fdbfd70d731de1e1c2598368f38a16d3`.
- The separately authorized operation
  `permanent-ref-post-v3-e0-normalize-5c34734-1` completed before this branch.
- Fresh remote queries verify `main`, `stable`, `bootstrap/codex`, and
  `task/post-v3-execution-plane-plan` at that exact SHA.
- `experiment/v1` remains frozen at
  `76ce55a65522a8adf75304de76404394ae784bca`.
- This branch was created in a separate clean worktree directly from the
  complete remote `bootstrap/codex` SHA. It does not share files with the dirty
  E1 worktree.

## Required reading

Before changing this plan or implementing a later authority slice, read:

1. `AGENTS.md`;
2. `docs/decisions/ADR-0001-frozen-architecture.md`;
3. `docs/decisions/ADR-0002-narrow-waist.md`;
4. `docs/decisions/ADR-0003-single-policy-authority.md` after acceptance;
5. `docs/architecture/ARCHITECTURE.md`;
6. `docs/exec-plans/active/post-v3-execution-plane.md` as the retained
   reliability plan and superseded authority baseline;
7. `research/PROJECT_STATE.md` and `research/DEVLOG.md`; and
8. the exact accepted runtime contracts, storage, migrations, and tests at the
   separately verified implementation base.

## Frozen responsibility model

```text
ChatGPT Web / Mobile
  sole reasoning, planning, intent, and tool-selection Agent
        |
        | requests an operation; never grants itself authority
        v
Harness Gateway
  sole positive runtime Policy Authority
        |
        | allowed operation + exact authorization evidence
        v
Coding Tools MCP
  execution and enforcement mechanism; may only narrow or reject
        |
        v
Operating system
  physical capability boundary
```

The stable questions are:

| Concept | Question | Positive authority? |
| --- | --- | --- |
| `IngressIdentity` / principal binding | Who is calling? | no |
| `TaskCapabilityLease` | What may this principal do for this task now? | yes, only through Harness |
| `ToolBinding` | What capabilities does this operation inherently require? | no |
| `TaskAuthorizationDecision` | Does the current lease cover the exact operation? | yes, produced only by Harness |
| Coding Tools policy/sandbox | Can the authorized action be confined and executed? | no; may only narrow |
| OS privileges | What is physically possible? | no; may only narrow |

OAuth scopes, task-ID claims, catalog annotations, local adapter policy,
caller assertions, model text, tool results, ChatGPT write-confirmation UI,
Coding Tools permission mode, and backend errors never mint or expand a lease.

## Narrow-waist authority concepts

The replacement authority design must add only the concepts required by its
accepted slice:

- `TaskCapability`: one finite capability identifier from the accepted runtime
  vocabulary;
- `TaskCapabilityLease`: one immutable canonical grant/version, identified by
  a stable family ID and a unique version ID;
- `TaskAuthorizationDecision`: one Harness-produced, non-transferable allow
  decision for an exact invocation transition;
- `ToolAuthorizationBlock`: one bounded non-executing authority block;
- `ToolAdmissionBlock`: one separate finite non-authority admission block;
- `DispatchClaim`: bounded at-most-once worker ownership for one already
  authorized dispatch, never authority; and
- a private trusted grant/authority provider Protocol selected by the activating
  plan, never a caller-constructed authority object.

No generic `dict[str, Any]`, OAuth token, raw credential, transport type,
SQLite row, or Coding Tools SDK object crosses the narrow waist.

### Capability vocabulary

The first activating implementation plan must freeze a closed vocabulary and
exact wrapper mapping before code or migration. Its minimum conceptual domains
are:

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

Authority is not a flat capability set. It is one sorted, unique, bounded tuple
of grants, and every grant is exactly:

```text
(capability, resource_kind, resource_identity_digest)
```

The first release uses only resource identities that both Harness and Coding
Tools can enforce as a complete boundary:

| Capability domain | First-release resource identity |
| --- | --- |
| `harness.task.*` | the exact operation task |
| `coding.workspace.*` and `coding.git.*` | the whole normalized workspace root |
| any enabled `coding.process.*` or workload-network operation | the exact execution target plus the whole normalized workspace root |

A wrapper may require multiple grants for one capability when more than one
coarse identity must be bound. There is no first-release path-, command-,
destination-, process-, or session-specific grant. The required tuple is
derived only from the trusted `ToolBinding` and validated arguments; a caller,
model, grant provider, catalog, or adapter cannot declare its own requirement
or resource identity. Canonicalization sorts by the three UTF-8 fields,
rejects duplicates and unknown kinds, enforces item/byte bounds before hashing,
and uses exact tuple-subset comparison; no wildcard, prefix, implication, or
implicit union exists.

These names and resource bindings do not activate a wrapper by themselves. A
wrapper is available only when its complete required tuple is reviewed and the
backend enforcement contract independently proves that every possible effect
can be confined to the same or a narrower envelope. `exec_command` and all
sessions remain disabled unless that complete proof exists. Harness must not
parse shell text and pretend to enforce finer capabilities.

Host-level capabilities such as package installation, service management,
firewall, SSH, kernel, or root access are absent from the first release
vocabulary. They require a separate accepted plan, implementation review, and
explicit governance authorization.

## TaskCapabilityLease semantics

### Exact binding

Every lease version binds at least:

```text
lease_schema_version
lease_family_id
lease_version_id
lease_version
project_id
operation_task_id
stable_principal_binding_id
principal_binding_hmac_key_id
principal_binding_hmac_sha256
execution_target_id
workspace_root_sha256
grants_json
grants_sha256
grants_count
issued_at
not_before
expires_at
grant_receipt_schema_version
grant_receipt_id
previous_lease_sha256
lease_sha256
```

`lease_family_id` is stable for one exact
project/task/principal/target/workspace authority chain.
`lease_version_id` is globally unique and immutable, and `lease_version` is
strictly monotonic within the family. `stable_principal_binding_id` is the
authority lookup identity; it is not caller-selected and is independent of the
generation of the ingress principal-HMAC key. The key ID/HMAC fields preserve
the exact authenticated observation used for issue and audit, but rotating
that key cannot create another family or current selector.

The exact schema, byte/count bounds, and event linkage are frozen by the
activating implementation plan. `grants_json` is compact canonical JSON for the
sorted, unique grant tuple above. Raw grant evidence, messages, tokens,
credentials, paths, resource plaintext, or secrets are not persisted in the
lease.

`grant_receipt_id` is a preallocated unique linkage identity; the receipt digest
is deliberately not an input to `lease_sha256`, because the completed receipt
binds the new lease digest. `lease_sha256` covers every other immutable semantic
field except itself and storage-generated sequence/audit-link values. It never
covers mutable lifecycle state, a current-head pointer, expiry materialization,
replay state, or a worker claim. Key material remains external; persisted HMAC
key IDs select retained verify-only keys exactly as long as durable history
requires them.

### One deterministic effective version

Lifecycle/effectiveness comes from append-only authority transitions plus one
current-head projection per `lease_family_id`; it is not persisted as mutable
state in an immutable lease. The projection identifies the selected immutable
version, head transition ID/digest, monotonic head ordinal, and one closed head
kind: `active`, `revoked`, or `expired_observed`. A never-issued family has
exactly zero projection rows. `empty` is the canonical expected-absence CAS
sentinel and is never persisted as a head kind. After successful `issue`, the
unique family key requires exactly one projection row. Replacement never
rewrites an older grant and never implicitly unions grants.

The complete legal successor matrix is:

| Action | Legal source | New immutable version? | Resulting selected version/head | Exact duplicate |
| --- | --- | --- | --- | --- |
| `issue` | nonpersisted `empty` expected-absence sentinel (zero projection rows) | yes, version 1 | new version / `active` | return the same result |
| `replace` | time-valid `active`, old/new grant-time envelopes are incomparable | yes, complete tuple | new version / `active` | return the same result |
| `grant` | time-valid `active`, strict tuple superset with no earlier expiry | yes | new version / `active` | return the same result |
| `restrict` | time-valid `active`, tuple subset and no later expiry with at least one strict dimension | yes | new version / `active` | return the same result |
| `renew` | time-valid `active`, same tuple and later expiry | yes | new version / `active` | return the same result |
| `reissue` | `revoked`, `expired_observed`, or time-expired `active` | yes, from fresh evidence | new version / `active` | return the same result |
| `revoke` | `active` | no | same version / `revoked` | return the same result |
| `observe_expiry` | time-expired `active` | no | same version / `expired_observed` | return the same result |

Every action that creates and selects a new `active` version (`issue`,
`replace`, `grant`, `restrict`, `renew`, or `reissue`) first passes one closed
domain check:

```text
new_grants is nonempty
issued_at == not_before == effective_authority_now
effective_authority_now < new_expires_at
new_expires_at <= effective_authority_now + MAX_TASK_CAPABILITY_LEASE_SECONDS
```

Harness derives both equal timestamps. An empty tuple, unequal supplied
timestamp, expiry at/before the effective time, or expiry beyond the bounded
maximum is rejected before action classification with no new version or head
change. `revoke` is a separately typed no-new-version action that accepts no
proposed new lease tuple or lease-validity window; an invalid active-version
proposal is never relabelled as revoke.

For a time-valid `active` source and a proposal inside that domain, action
classification compares only authority remaining from that same time, using
the old/new complete tuples and `expires_at`. It is the following total,
mutually-exclusive function over that prevalidated domain; the caller/provider
cannot select or relabel it:

```text
if old_grants == new_grants and old_expires_at == new_expires_at:
    reject semantic_noop
elif old_grants < new_grants and old_expires_at <= new_expires_at:
    grant
elif new_grants <= old_grants and new_expires_at <= old_expires_at
     and (new_grants != old_grants or new_expires_at != old_expires_at):
    restrict
elif new_grants == old_grants and old_expires_at < new_expires_at:
    renew
else:
    replace
```

Here `<` is proper tuple subset and `<=` is tuple subset. The ordering makes
`renew` disjoint because `grant` requires a proper tuple superset. `replace` is
only the remaining incomparable/mixed change. `issue` and terminal/time-expired
`reissue` are classified by their source head rather than this active-head
function, but their new version must pass the same nonempty/time-valid domain.
Typed `revoke` retains the selected historical version, writes no new version,
uses absent proposed/new-version fields, and results in empty effective grants;
an exact duplicate returns that same canonical receipt/result.

Every row supplies the expected `lease_family_id`, head ordinal, head
transition ID/digest, and selected lease-version ID/digest; `issue` supplies the
exact nonpersisted expected-empty sentinel. One transaction compare-and-swaps all of those
inputs and writes any new immutable version, either the immutable trusted
receipt or the canonical system-expiry observation, the append-only transition,
current-head advance, and audit linkage. For evidence-backed rows, exact
receipt/evidence identity lookup precedes current-head validation, so identical
evidence returns the already committed result even after its head change and
may append only the bounded observation fact defined below. Derived expiry-
observation identity is likewise idempotent. Same evidence identity with
different bytes,
an illegal source edge, stale/missing head, ambiguous stable binding, multiple
match, monotonic gap, or fork fails closed with no partial authority change.

Revocation is irreversible for the selected version, but the family is not a
permanent tombstone. `reissue` requires fresh trusted evidence and a new
monotonic version advancing from the exact revoked/expired head; it can never
select, reactivate, or mutate an older version. `superseded` is only the
internal relationship between an older version and a later current head, not
normal external result vocabulary.

Principal-HMAC rotation is not a head action. A domain-separated append-only
`PrincipalBindingObservation` may bind the stable identity, old/new provider
and key IDs/HMACs, trusted identity-provider equality evidence, effective
authority time, current head snapshot, and audit identities. It never changes
the stable selector, family, grant tuple, version, or head, and it cannot
transfer authority. It is serialized with the observed head transactionally
for an exact historical snapshot but performs no head CAS/advance.

Scheduled or backdated activation is unavailable in the first release. Harness
sets both `issued_at` and `not_before` for issue, replacement, grant,
restriction, renewal, and reissue to exactly `effective_authority_now`; any
unequal supplied value is rejected and no past/pending/scheduled authority is
stored. Every selected active version also has a nonempty complete tuple and
expires strictly after that time within the maximum lifetime. Expiry is always
authoritative from the half-open check:

```text
lease is time-valid iff not_before <= effective_authority_now < expires_at
```

Expiry equality is expired. `observe_expiry` uses the same expected-head CAS and
atomic transition/audit rules as every head-changing action. Absence of that
transition cannot keep a lease effective, and recovery cannot revive or extend
it. Task lifecycle is a separate admission gate; lease binding mismatch, a
revoked/expired head, untrusted time, or time expiry blocks new authorization.

Only the Harness authority service may issue, replace, grant, restrict, renew,
reissue, revoke, observe expiry, or select a lease/head after the applicable
trusted evidence/system checks. Agent text, a tool call, MCP challenge, OAuth
scope step-up, catalog refresh, adapter response, or backend permission request
cannot perform that transition.

### Trusted user authority-change receipts

Every evidence-backed issue, replace, grant, restrict, renew, reissue, or revoke
uses one durable, bounded, canonical, non-secret receipt, or one durable exact
reference to an externally retrievable signed receipt. `observe_expiry` instead
uses a canonical immutable system observation binding its expected head,
effective authority time, expired lease digest, transition, and audit; it cannot
carry user grants. A user receipt binds at least:

```text
receipt_schema_version
receipt_id
provider_id
provider_key_id
action
lease_family_id
expected_head_transition_sha256
project_id
operation_task_id
stable_principal_binding_id
execution_target_id
workspace_root_sha256
prior_selected_grants_json / prior_selected_grants_sha256 / prior_selected_grants_count
prior_effective_grants_json / prior_effective_grants_sha256 / prior_effective_grants_count
result_selected_grants_json / result_selected_grants_sha256 / result_selected_grants_count
result_effective_grants_json / result_effective_grants_sha256 / result_effective_grants_count
old_lease_sha256
new_lease_sha256
result_selected_lease_sha256
evidence_issued_at
evidence_expires_at
authority_time_high_water_before
effective_authority_at
authority_time_high_water_after
evidence_id_sha256
nonce_sha256
consumption_outcome
authority_transition_id
authority_audit_event_id
receipt_sha256
```

Every tuple is complete, not a delta. `prior_selected_grants` is always the
tuple in the immutable version selected by the expected head, even when time or
head kind makes it ineffective. `prior_effective_grants` is that tuple only
when the old head is currently effective, otherwise canonical empty.
`result_selected_grants` is the tuple in the version selected after the action;
`result_effective_grants` is canonical empty for revoked/expired results and
the selected tuple for an effective active result.

Initial issue uses absent old-lease/prior-selected-grants markers and empty
prior effective authority, then binds the new result-selected version. A late
revoke of a time-expired `active` head therefore
records its nonempty historical selected tuple, empty prior effective tuple,
the same result-selected tuple/lease, and empty result-effective tuple. An
action that creates no version uses an exact absent `new_lease_sha256`; every
action binds the exact `result_selected_lease_sha256`. `observe_expiry` binds
the same selected/effective before/after meanings in its immutable system
observation. The authority provider validates user evidence but cannot select,
classify, widen, merge, renew, or reactivate grants on its own.
Receipt/evidence signatures are domain-separated from ingress and
outbound Coding Tools credentials. A unique evidence-ID/nonce digest and the
expected-head CAS make duplicate authority changes idempotent.
`consumption_outcome` is the immutable finite value `accepted_once`; the
completed receipt and `receipt_sha256` never change. Receipt content or its
signed external reference must remain reconstructible after restart and
principal-HMAC/provider-key rotation. Missing retained verification material,
multiple verifying keys, a mismatched provider/action/binding, replay, or an
unretrievable external receipt fails closed.

Every later presentation of the evidence identity is represented, if the
bounded audit path accepts it, by a separate immutable
`AuthorityEvidenceObservation` with a closed kind
`idempotent_duplicate`, `conflicting_reuse`, or `replay_rejected`; exact
receipt/evidence/nonce/presented-bytes digests; effective authority time;
previous-observation linkage; and its own digest. The observation never updates
the receipt, lease version, lifecycle transition, authority audit, or current
head. Same identity/same bytes returns the original committed result; same
identity/different bytes or any rejected replay returns a finite conflict after
the separately typed denial audit below.

For `conflicting_reuse` and `replay_rejected`, the failed authority-change
transaction first rolls back completely. A second bounded transaction
preallocates observation and authority-block identities, computes the
observation digest without any denial dependency, then computes the full
denial, compact duplicate-delta, or first saturation-marker digest with the
observation digest as an input. It atomically persists both append-only facts
and the authority-time high-water advance. Only that committed pair permits the
finite conflict/replay response. Redaction/canonicalization failure, a quota
state that cannot admit the pair or one valid first saturation pair, high-water
failure, or either append failure rolls the whole pair back and returns generic
`authority_unavailable`. After a valid saturation marker, later presentations
append neither fact and return the same generic result. No accepted database
state contains an observation-only or denial-only half-result. An accepted
`idempotent_duplicate` observation needs no denial and remains independently
bounded; failure to append it does not alter or replay the original result.

The transaction preallocates the receipt, lease-version, authority-transition,
and authority-audit identities. It then computes the immutable lease digest
from `grant_receipt_id`, the receipt digest from the completed lease digest and
the preallocated transition/audit identities, the transition digest from both
lease and receipt digests, and finally the audit digest from the transition.
No digest includes a later digest that also includes it; cyclic digest graphs
are forbidden and readiness reconstructs this exact order.

### Trusted time

All authority timestamps use the repository's fixed-microsecond canonical UTC
form `YYYY-MM-DDTHH:MM:SS.ffffffZ`. The replacement-E1 contract and schema must
freeze positive numeric values for:

```text
MAX_TASK_CAPABILITY_LEASE_SECONDS
MAX_AUTHORITY_CLOCK_SKEW_SECONDS
```

before code or migration review; unbounded configuration is forbidden. Each
transaction captures exactly one canonical raw `source_now`, loads the exact
persisted `authority_time_high_water_before`, validates source availability and
bounded skew, and derives:

```text
effective_authority_now = max(source_now, authority_time_high_water_before)
authority_time_high_water_after = effective_authority_now
```

If `source_now + MAX_AUTHORITY_CLOCK_SKEW_SECONDS` precedes the persisted mark,
positive issue/replacement/grant/restrict/renew/reissue/revoke/expiry-observation
and new prepare/dispatch authorization fail closed. A backward source value
within skew is accepted only with the monotonic clamp above. Every lease
comparison, transition/decision timestamp, expiry calculation, and canonical
authorization digest uses `effective_authority_now`; raw source time and the
before/after marks are separately bound where audit/reconstruction requires
them. Evidence/source freshness skew never changes the effective authority
time, never extends the half-open interval, and never changes expiry equality.

The after mark is persisted atomically with every accepted authority-changing
transition, prepare/dispatch allow, authenticated denial audit, and evidence or
system observation that consumes authority time. No positive result is returned
unless its mark persists. Startup/reopen reconstructs the mark and rejects
rollback/corruption. A lease expired at equality remains expired after a
within-skew rollback, beyond-skew rollback, restart, or absent expiry event.

### Storage direction before schema 7 freezes

The accepted database remains schema 6. The local E1 draft of
`0007_tool_invocations.sql` was never committed, accepted as a repository
migration, deployed, or made immutable. It was exercised only in disposable
local test databases and independently audited with unresolved findings. The
replacement E1 must therefore redefine migration 7 directly rather than add a
migration 8 that repairs an unpublished authority model.

Replacement schema 7 must contain immutable lease-version history, one stable
family/current-head projection, append-only authority transitions and
receipt/audit/replay facts, trusted-time high-water evidence, bounded authority
block audit, and Tool invocation authorization references in addition to the
retained Tool invocation/transition/outcome core. The old E0 claim that schema
7 has exactly three Tool tables is superseded. Exact table names, columns,
indexes, triggers, foreign keys, quotas, and readiness SQL remain for the
separately accepted replacement-E1 implementation plan; E0-R creates none of
them.

Each persisted lease version is immutable. An authority change appends a new
complete version when applicable, links it by `previous_lease_sha256`, appends
its transition/evidence/audit, and advances the current head through
expected-head CAS. A prior version becomes non-effective through that
monotonic head; no historical row is rewritten. Revocation and optional expiry
observation are append-only transitions, not mutations of `lease_sha256`.

## Separate request, tool-binding, and authorization identities

The digests answer different questions and must never be collapsed again.

### `request_sha256`: what was requested?

The later E1 contract must retain the stable invocation/task/principal,
adapter/tool, tool-binding, argument digest/counts, deadline, and retry facts.
`policy_sha256` is replaced by a non-authorizing `tool_binding_sha256` or
equivalent reviewed integration-contract digest. The request identity includes
the operation's required-grant digest/count because that describes the exact
operation, but it excludes the caller's current lease, current-head state, and
authorization or admission result.

### `authorization_sha256`: why did Harness allow it?

An allow decision binds at least:

```text
authorization_domain
authorization_schema_version
authorization_phase
invocation_id
request_sha256
operation_task_id
operation_task_version
invocation_expected_state
invocation_expected_version
invocation_authorized_state
invocation_authorized_version
invocation_transition_id
authorized_transition_intent_sha256
stable_principal_binding_id
principal_binding_hmac_key_id
principal_binding_hmac_sha256
execution_target_id
workspace_root_sha256
capability_lease_family_id
capability_lease_version_id
capability_lease_version
capability_lease_sha256
current_head_ordinal
current_head_transition_sha256
tool_binding_sha256
required_grants_sha256
required_grants_count
effective_grants_sha256
effective_grants_count
source_now
authority_time_high_water_before
effective_authority_now
authority_time_high_water_after
decision
authorization_sha256
```

`authorization_domain` is a fixed domain-separation tag, and
`authorization_phase` is exactly `prepare` or `dispatch`. Prepare binds the
absent-to-prepared state/version transition; dispatch binds the exact
prepared-to-dispatching state/version transition. The transition ID is
preallocated and `authorized_transition_intent_sha256` covers the exact
request/state/version transition intent while excluding authorization,
admission, event-sequence, and final transition digests. Authorization binds
that intent; the final transition digest then binds the completed authorization
and admission evidence. Cyclic authorization/transition digests are forbidden.
`TaskAuthorizationDecision`
answers only lease-family binding, current-head/revocation evidence, trusted
time, and required-grant subset. Task lifecycle, kill switch,
catalog/integration and enforcement readiness, quota/concurrency,
deadline/cancellation, and positive adapter budget are separately typed
fail-closed admission decisions and use separate evidence.

The invocation stores separate prepare and dispatch authorization evidence.
The replacement schema-7 design therefore requires fields equivalent to:

```text
prepare_authorization_sha256
prepare_capability_lease_family_id
prepare_capability_lease_version_id
prepare_capability_lease_version
prepare_capability_lease_sha256
prepare_current_head_transition_sha256
dispatch_authorization_sha256
dispatch_capability_lease_family_id
dispatch_capability_lease_version_id
dispatch_capability_lease_version
dispatch_capability_lease_sha256
dispatch_current_head_transition_sha256
```

Dispatch fields are null until durable dispatch. A later valid lease version
may differ from the prepare version; both historical decisions remain exact and
independently verifiable. Harness computes and persists each decision with the
transition it authorizes. A caller, model, grant provider, catalog, adapter, or
Coding Tools response can never supply, transfer, replay, or alter one.

## Authorization algorithm

### Ingress, ownership, receipt, and disclosure precedence

Every invocation or receipt request uses this frozen order:

1. validate the bounded protocol envelope and exact HTTP `Host`/`Origin` when
   ingress exists;
2. validate current authentication, immediate revocation, issuer, audience,
   client/authorized-party, token time, and bounded principal projection;
3. prove stable principal/project/operation-task negative confinement and the
   exact target/workspace binding; authentication claims may reject here but
   cannot grant a tool;
4. perform the bounded existing-`invocation_id` lookup and prove invocation
   ownership under that same binding before revealing whether its request,
   receipt, lease, or required grants exist; and
5. only for a proven owner, return the read-first dispatching/terminal receipt
   or continue to the bounded contract/admission/authority path that may return
   exact missing grants.

Only minimal ID grammar needed for the bounded lookup precedes ownership; full
caller-owned contract validation follows without disclosing cross-bound state.
Unauthenticated, revoked, ambiguous, unproven, or cross-principal/project/task/
target/workspace callers receive the single public `operation_unavailable`
result. Lookup shape, bounds, and public response are the same whether the
foreign invocation exists or not. No lease-family, lifecycle, request-mismatch,
task-existence, or capability detail is returned on that path.

For a proven invocation owner, exact caller-owned request mismatch remains the
finite `idempotency_conflict`. A matching dispatching or terminal receipt is
returned without reevaluating the historical capability lease, current
catalog, or adapter and without replay. "Without reauthorization" means only
that the past lease decision is not reevaluated; current ingress identity,
revocation, audience/client, confinement, and receipt access control are never
bypassed.

### Before prepare

After the common prefix and new-ID determination, Harness validates the full
caller-owned contract, resolves the trusted tool binding and required grant
tuple, and evaluates operational admission separately from authority. Task
lifecycle/version, kill switch, integration/enforcement readiness,
quota/concurrency, deadline/cancellation, and positive adapter budget may only
return a finite `ToolAdmissionBlock`; they cannot become
`capability_required`, enlarge a lease, or suggest a user grant.

Only when the applicable admission gates pass does Harness resolve the one
stable lease-family head and require:

```text
required_grants subset-of immutable_current_lease.grants
```

`TaskAuthorizationDecision` checks only the exact lease-family binding,
immutable grant, current-head transition/revocation evidence, half-open trusted
time, and tuple subset. If authority is insufficient, no Tool invocation,
transition, outcome, `DispatchClaim`, or adapter call is created. A proven bound
principal may receive public `capability_required` with only the exact sorted
missing enforceable grant tuple, and only after the authority-block audit below
succeeds. If no current effective grant exists, that tuple is the operation's
complete required tuple; the public result does not disclose whether the
internal cause was absence, restriction, revocation, expiry, or replacement.

Externally disclosed authority vocabulary is closed to
`capability_required`, `authority_unavailable`, and the generic
`operation_unavailable` above. Internal audit reasons are a richer finite set,
including missing family/head, future activation rejection, expired, revoked,
binding mismatch, grant missing, receipt/evidence replay, ambiguous head/fork,
untrusted clock, and audit failure. `superseded` is an internal historical
relationship and never a normal external result. Task ineligibility, kill
switch, integration/enforcement unavailability, quota, deadline, cancellation,
and adapter budget are admission reasons, not authority reasons. Untrusted
exception text never enters either vocabulary.

### Existing invocation and prepare

An exact prepared invocation can be advanced only explicitly. Harness resolves
and verifies current authority again after all current ingress, ownership, and
admission gates. If the current grant is insufficient, the invocation stays
`prepared`; no rejection transition is written. After a trusted incremental
grant, the same invocation may dispatch only if its request, task version,
current tool binding/enforcement envelope, and fixed deadline/TTL still match.
Its prepared TTL is never renewed and may expire normally to `timed_out`.

### Dispatch transaction and after dispatch

The dispatch transaction captures one raw source time, derives the one monotonic
`effective_authority_now` above, rechecks the exact current immutable grant/head
and required-grant subset, and separately rechecks
task/version, target/workspace, kill switch, catalog/integration/enforcement
integrity, deadline/cancellation, invocation state/version, concurrency, and
positive adapter budget. It persists the exact dispatch authorization and
admission evidence, `prepared -> dispatching`, and one `DispatchClaim` in the
same transaction.

`DispatchClaim` replaces every ambiguous "worker lease" name. Its nonce,
expiry, owner identity, CAS, and recovery rules fence at-most-once worker
ownership only. It cannot grant any capability, substitute for prepare or
dispatch authorization, or authorize a different adapter call.

Because schema 7 was never accepted, replacement E1 renames the retained E0
operational identifiers directly; no authority-bearing compatibility alias is
created:

| Historical E0 reliability name | Replacement non-authority name |
| --- | --- |
| `dispatch_lease_nonce` | `dispatch_claim_nonce` (only its digest persists) |
| `lease_expires_at` | `dispatch_claim_expires_at` |
| `DISPATCH_LEASE_SECONDS` | `DISPATCH_CLAIM_SECONDS` |
| `MAX_DISPATCH_LEASE_SECONDS` | `MAX_DISPATCH_CLAIM_SECONDS` |
| `DISPATCH_LEASE_SAFETY_SECONDS` | `DISPATCH_CLAIM_SAFETY_SECONDS` |
| `dispatch_lease_expired` | `dispatch_claim_expired` |
| `SESSION_ROOT_LEASE_SECONDS` / `root_lease_expires_at` | `SESSION_ROOT_FENCE_SECONDS` / `session_root_fence_expires_at` |
| `SESSION_OWNER_LEASE_SECONDS` / owner-heartbeat lease | `SESSION_OWNER_CLAIM_SECONDS` / `SessionOwnerClaim` |

`SessionRootFence` is a fixed nonrenewable execution-lifetime bound;
`SessionOwnerClaim` is short-lived sticky-worker ownership. Neither grants
authority. Every replacement contract, field, reason, constant, readiness
check, event, test, and operation document uses these names; the historical
names remain only in the immutable accepted E0 plan.

After durable `dispatching`, any later lease-head change, authority-time expiry,
or task transition cannot erase execution history or prevent the claim-matched
worker from recording `succeeded`, `tool_error`,
`protocol_error`, or `outcome_unknown`. The committed authorization covers
exactly the already-claimed adapter call and its terminal persistence. It does
not cover another network call, child invocation, output read, input write,
heartbeat renewal, session extension, or process/session control; every such
operation needs current authority and fresh admission and is blocked exactly
when its required grants are no longer covered; full revocation blocks all new
task operations. Capability expiry does
not fence the matching terminal write; `DispatchClaim` expiry and recovery
rules do. Crash recovery never calls the adapter again and never asks current
authority to reinterpret a past dispatch.

A separate containment path may only narrow or stop physical execution. It is
a deterministic internal negative-safety action, never a caller-visible Tool,
grant, or authority fallback. Its closed triggers are: an accepted global/task
kill-switch transition; any accepted head-changing action whose
`result_effective_grants` no longer contain the exact `required_grants` of a
matching active operation; trusted-time expiry of that selected authority,
whether detected directly or materialized by `observe_expiry`;
`DispatchClaim`, `SessionOwnerClaim`, or `SessionRootFence` expiry/loss; and
restart recovery of the matching orphaned execution. The result predicate
therefore covers grant-removing `replace`, `restrict`, `revoke`, and an
insufficient `reissue`. A restoring reissue does not trigger new containment
from grant shortage, but cannot cancel an already committed containment request
or revive the prior operation authorization. No other caller, model, adapter
response, or free-form reason may trigger it.

One immutable `ContainmentRequest` binds the trigger; project, task, stable
principal, target, and workspace; exact dispatch/session and required-grant
digests; result-head/time evidence; current claim/owner/fence evidence;
idempotency identity; and effective authority time.
It accepts no caller-supplied raw upstream session/process identifier. Only the
matching live sticky owner may use its already held bounded backend handle.
The at-most-once stop claim and append-only audit end as `confirmed_stopped`,
`already_terminal`, or `outcome_unknown`; uncertain execution is never retried
or guessed. A concurrently completed terminal result wins only through the
same finite CAS/audit matrix, and stale/cross-bound containment cannot affect it.

Current authority loss blocks every new operation it no longer covers, and full
revocation blocks all new task operations, while deterministic containment and
the matching claim-owned terminal persistence remain narrowing/history actions
only. Sessions stay disabled unless Coding Tools independently enforces
this boundary, a fixed nonrenewable maximum lifetime, deterministic fencing,
and current authority for every ordinary output/control operation. Any future
external operator containment surface requires a separate accepted design.

### Digest-only authority-block audit

Authority-denial audit has two separately typed `record_kind` paths; neither
creates Tool invocation history or grants authority.

For `tool_authorization_denial`, the frozen precedence remains successful
current authentication/revocation, negative confinement, invocation ownership
or new-ID determination, full contract validation, and trusted tool-binding
resolution before audit or missing-grant disclosure.

For `authority_change_denial`, Harness first validates the bounded authority-
channel envelope, current authentication/revocation, trusted provider/key,
stable principal/project/task/target/workspace confinement, and canonical
action/receipt/evidence envelope. The failed issue/grant/replace/restrict/renew/
reissue/revoke transaction rolls back with zero partial lease, receipt,
transition, evidence-observation, audit, or head write. For conflicting reuse
or rejected replay, the second bounded transaction atomically appends the
`AuthorityEvidenceObservation` plus its linked denial/delta/first-saturation
fact in the digest order frozen above. All other proven failures use a denial-
only bounded transaction. Unauthenticated or unproven bindings create no task-
bound record.

Every record contains only canonical digests/counts and finite values. Shared
fields are:

```text
authority_block_schema_version
authority_block_id
aggregation_window_start
aggregation_key_sha256
record_kind
internal_reason
stable_principal_binding_sha256
project_sha256 / operation_task_sha256
execution_target_sha256 / workspace_root_sha256
effective_authority_at
previous_authority_block_audit_sha256
authority_block_audit_sha256
```

The typed payload for `tool_authorization_denial` contains:

```text
invocation_id_sha256 / request_sha256 / tool_binding_sha256
required_grants_sha256 / required_grants_count
missing_grants_sha256 / missing_grants_count
```

The typed payload for `authority_change_denial` contains:

```text
authority_action
provider_id_sha256 / provider_key_id_sha256
expected_head_transition_sha256
receipt_id_sha256 / presented_receipt_sha256
evidence_id_sha256 / nonce_sha256
authority_evidence_observation_sha256
```

`authority_evidence_observation_sha256` is present only for the atomically
paired `conflicting_reuse`/`replay_rejected` denial, delta, or first saturation
marker and is the canonical absent marker for every other denial reason. The
observation never contains the later authority-block digest.

It stores no raw argument, path, resource identity, principal, credential,
grant evidence, exception text, or externally unnecessary lifecycle detail.
The replacement-E1 plan must freeze positive numeric window, per-record-kind
and per-principal/task rate, unique-key, duplicate-delta, global-row, byte, and
retention quotas before code or migration review. Typed storage/check guards
must reject fields from the wrong record kind.

Duplicate blocks share one digest aggregation key per fixed UTC window. The
first occurrence appends a full digest-only record; bounded duplicates append
compact count-delta records; saturation appends one immutable quota marker and
then returns the generic `authority_unavailable` without exact missing grants.
Nothing updates or deletes prior audit rows. Reopen/readiness reconstructs the
per-window keys, cumulative deltas, saturation markers, quotas, and digest
chain solely from append-only rows and rejects gaps, duplicate markers,
overflows, noncanonical time, or digest mismatch.

Pre-authentication, revoked-identity, provider-unproven, and cross-binding
failures create no task-bound authority record. Redaction/canonicalization
failure, unavailable audit storage, quota failure without a valid saturation
marker, or any failed audit append remains non-executing and collapses the
external response to `authority_unavailable`; exact missing Tool grants are
disclosed only after a successful Tool-denial record or valid bounded
aggregation marker. Authority-change denials never disclose broader lease or
provider history than the proven caller needs.

## Progress Before Escalation

ChatGPT Web / Mobile, the sole primary Agent, sequences useful work covered by
the current lease before submitting an operation that needs more authority.
Harness evaluates only the one submitted operation and returns its exact
minimal missing enforceable grant tuple. It never decides what other work is
useful; plans, selects, batches, queues, reorders, retries, invokes, or continues
alternative work; or initiates a grant.

"Minimum" is relative to that concrete operation and the first release's
enforceable coarse task/target/whole-root identities. Harness does not claim
path-, command-, destination-, process-, or session-level minimum authority
that Coding Tools cannot enforce, and it never requests broad root or host
administration as a substitute. A trusted user grant channel may issue a new
complete version. The original task and still-live prepared invocation may then
continue only through a fresh submitted request and current checks. A denied
grant, no response, or expiry leaves the operation unexecuted.

## Future task creation authority

Task creation has no implicit bootstrap from OAuth project scope, task claims,
caller intent, or another task's lease. A future E4 create surface must use one
separately typed, one-use `ProjectTaskCreateGrant`, issued and evaluated by the
same sole Harness authority. The grant and atomic receipt bind the exact
principal/project/target/workspace, trusted evidence, validity, replay identity,
and a domain-separated `create_request_sha256` over:

```text
create_request_schema_version
create_invocation_id
principal/project/execution_target/workspace mapping digests
title/objective canonical arguments_sha256 and byte/item counts
optional_parent_task_id and optional_parent_expected_version
every other semantic create field
```

Same invocation ID and same canonical bytes is read-first idempotent; the same
ID with different bytes is `idempotency_conflict`. Project-level receipt access
uses current envelope/authentication/revocation, exact principal/project/target/
workspace confinement, and ownership before revealing receipt or created-task
existence. Consumption atomically rechecks grant expiry/revocation, consumes the
one-use grant, creates the task/events, and writes the receipt. Response loss or
restart returns that receipt without a second create. The new task, optional
child, and every descendant receive no capability lease. This grant is future
E4, not E1; task creation remains unavailable until its separate accepted
contract, migration, replay/revocation, receipt, and recovery gates exist.

## Authentication is not authority

E3 may retain opaque-token validation, fixed issuer/audience/client checks,
fresh introspection, revocation detection, Host/Origin bounds, and stable
principal/project/task confinement. These gates may reject or narrow an
operation. Every receipt or blocker route retains the exact common ingress and
non-disclosure precedence above. Token scopes and task-ID claims do not
positively authorize a tool.

Protected-resource metadata and descriptor `securitySchemes` describe the
authentication needed to reach Harness. They must not advertise wrapper
capabilities as if an OAuth scope were the task lease. Any future login or
capability-acquisition UX requires its own accepted protocol design; an MCP
challenge cannot silently issue or enlarge authority.

ChatGPT write confirmation may remain a non-authorizing defense-in-depth signal.
If high-risk capability issuance requires fresh human confirmation, a reviewed
grant provider validates it and Harness issues the resulting lease version.
There is no second per-invocation approval authority.

## Coding Tools is enforcement, not policy authority

The following accepted rules remain:

- exact fixed Gateway-to-Coding-Tools MCP VPS control-plane endpoint and
  independent outbound credential;
- no caller URL, proxy, redirect, header, backend, bearer, cwd, environment,
  sandbox override, or raw session-ID override;
- reviewed wrapper allowlist and exact parameter projection;
- no generic proxy, automatic retry/replay, result-driven continuation, or
  exposed `request_permissions`;
- path/root/session confinement, result bounds, secret redaction, and adapter
  work outside SQLite; and
- backend refusal may only narrow execution.

The fixed Gateway-to-Coding-Tools connection is service control-plane egress,
not task workload-network authority. `coding.network.outbound` means network
effects caused by the submitted workload; it does not authorize or describe
the Gateway's configured adapter connection.

Catalog and local adapter policy become an integration integrity contract. They
bind exact tool identity, effect, input/output shape, compatibility, and required
grant tuple, but never grant it. Upstream annotations remain inert.

Each wrapper requires a complete, reviewed backend enforcement envelope that
over-approximates every possible effect and proves the backend independently
confines it to the bound task/target/root. `exec_command` and sessions stay
disabled if any host read/write, root or privilege use, package/service/system
control, secret or environment access, background lifetime, cross-root effect,
or workload destination can escape that envelope. A declaration of
`coding.process.exec`, even with workspace-write/network grants, is not proof
and cannot smuggle host/root/service/secret/environment/background effects.
Any broader-than-binding behavior, catalog drift, adapter projection drift, or
backend enforcement drift fails closed before dispatch. E0-R does not authorize
modifying, restarting, redeploying, or reconfiguring Coding Tools MCP.

## Supersession of the accepted E0 authority clauses

`docs/exec-plans/active/post-v3-execution-plane.md` remains the historical
accepted reliability plan. After E0-R acceptance, this document supersedes only
the following authority meanings:

| Old E0 area | Retained | Superseded |
| --- | --- | --- |
| principal binding and HMAC | stable identity, key separation, no raw token persistence | provider possession or OAuth claims as operation authority |
| `policy_sha256` and `required_scopes*` | reviewed tool/integration identity and exact required-operation facts | local policy or OAuth scope as positive authority |
| fresh token introspection | authentication, revocation, identity and negative confinement | per-invocation scope-superset authorization |
| E4 one-use approval | optional trusted user evidence and non-authorizing UX confirmation | second per-invocation policy authority, registrar consumption as universal mutation gate |
| `capability_missing` / `approval_*` terminal failures | finite bounded error discipline | authority shortage as terminal invocation failure |
| local write receipts | read-first idempotency and atomic task/event/result receipt | persisted OAuth/task-scope arrays as the authorization boundary |
| mutation/session schema | fences, reconciliation, non-authorizing `DispatchClaim` ownership, unknown history | approval issue/use authority and policy/scope binding |
| dispatch/session operational `lease` names | at-most-once worker ownership and fixed lifetime fencing | any name or reason that can be confused with `TaskCapabilityLease`; replacement names are `DispatchClaim`, `SessionOwnerClaim`, and `SessionRootFence` |
| blanket automatic-session-kill prohibition | no raw handle persistence, guessing, reuse, replay, or cross-owner use | only the blanket prohibition; the exact-bound closed-trigger internal containment path may make one fenced stop attempt with the matching live owner's handle |
| E3 descriptors/challenges | authentication metadata and first-link behavior | wrapper OAuth scopes as TaskCapabilityLease |
| catalog policy | exact integration compatibility and drift detection | capability grant source |
| dynamic escalation non-goal | no model/tool-driven or automatic escalation | prohibition on user-controlled minimum incremental lease grants |

Every unchanged execution reliability, transport, security, canary, rollback,
review, and governance clause remains in force unless a later accepted plan
explicitly supersedes it.

## E1 salvage and replacement sequence

The uncommitted E1 work is classified as follows:

### KEEP

- finite invocation state/reason/proof/outcome matrices;
- read-first idempotency and at-most-once dispatch;
- append-only transition/outcome/event audit and canonical digests;
- adapter-outside-transaction boundary;
- result canonicalization and raw argument/result non-persistence;
- `DispatchClaim` nonce fencing, uncertain-commit reopen/read, and zero-replay
  restart recovery;
- deterministic offline fake and transport-free Protocol seams.

### ADAPT

- principal and tool binding semantics;
- `ToolInvocationRequest`, request digest, and invocation authority columns;
- Broker prepare/dispatch authorization checks;
- schema-7 readiness, audit payload, trusted-time handling, and authority
  reconstruction;
- all tests that currently treat OAuth scopes or adapter policy as authority.

### REMOVE

- fresh OAuth scope/task-ID superset as positive execution authority;
- per-mutation one-use approval as a second authority;
- `approval_*` as universal Tool failure codes;
- local/catalog policy as permission grant;
- terminal rejection solely because a live prepared invocation lacks current
  authority.

### ADD

- immutable `TaskCapabilityLease` grant versions, stable families,
  append-only transitions, expected-head CAS, and one current-head projection;
- bounded capability/resource grant tuples and separate
  request/tool-binding/authorization/admission digests;
- trusted grant/restrict/revoke receipts, canonical UTC/high-water evidence,
  prepare/dispatch authorization evidence, and digest-only authority-block
  audit;
- `DispatchClaim` ownership separated from authority;
- capability-required non-executing blocks and continuation after an explicit
  incremental grant; and
- negative proofs that OAuth, model text, catalog data, adapter output, and
  Coding Tools permission responses cannot grant authority.

After E0-R is accepted and normalized, create a new clean branch
`task/post-v3-tool-broker-authority` from the freshly verified permanent-ref
SHA. The old dirty branch remains a read-only local salvage source. Port KEEP,
rewrite ADAPT, omit REMOVE, and implement ADD. Do not continue by mutating the
old dirty tree.

## Known E1 audit findings retained as future candidate gates

Authority refactoring precedes remediation, but the authority-neutral findings
remain mandatory:

1. require injected, resolved, and persisted adapter identities to match before
   claim;
2. use uncertain-terminal close/reopen/read for both normalized and ambiguous
   outcomes;
3. permit positive schema `DispatchClaim` durations through 1,260 seconds while
   E1-E3 runtime claims exactly 660 seconds;
4. use the half-open `DispatchClaim` boundary `now < expires_at`;
5. validate provider types before field access and map failures finitely;
6. enforce offline-fake outcome restrictions in insert guards and readiness;
7. complete the crash, corruption, duplicate-state, task-race, quota, raw-log,
   and authority lifecycle verification matrix; and
8. replace every unaccepted dispatch/session operational `lease` identifier,
   reason, constant, event, and test with the exact `DispatchClaim`,
   `SessionOwnerClaim`, or `SessionRootFence` mapping above.

## Mandatory replacement-E1 authority verification matrix

The replacement E1 is not reviewable until deterministic offline tests cover
all of the following at contract, storage, Broker, close/reopen/readiness, and
corruption-injection layers where applicable:

1. **Grant canonicalization and subset.** Prove exact sorted/unique canonical
   bytes, duplicate/unknown/resource-kind rejection, item/byte/count bounds,
   no wildcard/prefix/implication, complete replacement rather than union,
   exact-task/target/whole-root coarse identities, multiple required resources,
   and cross-root/path/destination/process/session attempts that cannot be
   represented or enforced remaining unavailable.
2. **Lifecycle and trusted time.** Exercise every legal successor in the finite
   matrix and reject every other edge. Cover zero projection rows plus the
   nonpersisted expected-empty issue sentinel; immediate
   replace/grant/restrict/renew; revoke; expiry observation; reissue from
   revoked, `expired_observed`, and time-expired active heads; old-version
   non-reactivation; Harness-derived `not_before` equality and rejection of
   every earlier/later supplied value; exact expiry equality; expiry without a
   materialized event; maximum lifetime/skew; noncanonical or unavailable
   source time; and one raw source capture per transaction. For every version-
   creating action, reject an empty tuple, unequal `issued_at` or `not_before`,
   expiry before/at effective time, and expiry beyond the maximum; prove typed
   revoke has no new tuple/window/version and cannot be reached by relabeling.
   Prove `effective_authority_now` clamps an
   accepted within-skew rollback to the prior high-water mark, including a
   rollback across exact expiry equality, while beyond-skew rollback fails
   closed. Reopen/restart reconstructs the before/after marks and never extends
   authority.
   Exhaust empty/nonempty tuple subset/equality/superset/incomparable x expiry
   before/at/after effective time and before/equal/after old expiry x earlier/
   equal/later proposed-`issued_at` and `not_before` cross-product. Prove every
   accepted in-domain active-head proposal maps to exactly one grant/restrict/
   renew/replace action, every out-of-domain proposal or semantic no-op is
   rejected, and no proposal can be relabeled.
3. **CAS, idempotency, and forks.** Race concurrent issue, replace, grant,
   restrict, renew, reissue, revoke, and observed-expiry actions against one
   exact expected family/head ordinal/transition/version; accept only one
   winner. Race observed expiry and reissue against every legal user action.
   Race revoke against expiry equality, post-expiry `active`, and
   `observe_expiry`; reconstruct both the winning head and losing denial with no
   partial state.
   Replay identical evidence idempotently; reject same evidence ID/nonce with
   different bytes; and fail closed on illegal source kind, stale/missing head,
   monotonic gaps, duplicate current projections, double-current/fork history,
   ambiguous binding, partial transaction, and head/transition/version digest
   mismatch.
4. **Principal-HMAC and provider-key rotation.** Prove key rotation keeps one
   stable lease family and that `PrincipalBindingObservation` never advances or
   selects a head. An old retained verify-only HMAC key reconstructs history but
   cannot fork current authority; a missing key fails closed. Reject wrong-
   principal, cross-provider, replayed, reordered old/new, multi-match, and
   ambiguous observations; race concurrent observations and observation versus
   revoke/reissue. Cover provider-key rotation, missing retained verification
   material, wrong-key verification, and multiple matching receipt keys.
5. **Trusted authority receipts.** Reconstruct exact provider/key/schema/action,
   all bindings, prior-selected/prior-effective/result-selected/result-effective
   complete grant tuples and hashes, old/new/result-selected lease hashes,
   evidence/validity times, exact high-water-before/effective-time/high-water-
   after values, evidence ID/nonce digest, immutable
   `accepted_once` consumption outcome, transition, and audit linkage after
   restart. Reconstruct every separately digested idempotent-duplicate,
   conflicting-reuse, and replay-rejected observation and prove mutation guards
   reject any change to the receipt, lease, lifecycle transition, audit, or
   head. Reject receipt substitution, action/binding/grant/hash mismatch,
   expired evidence, one-use replay, externally referenced receipt
   unavailability/signature failure, and every crash boundary that could leave
   receipt, observation, transition, audit, or head partial. For conflict and
   replay, cover observation-first/denial-second digest reconstruction, atomic
   full-record/delta/first-saturation pairs, later saturated no-write behavior,
   both append failures, redaction/canonicalization/quota/high-water failures,
   and close/reopen proof that no observation-only or denial-only state exists.
   Cover revoke before expiry, at exact expiry, and after expiry while the head
   is still `active`: selected history remains exact, effective tuples are
   canonical empty when appropriate, and expiry-observation race winners and
   losers reconstruct identically after reopen.
6. **Authorization evidence non-transferability.** Fully reconstruct prepare
    and dispatch domain-separated digests, including raw source time and exact
    high-water-before/effective-time/high-water-after values, plus the acyclic
    preallocated-ID -> transition-intent -> authorization -> final-transition
    order. Reject
    invocation swap, argument/
   `request_sha256` substitution, task-version swap, invocation-state/version/
   transition swap, lease/head/grant swap, tool-binding swap, authorization
   replay across another invocation, prepare-to-dispatch or dispatch-to-prepare
    cross-phase replay, and caller/model/provider/adapter-supplied decisions.
7. **Authority versus admission.** Prove `TaskAuthorizationDecision` changes
   only for binding/head/revocation/time/grant-subset facts. Task lifecycle,
   kill switch, integration/enforcement readiness, quota/concurrency,
   deadline/cancellation, and adapter budget return only finite admission
   blocks, never `capability_required`, never alter grants, and persist their
   own exact transition evidence when a transition occurs.
8. **Ingress, receipts, and probing.** Exercise exact Host/Origin -> current
   authentication/revocation/audience/client -> stable
   principal/project/task/target/workspace confinement -> invocation ownership
   -> receipt/disclosure order. Prove matching receipts survive lease
   restriction/revocation/expiry and catalog unavailability without replay,
   while unauthenticated, revoked, cross-principal/project/task/target/root,
   unknown-ID, and foreign-ID probes receive the same bounded non-disclosing
   result and create no task-bound pre-auth audit. Proven-owner request mismatch
   alone may return `idempotency_conflict`.
9. **Authority-denial audit.** Cover exact public/internal vocabulary separation
   and both typed record kinds. Tool denials disclose exact missing grants only
   to a proven bound principal. Authority-change denials cover every failed
   issue/grant/replace/restrict/renew/reissue/revoke action, provider/key/action
   mismatch, stale head, evidence conflict/replay, and flooding without any
   Tool prerequisite. Prove zero partial authority state before the separate
   denial transaction; atomic observation-plus-denial/delta/first-saturation
   pairs for conflict/replay with no half-result; per-kind digest-only raw-
   storage/log scans; typed-field guards;
   duplicate aggregation/count deltas; per-window rate/unique/global quotas;
   one saturation marker; redaction/canonicalization/write failure; generic
   failure behavior; chain corruption; close/reopen reconstruction; and zero
   invocation/transition/outcome/adapter calls for every Tool block.
10. **DispatchClaim non-authority and recovery.** Prove that a claim, nonce,
    owner, expiry, catalog assertion, OAuth scope, adapter output, backend
    permission response, or OS privilege cannot authorize prepare, dispatch,
    new I/O, or another invocation. Cover concurrent claim CAS, forged/replayed/
    expired claim rejection, half-open equality, late-worker fencing,
    claim-matched terminal persistence after capability expiry, restart with
    zero adapter calls, full claim/dispatch digest reconstruction, and exact
    rejection of every historical `dispatch_lease*`/session-lease identifier in
    replacement contracts, schema, reasons, constants, events, and readiness.
11. **Backend enforcement envelope.** Distinguish the fixed Gateway adapter
    control-plane connection from task workload networking. Reject wrapper
    activation and dispatch when catalog/adapter/backend behavior is broader
    than the trusted binding or drifts after prepare, including cross-root,
    host read/write, root/privilege, service/package/system, secret/environment,
    background-process, arbitrary-destination, or session effects. Prove
    `exec_command` and sessions stay disabled until every possible effect is
    independently confined; capability declarations alone never activate them.
12. **Authority-loss boundaries and containment.** Revoke before dispatch, after
    prepare, after claim but before adapter entry, during the already-claimed
    call, before terminal persistence, and at every session/output/control
    boundary. Pre-claim revocation blocks the call; post-claim revocation allows
    only that exact already-authorized call and claim-matched terminal audit;
    it blocks all new calls and controls. Also cover active-call and active-
    session authority loss through incomparable `replace`, subset-with-later-
    expiry `replace`, `restrict`, ordinary time expiry without an observation,
    `observe_expiry`, and insufficient versus restoring terminal reissue. A
    restoring reissue never cancels a prior containment request. Exercise every
    closed internal containment trigger, exact binding/idempotency/audit, at-most-once stop
    claim, terminal-versus-containment CAS, confirmed/already-terminal/unknown
    outcomes, and restart. Reject unauthenticated/external, cross-principal/
    task/root/target/session, caller-supplied handle, replayed, stale-owner, and
    concurrent attempts. Prove containment can only narrow/stop, sessions use
    `SessionOwnerClaim` plus fixed nonrenewable `SessionRootFence`, and
    unenforceable containment leaves sessions disabled.
13. **Future bootstrap exclusion.** Prove E1 cannot create a task or accept
    `ProjectTaskCreateGrant`, OAuth project scope, caller intent, or descendant
    authority as bootstrap. Future E4 must prove domain-separated
    `create_request_sha256` reconstruction across every semantic field; same-ID/
    same-bytes idempotency and same-ID/different-bytes conflict; project-level
    receipt authentication/confinement/ownership precedence; expiry/revocation
    at atomic consumption; response-loss/restart recovery; optional-parent
    binding/version races; and zero implicit lease for the created task or
    descendants.

Every test matrix includes exact digest reconstruction, bounds at
minimum/maximum/overflow, transaction rollback, close/reopen, readiness,
foreign-key/integrity checks, and deterministic finite failure precedence. No
E1 candidate is ready while any P0, P1, or P2 authority/security/provenance
finding or matrix case remains open.

## Documentation-only implementation workflow

This E0-R candidate may change only:

```text
docs/decisions/ADR-0003-single-policy-authority.md
docs/exec-plans/active/post-v3-execution-authority-rebaseline.md
docs/architecture/ARCHITECTURE.md
AGENTS.md
research/DEVLOG.md
research/PROJECT_STATE.md
```

It must prove:

- exact remote base and clean isolated worktree;
- exact six-file allowlist and valid internal links;
- no source, test, migration, dependency, server, or old E1 WIP diff;
- complete deterministic baseline/modified/rollback tests and compilation;
- independent authority, security/enforcement, and repository/provenance audits;
- `git diff --check`, complete diff review, and `git fsck --full`;
- tested rollback on a separate copy while retaining a modified copy; and
- one documentation-only commit pushed only to this task branch.

ChatGPT Web accepted exact plan candidate
`0d1aa2b6239485ccc28ffaaba344ee0a2cd9879f` under
`plan-review-e0r-0d1aa2b62394-1` with P0/P1/P2 all zero. The accepted response
confirmed the single-policy-authority model, the KEEP/ADAPT/REMOVE/ADD E1
salvage sequence, and that the unpublished schema-7 draft may be replaced
directly. This linear documentation-only child records that acceptance; its
own future commit identity is intentionally omitted until commit creation.

Acceptance does not authorize permanent-ref movement, E1 implementation,
deployment, experiment, V4, or Coding Tools changes. The documentation
closeout review and matching permanent-ref operation remain separate gates.

## Documentation closeout handoff

```text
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
security_impact: documentation-only; freezes immutable grant/head evidence, strict active-version domain, atomic conflict/denial facts, result-based containment, disclosure-safe receipt/block paths, and enforcement-only Coding Tools
dependency_impact: none
migration_impact: none
production_impact: none
remaining_work: exact-SHA documentation closeout review, separately authorized permanent-ref normalization, and separate replacement-E1 authorization
next_action: submit the exact E0-R closeout SHA; do not move refs or modify/resume the old E1 WIP before all named gates
```
