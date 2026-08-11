# ADR-0003: Single Policy Authority and Task Capability Leases

Status: accepted

Date: 2026-08-11

Accepted plan candidate: `0d1aa2b6239485ccc28ffaaba344ee0a2cd9879f`

Plan review request: `plan-review-e0r-0d1aa2b62394-1`

## Context

ADR-0001 keeps ChatGPT Web / Mobile as the sole primary reasoning and decision
Agent and Coding Tools MCP as the sole coding execution backend. Those choices
do not identify which component owns the positive runtime authorization
decision for a task.

The accepted post-V3 E0 plan mixed several distinct concerns: authenticated
ingress identity, OAuth scopes and task claims, reviewed tool/catalog metadata,
local adapter policy, and a second one-use mutation approval. That design could
make more than one component appear able to grant an operation. It also made a
temporary capability shortfall terminal instead of allowing the user to grant
the smallest missing capability and continue the same task.

## Decision

The runtime authority chain is:

```text
User (authority source)
        |
        | trusted grant, restriction, or revocation evidence
        v
Harness Gateway (sole positive policy authority)
        |
        | versioned task capability decision
        v
Coding Tools MCP (execution and enforcement mechanism)
        |
        v
Operating system (physical capability boundary)
```

The responsibilities are deliberately separate:

| Concern | Owner | Question answered |
| --- | --- | --- |
| reasoning and intent | ChatGPT Web / Mobile | What should be attempted next? |
| authentication | reviewed ingress identity service | Who is calling? |
| runtime authority | Harness Gateway | What may this principal do for this task now? |
| tool binding | reviewed Harness integration contract | What capabilities does this exact operation require? |
| execution enforcement | Coding Tools MCP | Can the authorized operation be confined and executed faithfully? |
| physical possibility | operating system | What can actually occur on this host? |

Only Harness Gateway may produce a positive runtime authorization decision.
Authentication claims, OAuth scopes, task-ID claims, model messages, caller
booleans, MCP annotations, catalog metadata, adapter responses, Coding Tools
permission modes, and operating-system capability are inputs or restrictions;
none independently grants Harness authority.

Coding Tools MCP may reject or further restrict an authorized operation because
of its sandbox, path, process, network, or host boundary. It may never expand a
Harness decision. Harness does not respond by reimplementing Coding Tools MCP's
file, shell, Git, PTY, or sandbox mechanisms.

## TaskCapabilityLease

Harness represents task authority through durable, immutable
`TaskCapabilityLease` grant versions. One grant version binds at least:

- one stable `lease_family_id` for the exact
  task/project/principal/target/workspace authority chain;
- one globally unique immutable lease-version identity and one monotonic
  version within that family;
- one canonical, sorted, duplicate-free, bounded tuple of grants, where each
  grant is exactly `(capability, resource_kind, resource_identity_digest)`;
- one half-open validity window and the exact stable binding facts; and
- one immutable grant digest plus bounded append-only audit linkage, without
  raw credentials, paths, grant messages, or other secrets.

The immutable grant digest covers the complete semantic grant and binding but
does not contain a mutable lifecycle `state`, current-head value, or
storage-generated sequence. Once created, its bytes and digest never change.
Lifecycle and current effectiveness come instead from append-only authority
transitions and one current-head projection for each lease family. That
projection identifies the selected immutable grant version, latest lifecycle
transition and digest, and monotonic head version. A never-issued family has
exactly zero current-head projection rows. `empty` is the canonical expected-
absence CAS sentinel and is never a persisted head kind. After successful
initial issue, exactly one current-head row exists. A later grant version always
supplies the complete replacement grant tuple; versions are never unioned.

The finite persisted head kinds are `active`, `revoked`, and
`expired_observed`. Initial issue changes expected absence to `active`.
Replace, incremental grant, restriction, and renewal change `active -> active`
and append a new immutable complete version. Revocation changes `active ->
revoked` without a new version. Observed expiry changes a time-expired `active
-> expired_observed` without a new version. A fresh, separately evidenced
reissue may change `revoked`, `expired_observed`, or a time-expired `active`
head to a new `active` immutable version; it advances from the terminal
evidence and can never select or reactivate the old version.

Every version-creating `issue`, `replace`, `grant`, `restrict`, `renew`, or
`reissue` proposal must contain a nonempty complete grant tuple and must satisfy
`issued_at = not_before = effective_authority_now < expires_at <=
effective_authority_now + MAX_TASK_CAPABILITY_LEASE_SECONDS`. Harness derives
both equal timestamps and rejects an empty tuple, an unequal supplied timestamp,
or an expiry outside that half-open bounded active-version domain before action
classification. `revoke` is a separately typed no-new-version action: it
accepts no proposed new lease tuple or lease-validity window and cannot be
produced by relabeling an invalid active-version proposal.

Within that prevalidated active-version domain, Harness classifies active-head
changes only over the authority remaining from the same captured time:
semantic equality is rejected; proper tuple superset with no earlier expiry is
grant; tuple subset with no later expiry and at least one strict dimension is
restriction; equal tuple with later expiry is renewal; and every other
incomparable/mixed change is replacement. These predicates are total and
mutually exclusive over that domain, so a pure change cannot be relabeled.
Initial `issue` and terminal/time-expired `reissue` use their source-head rule
plus the same nonempty/time-valid new-version domain.

Every head-changing action names the exact family, head ordinal, head
transition identity/digest, and selected lease-version identity/digest it
observed; initial issue names the canonical nonpersisted expected-empty
sentinel. Harness
writes the immutable version when applicable, authority transition,
current-head advance, trusted evidence receipt, and audit linkage atomically
with that expected-head compare-and-swap. Identical one-use evidence is
idempotent; the same evidence identity with different bytes is a conflict. A
missing or stale head, illegal source kind, ambiguous binding, multiple match,
monotonic-version gap, or fork fails closed.

The stable family lookup is independent of the generation of the
principal-binding HMAC key. Key rotation is an authority-neutral authenticated
observation, not a lifecycle/head transition: it may append equality evidence
for old/new key observations but cannot change the stable selector, family,
grants, version, or current head. Old and new HMAC projections can never become
separate authority chains or transfer authority across principals/providers.

Scheduled or backdated activation is unavailable in the first release. Each
authority transaction captures one raw trusted source time, validates it
against a persisted monotonic authority-time high-water mark and bounded skew,
and derives `effective_authority_now = max(source_now,
persisted_high_water_mark)`. A source rollback beyond the bound fails positive
authority operations; a rollback within the bound is accepted only with this
monotonic clamp. The resulting high-water mark is persisted atomically with
every accepted authority change, allow, authenticated denial audit, or evidence
observation that consumes authority time. The effective value, not the raw
source value, enters lease comparisons and authorization evidence; no positive
result is returned unless its mark persists. Evidence-freshness skew never
changes that value.

A newly selected grant version uses that exact effective authority time as both
`issued_at` and `not_before`; a different supplied value is rejected rather
than represented as past, pending, or scheduled authority. Its nonempty tuple
and bounded expiry are validated before classification. A current grant is
effective only when its exact binding matches, its head kind is `active`, and:

```text
not_before <= effective_authority_now < expires_at
```

Expiry follows from this half-open check even if no expiry transition has been
materialized. A later append-only expiry observation uses the same exact-head
CAS as every head transition and may aid audit/recovery, but cannot extend,
revive, or otherwise change the immutable grant. A grant expired at equality
remains expired across within-skew rollback, beyond-skew rollback, and restart.
The activating plan must freeze canonical UTC parsing, maximum lifetime/skew,
high-water reconstruction, and fail-closed behavior whenever trustworthy time
cannot be established.

The first release grants only enforceable coarse resource identities, such as
the exact task, exact execution target, and whole normalized workspace root.
It does not claim path, command, network-destination, process, or session
granularity that Coding Tools MCP cannot independently confine. Required grants
come from the trusted `ToolBinding` and validated arguments, never from caller
authority. A wrapper remains disabled when any possible backend effect is
outside the closed vocabulary or enforcement envelope; in particular,
`exec_command` cannot smuggle host, root, service, environment, secret,
background-process, or unbounded workload-network effects through a coarse
process capability. The fixed Gateway-to-Coding-Tools connection is
control-plane service configuration, not task workload-network authority.

Every trusted `issue`, `replace`, `grant`, `restrict`, `renew`, `reissue`, or
`revoke` uses the same durable, bounded, canonical, non-secret receipt
contract. `observe_expiry` remains a separately typed canonical system
observation. Harness either persists the complete user receipt or persists an
exact reference to an externally retrievable signed receipt. The receipt binds
the exact provider, provider key, receipt
schema and action; authority-source and task/principal/project/target/workspace
bindings; the prior selected immutable tuple, prior currently effective tuple,
result selected tuple, and result currently effective tuple with distinct
canonical bytes/digests/counts; old, newly created, and result-selected
lease-version hashes, with exact absent markers where applicable; evidence and
validity times; a one-use
evidence identity and nonce digest; one immutable successful-consumption
outcome; and exact authority-audit linkage. Evidence is domain-separated from ingress and
outbound credentials, reconstructible after restart and key rotation, and can
never be selected or enlarged by the provider itself.

Selected tuples always reproduce immutable history; effective tuples are
canonical empty whenever time or head kind makes that history non-authorizing.
Thus a late revoke binds the expired version's nonempty selected tuple and an
empty prior effective tuple, keeps that version selected, and produces empty
result-effective authority. Expiry observations use the same distinction.

The completed receipt and its digest never change. Later identical duplicate,
conflicting reuse, or replay observations are separately typed, bounded,
append-only facts with their own canonical digests and linkage. None may update
the receipt, immutable lease version, lifecycle transition, or current head.
After a conflict/replay authority transaction fully rolls back, one separate
bounded transaction atomically appends its immutable evidence observation and
the linked typed denial record, compact delta, or first saturation marker. The
observation digest is computed first and the denial fact binds it, never the
reverse. If either fact, redaction, canonicalization, quota marker, high-water
advance, or append fails, the pair rolls back and only the generic unavailable
response is returned; no observation-only or denial-only accepted state exists.

All linked evidence uses an acyclic canonical digest graph. Stable receipt,
lease-version, transition, and audit identities are preallocated; the immutable
lease binds the receipt identity, the completed receipt binds the resulting
lease digest and transition/audit identities, the transition binds both, and
the audit binds the transition. Authorization similarly binds a preallocated
transition identity and transition-intent digest, while the final transition
binds the completed authorization. A digest may never depend on a later digest
that also depends on it.

The activating implementation plan must freeze the exact capability/resource
vocabulary, bounds, subset rules, trusted evidence channel, lifecycle
transitions, CAS keys, schema, and canonical digests before any runtime
migration is created. Capabilities whose complete effects Coding Tools MCP
cannot enforce remain unavailable; Harness must not claim enforcement it
cannot prove.

## Authorization decisions and invocation identity

Tool binding describes the operation's inherent effect, adapter/integration
identity, and required capabilities. It is not an authority source.

`TaskAuthorizationDecision` answers only whether the exact lease-family
binding, current-head transition, revocation state, effective authority time,
and immutable grant version are valid and whether the operation's required
grant tuple is a subset of that grant. Operational task lifecycle, kill switch,
catalog/integration readiness, enforcement availability, quota/concurrency,
deadline/cancellation, and positive adapter budget are separate fail-closed
admission decisions. Every required authorization and admission decision must
pass, but an operational admission block cannot enlarge authority, become
`capability_required`, or suggest a user grant.

The durable evidence answering "why was this exact invocation allowed?" is
separate from the request digest answering "what was requested?". Each
authorization decision is Harness-produced, non-transferable, and
domain-separated for its schema and `prepare` or `dispatch` phase. Its
canonical evidence binds at least the exact invocation ID, request digest,
phase, operation-task identity and version, invocation state/version and
authorized transition, tool-binding digest, immutable lease family/version
identity and grant digest, complete effective- and required-grant digests and
counts, and the exact current-head/authority-transition evidence observed.
Harness computes and persists that evidence atomically with the prepare or
dispatch transition it authorizes. A caller, model, grant provider, adapter,
catalog, or Coding Tools response cannot supply, reuse, transfer, or alter an
authorization decision.

If authority is insufficient before prepare, Harness returns a bounded
`capability_required` block and creates no Tool invocation. If an exact
prepared invocation later loses authority, it remains prepared and unexecuted
until a valid current grant covers it or its fixed prepared TTL expires. The
same invocation can then continue through a new Harness-produced dispatch
decision without pretending that an adapter call occurred.

Every receipt read still passes the current ingress envelope and exact
Host/Origin checks, authentication, revocation, audience/client checks, stable
principal/project/task negative confinement, exact target/workspace binding,
and invocation ownership before any historical fact is disclosed. Read-first
idempotency bypasses only current capability-lease reevaluation for the already
recorded operation; it never bypasses identity or receipt access control.
Unauthenticated, revoked, unproven, ambiguous, or cross-bound callers receive
one bounded non-disclosing result and cannot probe task, invocation, lease, or
capability existence.

After successful identity and confinement, authority denials write bounded,
rate- and quota-controlled, digest-only append-only records separate from Tool
invocation history. `tool_authorization_denial` records may bind request,
tool-binding, and required/missing-grant digests after applicable ownership
checks. `authority_change_denial` records instead bind only finite
action/provider/key, stable binding, expected-head, receipt/evidence/nonce, and
time digests; they require no Tool invocation. The failed authority transaction
leaves no partial lease, receipt, transition, observation, or head change. A
conflicting reuse or rejected replay then uses the atomic observation-plus-
denial transaction above; other proven authority-change failures use the
separately bounded denial append/aggregation path.

Neither record kind stores raw arguments, paths, credentials, grant evidence,
or exception text. Pre-authentication or unproven-binding failures create no
task-bound row. The activating plan must freeze deterministic duplicate
aggregation, per-kind quotas/saturation, restart reconstruction, redaction, and
fail-closed audit-write behavior. Only a proven bound caller may receive the
exact minimal missing Tool grant tuple; other callers receive the generic
non-disclosing result.

## Dispatch claims, containment, and sessions

Worker ownership is a `DispatchClaim`, never a lease and never positive
authority. Its nonce, expiry, compare-and-swap, and recovery rules fence the
single worker that owns an already authorized dispatch; a claim cannot grant a
capability, replace a `TaskAuthorizationDecision`, or authorize another call.

A durable `dispatching` transition covers exactly the already-claimed adapter
call and the matching worker's terminal persistence. A later authority change
or expiry cannot rewrite that historical dispatch or prevent its claim-matched
terminal audit. Every new operation is evaluated against current effective
grants and is blocked exactly when its required tuple is no longer covered; a
full revocation blocks all new task operations. The old decision does not cover
a new network call, child invocation, output read, heartbeat renewal, session
extension, or session control; each requires current authority and fresh
admission.

A separate containment path may only narrow or stop physical execution. It is
a deterministic internal negative-safety action, not a caller-visible Tool or
authority fallback. Its closed triggers are accepted kill-switch activation;
any accepted head-changing action whose resulting effective grants no longer
contain a matching active operation's exact required grants; trusted-time
expiry of that selected authority, whether or not `observe_expiry` is already
materialized; `DispatchClaim` or session ownership/lifetime-fence expiry; and
restart recovery of the corresponding orphaned execution. This result-based
predicate includes grant-removing `replace`, `restrict`, and `revoke` and an
insufficient `reissue`; a restoring reissue cannot cancel an already committed
containment request or revive an old operation authorization. Each request
binds the exact project/task/principal/target/workspace, dispatch/session
digest, required-grant digest, trigger/head/time evidence, and current
claim/owner/fence evidence; it accepts no caller-supplied upstream session
identifier and cannot cross a binding.

Containment is idempotent, append-only audited, at-most-once for any backend stop
attempt, and ends as confirmed stopped, already terminal, or
`outcome_unknown`. Revocation blocks new work while containment and the
matching terminal audit remain narrowing/history operations only. Process
sessions remain disabled unless Coding Tools can enforce this boundary, a fixed
nonrenewable maximum lifetime, deterministic expiry/worker fencing, and
separately authorized ordinary controls.

## Progress and escalation

ChatGPT Web / Mobile, as the sole primary Agent, follows two sequencing rules:

1. **Progress Before Escalation**: use the current effective grant to make all
   safe, relevant progress before reporting an authority blocker.
2. **Minimum Incremental Escalation**: report only the smallest missing
   enforceable capability/resource grants for the concrete submitted operation.

Harness does not decide which other work is useful. It evaluates only the
submitted operation and returns its exact minimal missing enforceable grant
tuple. It never plans, selects, batches, queues, reorders, retries, invokes, or
continues alternative work and never initiates a grant. "Minimum" is bounded
by the first release's enforceable coarse identities; it does not imply
path/destination/session precision that the backend cannot enforce.

An authority block is not task failure and does not trigger automatic
permission acquisition. The user decides whether to issue a new immutable
grant version. High-risk confirmation may be retained as trusted grant
evidence or defense in depth, but it is not a second runtime policy authority
and cannot substitute for or enlarge the effective grant.

## Future task creation

Task creation has no implicit bootstrap from OAuth project scope, caller
intent, or a descendant's task lease. A future E4 task-create surface must use
one separately typed, one-use `ProjectTaskCreateGrant` issued and evaluated by
the same sole Harness authority. It binds the exact principal, project,
execution target, workspace, trusted evidence, validity, replay identity, and a
domain-separated `create_request_sha256`. That request digest covers the create
invocation ID, exact mapping, bounded canonical title/objective payload and
counts, optional parent identity/expected version, and every other semantic
create field.

The grant is rechecked for expiry/revocation and consumed atomically with the
durable task-create receipt. Same ID/same bytes is read-first idempotent; same
ID/different bytes conflicts. Receipt disclosure requires current project-level
authentication, revocation, principal/target/workspace confinement, and
ownership before any task existence is revealed. Crash recovery returns the
receipt without creating twice. The created task and every descendant receive
no capability lease. Task creation remains outside E1 and unavailable until
that E4 contract and recovery behavior receive separate acceptance.

## Governance boundary

`TaskCapabilityLease` governs runtime task/tool operations only. It does not
authorize repository branch creation, exact-SHA acceptance, permanent-ref
movement, deployment, experiments, production service changes, V4 delegation,
or host administration. Those development and operational governance gates
continue to require the explicit workflow and user authorizations documented in
`AGENTS.md` and accepted execution plans.

## Consequences

- The accepted E0 execution reliability core remains useful: finite invocation
  states, idempotency, at-most-once dispatch, append-only audit,
  `outcome_unknown`, fencing, crash recovery, wrapper allowlists, canary, and
  rollback are retained.
- Authority-specific E0 clauses for OAuth scope supersets, per-invocation
  mutation approval, and adapter policy must be superseded before E1 resumes.
- Request, tool-binding, and authorization digests have separate meanings.
- Ingress and Coding Tools controls remain fail-closed and may narrow execution,
  but neither can grant a capability.
- ADR-0001 and ADR-0002 remain accepted and unchanged. This ADR refines their
  runtime authority boundary; it does not add a model loop or execution backend.

## Non-goals

This decision does not implement a lease service, schema migration, MCP
transport, adapter, automatic escalation, production Coding Tools change,
deployment, experiment, or delegation. It does not authorize root, package,
service, firewall, SSH, or other host-level capabilities. Any such capability
requires a separately accepted design and explicit governance authorization.
