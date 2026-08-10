# Codex Plan: Post-V3 MCP and Tool Execution Plane

Status: substantive E0 plan accepted; documentation-only closeout candidate

Change origin: 'codex-bootstrap'

Required planning base: '3a5cb39c2d7cd72272a10ce06079eb3d65146eb6'

Planning branch: 'task/post-v3-execution-plane-plan'

Plan scope: 'post-v3-execution-plane-e0-through-e5'

Implementation authorization: 'staged-e1-through-e5-under-exact-review-gates'

Permanent-ref operation authorization: 'not-yet-granted'

Live canary/deployment authorization: 'not-yet-granted'

Plan review status: 'accepted'

Accepted plan candidate: '3e7c03438962ff6299b7a4f2f3d978619e0a74a8'

Accepted plan SHA-256: '57d871b59e4de189587a457b062210d041402a315e0bdf9f184eb7dbf68ed969'

Accepted plan Git blob: '87f25a81a0ce557f84c2aed670d64fc40ed6dd72'

Plan review request: 'plan-review-post-v3-e0-fix1-3e7c03438962-1'

Plan review findings: 'P0=0; P1=0; P2=0'

Closeout review status: 'pending-chatgpt-review'

Implementation present: 'false'

Implementation review status: 'not-started'

Merge status: 'unmerged'

Permanent-ref state: 'main', 'stable', and 'bootstrap/codex' are synchronized at
'3a5cb39c2d7cd72272a10ce06079eb3d65146eb6'

Experiment eligible: 'false'

Deployed: 'false'

Fixed coding backend: 'https://mcp.oceanode.space/mcp'

## Purpose and authorization boundary

The accepted V3.3 closeout completes deterministic code intelligence but still
leaves the Harness offline. This plan freezes the missing execution plane that
connects ChatGPT Web / Mobile to Harness Gateway and, through one bounded Tool
Broker, to Coding Tools MCP VPS.

The user delegated staged development through preparation of the first usable
release. That authorization permits Desktop Codex and ChatGPT Web to prepare
and review E1-E5 implementation and closeout candidates without a new user
prompt after each accepted exact-SHA checkpoint. It does not authorize a
permanent-ref move or live deployment. Each implementation slice must still be
accepted by ChatGPT Web before its documentation-only closeout; each atomic
permanent-ref fast-forward remains a separate operation requiring an explicit
user authorization that names that operation. The E5 live canary/release is a
separate non-coding deployment operation and likewise requires an explicit
user authorization after the exact release candidate and rollback evidence are
accepted.

E0 is this documentation-only planning task. It adds no runtime, migration,
dependency, listener, network call, deployment, model, Agent loop, delegation,
or experiment behavior. E1-E5 activate only after this plan is accepted and
closed out. V4 delegation remains a separate future plan.

## Required reading

Before editing this plan or implementing any accepted slice, read:

1. 'AGENTS.md'
2. 'README.md'
3. 'research/PROJECT_STATE.md'
4. 'research/DEVLOG.md'
5. 'docs/decisions/ADR-0001-frozen-architecture.md'
6. 'docs/decisions/ADR-0002-narrow-waist.md'
7. 'docs/architecture/ARCHITECTURE.md'
8. 'docs/architecture/V1_CORE.md'
9. 'docs/architecture/V2_CONTEXT.md'
10. 'docs/architecture/V2_RECOVERY.md'
11. 'docs/exec-plans/active/v3-capability-layer.md'
12. the exact accepted contracts, SQLite implementation, migrations, and tests
    at the slice's required permanent-ref base
13. the pinned MCP specification revision and pinned Python SDK documentation
    named by the active slice

## Accepted base and live evidence

- ChatGPT Web accepted V3.3 implementation
  'fd9489e6c689bea04e3c143680ff01f53a583d94' and documentation-only closeout
  '3a5cb39c2d7cd72272a10ce06079eb3d65146eb6' with no P0, P1, or P2 findings.
- 'main', 'stable', 'bootstrap/codex', and 'task/v3-code-context' are remotely
  verified at '3a5cb39c2d7cd72272a10ce06079eb3d65146eb6'.
- The current local 'bootstrap/codex' and 'origin/bootstrap/codex' names are
  stale and are not base authorities. Only the complete SHA returned directly
  by the remote query above is accepted until an explicitly verified sync.
- The accepted runtime uses schema 6 and migrations '0001_core.sql' through
  '0006_code_graph.sql'. It remains model-free, offline, and undeployed.
- The required upstream is Coding Tools MCP VPS at the exact URI
  'https://mcp.oceanode.space/mcp'. A similarly named desktop/local Coding
  Tools MCP connection is not the backend for this plan.
- The live VPS reports server 'coding-tools-mcp' version '0.2.2',
  authentication enabled, trusted permission mode, Landlock enabled, network
  allowed, secret environment filtering enabled, and protocol '2025-11-25'.
- Connector-only discovery exposed 20 ordered names and descriptions with
  projection digest
  '419d0ea2096c8f2650ce76ea5694c9f841f8d9ba3de6b189b9d86a3e1ebb8f25'.
  This is not a raw 'tools/list' digest and is never authoritative.
- The pinned modern MCP specification for planning is '2026-07-28'. The live
  VPS must not be described as modern until exact wire discovery proves it.
- The official Python SDK candidate is 'mcp==2.0.0'; E2 must approve and lock
  its full dependency graph before importing it.

## Frozen architecture and trust boundaries

1. ChatGPT Web / Mobile remains the sole primary reasoning, planning, tool
   selection, and decision Agent.
2. Harness Gateway remains deterministic and model-free. It never calls a
   model, chooses a next tool from a result, or implements an autonomous
   continuation loop.
3. Coding Tools MCP VPS remains the only workspace coding execution backend.
   Gateway never reimplements file access, patching, shell, Git, PTY,
   permission, or sandbox behavior.
4. Gateway owns stable contracts, task binding, state transitions, quotas,
   exact invocation audit, authentication boundaries, MCP adaptation, and
   crash classification.
5. Network I/O never occurs inside an open SQLite transaction.
6. Raw tool arguments, raw tool results, bearer tokens, approval credentials,
   cookies, raw authorization headers, and credential-bearing URLs never enter
   SQLite, Harness events, logs, metrics, crash reports, or committed fixtures.
7. Gateway stores only canonical digests, byte/item counts, finite status and
   failure values, bounded redacted metadata, and separately approved inert
   catalog/schema material.
8. Ingress identity, one-time mutation approval, and outbound Coding Tools MCP
   credential are three distinct credential domains. None is forwarded into
   another domain.
9. The outbound endpoint is exact and non-overridable. Callers cannot supply a
   URL, host, port, path, query, fragment, userinfo, proxy, header, backend, or
   bearer token.
10. No automatic retry, replay, reconnect-and-replay, SSE resume of a tool
    call, Last-Event-ID replay, fallback backend, or follow-up tool call exists.
11. Delegation remains disabled until V4 and is never an implicit fallback.
12. The direct Coding Tools MCP VPS path remains an independent rescue channel.

## Slice map

| Slice | Frozen responsibility | Schema/dependency effect | Explicit non-goals |
| --- | --- | --- | --- |
| E0 | documentation-only execution-plane design and exact review | none | runtime, migration, SDK, network, deployment |
| E1 | transport-free Tool Broker contracts, state, schema 7, fake adapter | '0007_tool_invocations.sql'; standard library only | MCP, HTTP, endpoint, auth provider, listener |
| E2 | fixed Coding Tools MCP VPS outbound adapter and raw catalog gate | pinned 'mcp==2.0.0' lock; schema remains 7 | inbound Gateway MCP, arbitrary backend, mutation approval |
| E3 | inbound Gateway MCP read-only vertical MVP | schema remains 7; reuse pinned SDK | generic proxy, task/workspace mutation, interactive sessions |
| E4 | separately approved mutating coding alpha | '0008_tool_mutation_authorization.sql' | permission escalation, hidden cwd, autonomous execution |
| E5 | isolated canary, release, observability, kill switch, compatible rollback | no down-migration; release packaging only | Coding Tools MCP reconfiguration, V4, experiment refs |

E1-E5 are sequential. Before a slice branch is created, Desktop Codex directly
queries 'refs/heads/bootstrap/codex' with 'git ls-remote origin', verifies the
returned complete SHA equals the required accepted closeout, and creates the
dedicated 'task/*' branch from that complete SHA. Existing local
'bootstrap/codex' and 'origin/bootstrap/codex' names are never trusted without
explicit synchronization to that remotely verified SHA. Only the task branch
is pushed, and it receives exact-SHA ChatGPT Web review before closeout.

## Execution-plane invariants

### Finite invocation state machine

The only states are:

~~~text
prepared
  -> dispatching
  -> rejected
  -> cancelled
  -> timed_out

dispatching
  -> succeeded
  -> tool_error
  -> protocol_error
  -> outcome_unknown
~~~

'rejected', 'cancelled', 'timed_out', 'succeeded', 'tool_error',
'protocol_error', and 'outcome_unknown' are terminal and have no outgoing edge.

- 'cancelled' and 'timed_out' are legal only as direct transitions from
  'prepared', before durable dispatch. Once 'dispatching' is committed, even a
  later adapter claim that bytes were not sent cannot retroactively use those
  states; it must satisfy the frozen 'protocol_error' non-execution proof or
  conservatively become 'outcome_unknown'.
- After durable 'dispatching', a crash, disconnect, timeout, unconfirmed
  cancellation, HTTP 5xx, session loss, response truncation, response oversize,
  malformed response, catalog drift discovered mid-call, or ambiguous upstream
  error becomes 'outcome_unknown'.
- A complete well-formed tool result with 'isError=true' becomes 'tool_error'.
  It is not a JSON-RPC or transport error.
- 'protocol_error' after 'dispatching' is allowed only for a frozen error class
  that proves non-execution. Absence of that proof becomes 'outcome_unknown',
  especially for mutating tools.
- The Broker never changes 'TaskStatus' as a consequence of an invocation.

The version-1 transition reason domain is closed to:

~~~text
invocation_prepared
dispatch_claimed
predispatch_rejected
predispatch_cancelled
predispatch_timed_out
result_succeeded
result_tool_error
session_exited
session_killed
protocol_nonexecution
dispatch_outcome_ambiguous
~~~

The complete edge/reason/proof matrix is closed:

| Transition | 'ToolTransitionReason' | 'AdapterDispatchProof' | Failure code | 'tool_is_error' | Response observation | Unknown reason |
| --- | --- | --- | --- | --- | --- | --- |
| 'null -> prepared' | 'invocation_prepared' | null | absent | null | absent | absent |
| 'prepared -> dispatching' | 'dispatch_claimed' | null | absent | null | absent | absent |
| 'prepared -> rejected' | 'predispatch_rejected' | 'not_sent' | required finite pre-dispatch failure | null | absent | absent |
| 'prepared -> cancelled' | 'predispatch_cancelled' | 'not_sent' | 'request_cancelled_before_dispatch' | null | absent | absent |
| 'prepared -> timed_out' | 'predispatch_timed_out' | 'not_sent' | 'request_timeout_before_dispatch' | null | absent | absent |
| 'dispatching -> succeeded' | 'result_succeeded' | 'complete_result' | absent | false | required complete normalized result | absent |
| 'dispatching -> succeeded' | 'session_exited' | 'complete_session_terminal' | absent | null | required complete session-exit observation | absent |
| 'dispatching -> tool_error' | 'result_tool_error' | 'complete_result' | 'tool_error' | true | required complete normalized result | absent |
| 'dispatching -> tool_error' | 'session_killed' | 'complete_session_terminal' | 'session_killed' | null | required complete kill acknowledgement | absent |
| 'dispatching -> protocol_error' | 'protocol_nonexecution' | 'complete_nonexecution' | required frozen protocol failure | null | required complete correlated non-execution observation | absent |
| 'dispatching -> outcome_unknown' | 'dispatch_outcome_ambiguous' | 'ambiguous' | required finite observed failure | null | complete trusted result absent; bounded untrusted fragment optional | required |

No other edge, reason, proof, or nullability combination is valid.
'AdapterDispatchProof' is closed to 'not_sent', 'complete_nonexecution',
'complete_result', 'complete_session_terminal', and 'ambiguous'. It is null
only for the two storage-owned non-adapter edges. A transition always stores
one finite 'ToolTransitionReason'.

Proof is derived by a reviewed local classifier from bounded transport facts;
it is never a caller field or an unverified upstream assertion. A complete
correlated JSON-RPC error for a 'read_only' tool may be
'complete_nonexecution' because no workspace mutation is at risk. For
'mutating' or 'session_control', it is complete non-execution only when the
exact profile/server/catalog-bound error or HTTP authorization response appears
in a tracked 'NO_EXECUTION_ERROR_CODES' policy whose tests prove the tool
handler was not entered. That initial mutation allowlist is empty until E2 live
wire review. Every unlisted 4xx/5xx, JSON-RPC error, disconnect, or partial body
is 'ambiguous'.

### Unknown-reason domain

'ToolUnknownReason' is closed to:

~~~text
crash_after_dispatch
connection_lost_after_dispatch
response_timeout
cancel_unconfirmed
response_malformed_after_dispatch
response_oversize_after_dispatch
upstream_ambiguous_error
session_lost_after_dispatch
catalog_drift_after_dispatch
terminal_persistence_failed
dispatch_lease_expired
input_required_unsupported
~~~

The unknown-reason/failure-code pairing is also closed:

| 'ToolUnknownReason' | Required 'ToolFailureCode' |
| --- | --- |
| 'crash_after_dispatch' | 'internal_bounded_error' |
| 'connection_lost_after_dispatch' | 'protocol_error' |
| 'response_timeout' | 'protocol_error' |
| 'cancel_unconfirmed' | 'protocol_error' |
| 'response_malformed_after_dispatch' | 'response_malformed' |
| 'response_oversize_after_dispatch' | 'result_too_large' |
| 'upstream_ambiguous_error' | 'protocol_error' |
| 'session_lost_after_dispatch' | 'session_invalid' |
| 'catalog_drift_after_dispatch' | 'catalog_drift' |
| 'terminal_persistence_failed' | 'storage_unavailable' |
| 'dispatch_lease_expired' | 'internal_bounded_error' |
| 'input_required_unsupported' | 'input_required_unsupported' |

Schema checks, readiness, reconstruction, and tests reject every other pairing.

An unknown result is never rewritten as success, failure, timeout, or cancel.
Any later operator observation is a separate immutable reconciliation record;
it does not change the original outcome.

### Idempotency and retry

- MCP JSON-RPC IDs are correlation values, not idempotency keys.
- The Broker owns a canonical UUID 'invocation_id', request digest, and a
  high-entropy one-use 'dispatch_lease_nonce'. The worker holds the raw nonce;
  only its SHA-256 is persisted. This is the same lease-fencing nonce used by
  terminal CAS, is generated only by the winning dispatch transaction, is
  never passed upstream, and has no second nonce alias.
- Same 'invocation_id' first resolves the existing durable binding. A matching
  'dispatching' or terminal invocation is read only and never calls the adapter
  again. A matching 'prepared' invocation may advance only through an explicit
  dispatch operation that replays the ephemeral arguments, passes every current
  dispatch gate, and wins the single 'prepared -> dispatching' CAS; this is not
  a retry because the durable record proves that no adapter call began.
- Same 'invocation_id' with any digest mismatch fails 'idempotency_conflict'.
- Identical arguments under a new invocation ID are a new explicit operation.
- A new read-only invocation may name 'retry_of' only explicitly. It receives a
  new ID and still does not auto-dispatch from the previous record.
- E4 mutating replay is disabled. A future relaxation requires a plan amendment,
  a new invocation, a new approval, and an explicit reconciliation policy.

The version-1 canonical request identity contains exactly:

~~~text
invocation_schema_version
invocation_id
operation_task_id
operation_task_version
adapter_id
tool_name
resolved_tool_effect
arguments_sha256
arguments_byte_count
arguments_item_count
catalog_sha256
policy_sha256
required_scopes_sha256
required_scopes_count
principal_binding_hmac_key_id
principal_binding_hmac_sha256
deadline_at
retry_of_invocation_id
~~~

'actor' and 'trace_id' are audit correlation fields and are excluded from
'request_sha256'. They reuse the existing Event limits of 256 UTF-8 bytes each.
'principal_binding_hmac_sha256' is derived by a trusted Gateway-owned binding
provider and keyed hasher; it is never accepted from a tool request.
'ToolPrincipalBindingKind' is closed to 'internal_service' and
'authenticated_ingress'. Its schema-1 tagged canonical JSON variants contain
exactly:

~~~text
internal_service = {
  "binding_schema_version": 1,
  "kind": "internal_service",
  "operation_task_id": canonical UUID,
  "project_id": bounded UTF-8 string,
  "purpose": "offline_test" | "owner_probe",
  "service_id": bounded UTF-8 string
}

authenticated_ingress = {
  "audience": canonical absolute HTTPS URI,
  "binding_schema_version": 1,
  "client_id": bounded UTF-8 string,
  "issuer": canonical absolute HTTPS URI,
  "kind": "authenticated_ingress",
  "operation_task_id": canonical UUID,
  "project_id": bounded UTF-8 string,
  "subject": bounded UTF-8 string
}
~~~

Every named field is required and non-null; unknown keys are rejected.
'operation_task_id' must equal the invocation task. The authenticated projection
is minted only after the token grants that exact project/task. E1 fake-adapter
execution and E2 owner probes use the configured internal variant. E3 is the
first slice that may mint the authenticated variant.

Short-lived access-token facts are a separate ephemeral
'IngressTokenObservation' containing schema version 1, token ID, issued-at,
not-before, expiry, a sorted unique 'current_oauth_scopes' tuple, and a sorted
unique 'current_task_scope_ids' tuple of canonical UUIDs. It is
'repr=False', never enters 'ToolPrincipalBinding', 'request_sha256', approval
ownership, session ownership, SQLite, events, or logs, and is discarded after
the call. Every request still obtains a fresh observation through introspection.
The active token's two capability tuples must be supersets of the wrapper's
persisted required OAuth-scope and task-scope sets; refresh or scope step-up may
change token ID, times, and add capabilities without changing the stable
principal HMAC. Revocation, capability removal, client/project/task change, or
subject change still rejects the call.

The reviewed binding derives a sorted unique wrapper-required scope array.
Storage keeps its bounded canonical JSON, SHA-256, and count; only the digest
and count enter 'request_sha256'. Internal-service calls use the exact empty
array. Existing-ID authorization compares the fresh token observation with the
persisted array and therefore does not require current policy readiness.

The HMAC input is the ASCII domain 'harness-tool-principal-v1', one NUL byte,
and the compact sorted-key UTF-8 JSON bytes. The active non-secret lowercase
ASCII 'principal_binding_hmac_key_id' is persisted and included in
'request_sha256'; it selects an external keyring entry and is not inside the
projection. Old verify-only keys remain available for the lifetime of every
database containing their immutable rows. Key material never enters SQLite,
events, logs, the workspace, or a tool request. Raw bearers, bare bearer hashes,
caller-asserted HMACs, and caller-constructed trusted bindings are forbidden.

'deadline_at' is a canonical caller-owned UTC timestamp and is in
'request_sha256'. 'prepared_expires_at' is not a request field or digest field.
On the first successful prepare, storage computes it exactly once as
'min(deadline_at, created_at + PREPARED_TTL_SECONDS)' from the same trusted
server clock and persists it. Existing-ID comparisons reuse the persisted
value; they never rederive it from the current time.

'operation_task_version' is storage-derived at the first prepare and is in the
request digest; the caller may only assert an expected version. Existing-ID
receipts remain readable after any later task transition. A new prepare and a
'prepared -> dispatching' claim require the task to be exactly 'active' at the
same persisted version. A task that is 'created', 'blocked', 'completed',
'failed', or 'cancelled', or whose version changed after prepare, fails
'task_not_dispatchable'. A prepared row is terminalized 'rejected' with
'not_sent' proof in the dispatch transaction. An already 'dispatching' worker
may always commit its verified terminal audit even if the task changes.

'retry_of_invocation_id' may reference only an existing earlier terminal
'read_only' invocation with the same task, adapter, tool, effect, arguments
digest/counts, catalog digest, and policy digest. It cannot reference a
mutating/session-control invocation or cross a catalog/policy revision. A new
independent read-only call after policy drift omits 'retry_of'.

### Lease and fencing

'dispatching' carries a high-entropy lease nonce digest and bounded expiry. A
worker terminal write must present the matching lease nonce and current state
version. Recovery waits for lease expiry and atomically changes the stale row to
'outcome_unknown'. A late worker cannot overwrite that terminal state.

Immediately before dispatch claim, the Broker computes the adapter budget as
'min(deadline_at - now, HARD_CALL_TIMEOUT_SECONDS)' and terminalizes a
nonpositive budget before dispatch. 'lease_expires_at' is computed from the
same dispatch timestamp. Ordinary E1-E3 calls use
'DISPATCH_LEASE_SECONDS'; that fixed lease covers the maximum adapter budget,
cancellation grace, terminal-commit grace, and the frozen safety margin. Schema
7 permits at most 'MAX_DISPATCH_LEASE_SECONDS' so E4 can claim the separately
frozen longer execution-session root lease. Network, adapter, or session work
never extends an invocation lease after claim.

A crash after receiving an upstream response but before committing the terminal
transaction remains 'dispatching' until recovery, then becomes
'outcome_unknown'. This plan provides at-most-once dispatch behavior and makes
no exactly-once claim.

## E1: transport-free Tool Broker foundation

### E1 scope

E1 adds only:

- narrow-waist Tool contracts and finite failures under 'core/contracts.py';
- 'tools/broker.py' with private injected adapter and repository Protocols;
- schema 7 through '0007_tool_invocations.sql';
- SQLite storage operations and storage-owned audit events;
- deterministic fake adapters and offline tests;
- factual state, architecture, and operations documentation.

E1 contains no MCP import, HTTP client/server, socket, URL, endpoint, bearer
token provider, production configuration, listener, proxy logic, deployment,
or dependency.

'ToolBroker' depends only on narrow-waist contracts,
'_ToolInvocationRepository(Protocol)', and 'ToolAdapter(Protocol)'. The private
repository Protocol freezes prepare/idempotent read, claim-dispatch,
pre-dispatch terminalization, terminal commit, lease recovery, and exact query
operations. 'tools/broker.py' must not import or type against 'SQLiteStorage',
SQLite rows, connections, or private storage classes.

### E1 narrow-waist contracts

E1 freezes these public concepts without SDK or SQLite types:

- 'ToolEffect': 'read_only', 'mutating', 'session_control'.
- 'ToolAdapterId': 'offline_fake' or 'coding_tools_vps'. The fake value is
  test-only and readiness rejects it outside the E1 offline test composition.
- 'ToolInvocationState': the finite state set above.
- 'ToolTransitionReason': the finite edge-reason set above.
- 'ToolFailureCode': the finite failure domain below.
- 'ToolUnknownReason': the finite unknown domain above.
- 'ToolPrincipalBindingKind' and 'ToolPrincipalBinding': a bounded canonical
  non-secret identity projection supplied only by the trusted composition-root
  provider, never by the tool-call payload. The public value is inert; authority
  comes from possession of the injected provider capability, not construction
  of the dataclass.
- 'ToolInvocationRequest': invocation/task identity, requested tool name,
  canonical bounded arguments JSON, actor, trace, deadline, optional
  'retry_of', and optional expected task-version/catalog/policy assertions. The
  arguments field is ephemeral and 'repr=False'.
- 'ToolInvocation': durable identity, request digests/counts, state/version,
  timestamps, and retry linkage, with no raw arguments or result.
- 'ToolTransition': immutable state edge and canonical digest.
- 'ToolOutcome': immutable terminal digest/count/error metadata.
- 'ToolResult': current-caller-only bounded canonical normalized result JSON;
  it is never persisted and is not recoverable after restart.
- 'ToolDispatchResponse': invocation/outcome receipt, 'result_available', and
  optional ephemeral 'ToolResult'.
- private 'ToolAdapter' Protocol and 'AdapterDispatchProof' values
  'not_sent', 'complete_nonexecution', 'complete_result',
  'complete_session_terminal', and 'ambiguous'.
- private 'ToolPrincipalBindingProvider' and 'PrincipalBindingHasher'
  Protocols. E1 supplies deterministic test implementations only; bearer/token
  validation and production key loading are not part of E1.

The caller never authoritatively supplies 'ToolEffect', 'catalog_sha256',
'policy_sha256', or required scopes. The Broker resolves all four from a
reviewed local 'ToolBinding' plus the verified catalog/policy gate; optional
caller expected values are assertions that must match. E1's fake binding and
E2/E3 bindings reject 'mutating' and 'session_control' in the Broker. E4 is the
first slice that may atomically claim either effect while consuming a separate
approval.

The normalized result schema is versioned independently and contains exactly:

~~~text
{
  "result_schema_version": 1,
  "is_error": boolean,
  "content": [tagged content items],
  "structured_content_json": canonical JSON string or null,
  "metadata_json": canonical JSON string or null
}
~~~

The frozen tagged content variants are:

| Tag | Required fields | Optional nullable fields |
| --- | --- | --- |
| 'text' | 'type', UTF-8 'text' | 'annotations_json' |
| 'image' | 'type', 'mime_type', canonical padded 'data_base64', 'decoded_byte_count', decoded 'sha256' | 'annotations_json' |
| 'audio' | 'type', 'mime_type', canonical padded 'data_base64', 'decoded_byte_count', decoded 'sha256' | 'annotations_json' |
| 'resource_link' | 'type', 'name', inert absolute 'uri' | 'title', 'description', 'mime_type', 'size', 'annotations_json' |
| 'embedded_text_resource' | 'type', inert absolute 'uri', UTF-8 'text' | 'mime_type', 'annotations_json' |
| 'embedded_blob_resource' | 'type', inert absolute 'uri', canonical padded 'blob_base64', 'decoded_byte_count', decoded 'sha256' | 'mime_type', 'annotations_json' |

Every wire object has exactly the keys for its tag; unknown tags or unknown
keys fail 'response_schema_invalid'. Optional annotations/metadata are bounded
canonical JSON strings, never authority. 'structured_content_json' is the
canonical serialization of any protocol-legal JSON value, including an object,
array, scalar, or null, and is locally checked
against the locked output schema without dereferencing '$ref'. Resource URIs
are never fetched. Final UTF-8 wrapper bytes, base64 text bytes, and decoded
binary bytes are each counted and bounded; binary content is never written to
audit storage.

Wire absence maps to the nullable field value null. A present JSON null maps to
the four-byte canonical JSON string 'null', so absence and an explicit null
remain distinct in canonical bytes and digests.

'ToolDispatchResponse' has an exact state/result matrix:

| Durable state | 'outcome' | 'result_available' | Ephemeral 'result' |
| --- | --- | --- | --- |
| 'prepared' | null | false | null |
| 'dispatching' | null | false | null |
| any terminal state returned by an existing-ID read | required | false | null |
| 'succeeded' or 'tool_error' returned to the one live caller that completed the first dispatch | required | true | required complete 'ToolResult' |
| 'rejected', 'cancelled', 'timed_out', 'protocol_error', or 'outcome_unknown' returned to the live caller | required | false | null |

The ephemeral result is available only after the terminal transaction commits.
Any concurrent duplicate, any duplicate after restart, and any duplicate after
catalog/policy drift returns the durable receipt without consulting current
catalog/policy readiness and without calling the adapter. Only a new explicit
read-only invocation can execute again.

### E1 fixed limits

~~~text
TOOL_INVOCATION_SCHEMA_VERSION = 1
TOOL_TRANSITION_SCHEMA_VERSION = 1
TOOL_OUTCOME_SCHEMA_VERSION = 1
TOOL_RESULT_SCHEMA_VERSION = 1
TOOL_AUDIT_EVENT_SCHEMA_VERSION = 1
TOOL_AUDIT_PAYLOAD_SCHEMA_VERSION = 1
MAX_TOOL_ADAPTER_ID_BYTES = 64
MAX_TOOL_NAME_BYTES = 128
MAX_TOOL_ACTOR_BYTES = 256
MAX_TOOL_TRACE_ID_BYTES = 256
MAX_PRINCIPAL_BINDING_BYTES = 8_192
MAX_PRINCIPAL_HMAC_KEY_ID_BYTES = 64
MAX_PRINCIPAL_SERVICE_ID_BYTES = 128
MAX_PRINCIPAL_URI_BYTES = 2_048
MAX_PRINCIPAL_SUBJECT_BYTES = 512
MAX_PRINCIPAL_CLIENT_ID_BYTES = 256
MAX_PRINCIPAL_PROJECT_ID_BYTES = 256
MAX_TOKEN_ID_BYTES = 512
MAX_TOKEN_SCOPE_BYTES = 128
MAX_TOKEN_SCOPES = 32
MAX_TOKEN_TASK_SCOPE_IDS = 256
MAX_TOKEN_TASK_SCOPE_JSON_BYTES = 10_240
MAX_REQUIRED_SCOPES = 8
MAX_REQUIRED_SCOPES_JSON_BYTES = 1_024
MAX_TOOL_ARGUMENT_BYTES = 1_048_576
MAX_TOOL_ARGUMENT_DEPTH = 32
MAX_TOOL_ARGUMENT_VALUES = 16_384
MAX_TOOL_ARGUMENT_KEYS = 8_192
MAX_TOOL_RESULT_BYTES = 8_388_608
MAX_TOOL_RESULT_ITEMS = 256
MAX_TOOL_CONTENT_ITEM_BYTES = 4_194_304
MAX_TOOL_AUDIT_PAYLOAD_BYTES = 8_192
MAX_TOOL_ERROR_METADATA_BYTES = 4_096
MAX_PREPARED_PER_TASK = 32
MAX_GLOBAL_ADAPTER_CALLS = 4
MAX_TASK_ADAPTER_CALLS = 1
MAX_TOOL_INVOCATIONS_PER_TASK = 10_000
TOOL_QUEUE_CAPACITY = 0
PREPARED_TTL_SECONDS = 300
DISPATCH_LEASE_SECONDS = 660
MAX_DISPATCH_LEASE_SECONDS = 1_260
HARD_CALL_TIMEOUT_SECONDS = 600
CANCEL_GRACE_SECONDS = 2
TERMINAL_COMMIT_GRACE_SECONDS = 30
DISPATCH_LEASE_SAFETY_SECONDS = 28
~~~

Configuration may lower these values but may never raise them or make them
unbounded. A bound failure before dispatch becomes 'rejected'; a bound failure
on an incomplete post-dispatch response becomes 'outcome_unknown'. Oversize is
never truncated into a successful result. The invariant
'DISPATCH_LEASE_SECONDS >= HARD_CALL_TIMEOUT_SECONDS + CANCEL_GRACE_SECONDS +
TERMINAL_COMMIT_GRACE_SECONDS + DISPATCH_LEASE_SAFETY_SECONDS' is validated at
startup; E1 uses the E2-frozen cancellation grace value of 2 seconds without
performing cancellation or network I/O itself. Schema guards reject a
nonpositive lease, a lease above the maximum, and any E1-E3 claim whose duration
is not exactly the configured ordinary lease.

### Schema 7: '0007_tool_invocations.sql'

The migration adds exactly three tables.

#### 'tool_invocations'

The row stores:

- 'invocation_id', 'operation_task_id', operation-task version, schema version,
  adapter ID, tool name,
  effect, arguments SHA-256/byte/item counts, request SHA-256, catalog SHA-256,
  policy SHA-256, required-scopes canonical JSON/SHA-256/count,
  principal-binding HMAC key ID and HMAC, canonical 'deadline_at' and
  'prepared_expires_at', optional 'retry_of_invocation_id', state, state
  version, created/updated/dispatch/terminal timestamps, actor, trace ID,
  current transition ordinal, and optional dispatch lease nonce digest/expiry.

All request identity fields are immutable. Only the storage-owned CAS transition
operation may change state, version, transition ordinal, lease, and matching
timestamps. Rows cannot be deleted.

#### 'tool_invocation_transitions'

Each append-only row stores 'transition_schema_version', a global sequence,
transition UUID, invocation/task identity, zero-based contiguous per-invocation
ordinal, nullable from-state, to-state, finite reason code, the exactly nullable
dispatch-proof class from the edge matrix, occurred timestamp, actor, trace ID,
storage-owned Harness event ID/sequence, previous transition digest, optional
terminal outcome digest, and the canonical transition digest.

Ordinal 0 is 'null -> prepared'. Every later ordinal is exactly the previous
ordinal plus one. Updates and deletes are prohibited.

'transition_sha256' is a semantic digest over the persisted
'transition_schema_version',
transition/invocation/task IDs, ordinal, from/to states, reason, proof,
occurred-at, actor, trace, previous transition digest, and terminal
'outcome_sha256' when present. It explicitly excludes the database-generated
global transition sequence, Harness event ID/sequence, and every audit-link
field. The event payload can therefore carry the already computed transition
digest without a digest cycle.

#### 'tool_invocation_outcomes'

Each terminal invocation has exactly one immutable outcome row containing
'outcome_schema_version', terminal transition ID/state, nullable
'result_schema_version', a finite digest-kind tag, finite outcome/failure code,
'tool_is_error', complete-response SHA-256/byte/item counts, untrusted-fragment
SHA-256/byte count, protocol code, unknown reason, HTTP status class, upstream
session ID digest, JSON-RPC ID digest, completion timestamp, and canonical
outcome digest. Raw result/error, IDs, headers, and URLs are absent.

'ToolOutcomeDigestKind' is closed to:

~~~text
none
normalized_result
normalized_protocol_error
normalized_http_nonexecution
unsupported_complete_result
untrusted_response_fragment
session_terminal
~~~

Its field matrix is exact:

| Digest kind / terminal use | Result schema | Complete response digest/counts | Fragment digest/count | Protocol code | HTTP status class | Session-ID digest | JSON-RPC-ID digest |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 'none' for a pre-dispatch terminal or an ambiguous observation with zero response bytes | null | absent | absent | null | null | null | null |
| 'normalized_result' for direct 'succeeded'/'tool_error' | 1 | SHA-256, bytes, and item count required | absent | null | null for E1 fake; required for E2 | null for E1/modern; required when legacy supplied a session | null for E1 fake; required for E2 |
| 'normalized_protocol_error' for 'protocol_error' | null | SHA-256 and bytes required; item count null | absent | required | required | null or the already bound legacy-session digest | required |
| 'normalized_http_nonexecution' for 'protocol_error' | null | SHA-256 and bytes required; item count null | absent | null | required | null | null |
| 'unsupported_complete_result' for 'outcome_unknown'/'input_required_unsupported' | null | SHA-256, bytes, and item count required | absent | null | required | null for modern | required |
| 'untrusted_response_fragment' for 'outcome_unknown' after one or more untrusted bytes | null | absent | SHA-256 and bytes required | null | null | null | null |
| 'session_terminal' for complete exit/kill evidence | null | SHA-256 and bytes required; item count null | absent | null | null | required | null |

For every row, fields not admitted by its matrix are null. 'tool_is_error' and
'unknown_reason' still follow the transition matrix above. E1 fake adapters
may emit only 'none' or 'normalized_result'; the other variants are implemented
only with their activating slice. 'outcome_sha256' covers every semantic column
except itself: outcome schema version, invocation/task/terminal-transition IDs,
terminal state, result schema version, digest kind, outcome/failure code,
'tool_is_error', unknown reason, completion timestamp, and every observation
field in the matrix. Database sequence values and audit-link fields are the only
excluded fields.

The migration freezes these indexes:

~~~text
idx_tool_invocations_task_state_order
idx_tool_invocations_state_order
idx_tool_invocations_retry
ux_tool_invocations_task_mutating_root_nonterminal
ux_tool_invocation_transitions_invocation_ordinal
ux_tool_invocation_transitions_event
idx_tool_invocation_transitions_task_sequence
ux_tool_invocation_outcomes_transition
~~~

The partial unique mutation-root index allows at most one 'prepared' or
'dispatching' 'mutating' invocation per task. E1-E3 reject session-control
preparation. Schema 8 separately serializes child session-control invocations
against one active mutation root.

The migration freezes these trigger families:

~~~text
trg_tool_invocations_insert_guard
trg_tool_invocations_immutable_guard
trg_tool_invocations_state_guard
trg_tool_invocations_no_delete
trg_tool_invocation_transitions_insert_guard
trg_tool_invocation_transitions_no_update
trg_tool_invocation_transitions_no_delete
trg_tool_invocation_outcomes_insert_guard
trg_tool_invocation_outcomes_no_update
trg_tool_invocation_outcomes_no_delete
~~~

Initialization/reopen readiness verifies exact object inventory, SQL identity,
foreign keys, allowed state projection, contiguous ordinals, digest chain,
current-state parity with the last transition, one outcome for every terminal
row and no outcome for nonterminal rows, event identity/payload/sequence parity,
no orphan reserved events, and no raw payload columns.

### Storage-owned audit events

The only reserved event is 'tool.invocation_transitioned'. Each transition and
its Harness event are written in the same transaction. The payload begins with
'audit_payload_schema_version=1' and contains only invocation/task identity,
ordinal, from/to state, reason/proof/failure/unknown codes, tool/effect,
request/catalog/policy/required-scope/result digests and counts, outcome digest
kind, outcome schema version, and the transition digest. No persisted
audit-payload digest
field exists. Readiness reconstructs the exact compact sorted-key canonical
'payload_json' from transition/outcome facts and compares its UTF-8 bytes with
'HarnessEvent.payload_json'; an implementation may compute a transient SHA-256
only for bounded diagnostics. It contains no raw payload or credential. Unknown
audit payload versions fail readiness.

The outer 'HarnessEvent.schema_version' is exactly
'TOOL_AUDIT_EVENT_SCHEMA_VERSION=1'. Ordinal 0 has 'parent_event_id=null'; every
later transition event points exactly to the preceding transition event for the
same invocation. Event 'occurred_at', actor, and trace ID equal the transition
fields byte-for-byte. Readiness verifies this parent chain, outer schema,
timestamps, identities, and canonical payload-byte parity in addition to
transition ordinals;
none of these audit-link fields enters 'transition_sha256'.

Generic 'EventLog.append_event(...)' must reject this event type. Only the Tool
Broker storage transaction may create it.

### E1 transaction algorithm

~~~text
prepare
  canonicalize and validate ephemeral arguments and trusted principal binding
  outside SQLite
  look up invocation_id before any current catalog/policy readiness check
  if it exists, derive the principal HMAC with the row's persisted key ID,
  compare caller-owned fields plus key ID/HMAC against the persisted binding,
  authorize any fresh ingress token as a superset of the persisted required
  scopes, and evaluate expected catalog/policy assertions against the persisted
  digests; reconstruct request_sha256 from persisted trusted
  fields, return dispatching/terminal receipts read-only, or expose the exact
  prepared row to the explicit dispatch path
  for a new ID only, resolve current trusted tool/catalog/policy/required-scope
  binding, authorize any fresh ingress token, and compute request_sha256
  BEGIN IMMEDIATE
  repeat existing-ID resolution before quota to close the lookup race
  for a new ID, require task status active, capture its exact version, then
  revalidate row quota and the E1 nonterminal effect concurrency guard
  derive created_at and prepared_expires_at once from the trusted clock
  compute semantic transition digest without database/event sequence
  insert invocation, event, and ordinal-0 transition in FK-valid order
  reconstruct this invocation; targeted foreign_key_check for touched tables
  COMMIT

dispatch
  resolve current trusted catalog/policy/required-scope binding only for a
  prepared row that is explicitly being advanced; require parity with its
  persisted binding and reauthorize any fresh ingress token
  compute positive adapter budget from deadline and the trusted clock
  BEGIN IMMEDIATE
  atomically recheck kill switch, cancellation, deadline, state/version,
  exact active task version, global/task live adapter-call occupancy, and
  current trusted binding
  on a failed recheck: append not-sent terminal event/transition/outcome and
  CAS the invocation projection last; never enqueue
  on success: append dispatching event/transition and CAS prepared ->
  dispatching with lease nonce/expiry last; lease expiry uses the same
  dispatch timestamp and the frozen lease duration
  reconstruct this invocation; targeted foreign_key_check for touched tables
  COMMIT

  call fake/real adapter with no SQLite transaction open

terminal
  normalize and bound the ephemeral outcome outside SQLite
  BEGIN IMMEDIATE
  verify state version and lease nonce
  compute outcome and semantic transition digests
  insert storage-owned event, terminal transition, and immutable outcome
  CAS current invocation projection last
  reconstruct this invocation; targeted foreign_key_check for touched tables
  COMMIT
~~~

If the terminal transaction fails after possible dispatch, the live caller
receives a finite storage error and the adapter is never called again for that
invocation. The Broker closes/reopens storage and reads the exact invocation:
if a complete terminal transition/outcome validates, it accepts that durable
state; if the row remains 'dispatching', a live worker may commit
'terminal_persistence_failed' only while it still owns the matching lease.
Otherwise lease recovery later writes 'dispatch_lease_expired'. The plan never
assumes an uncertain commit necessarily left one particular durable state.

Prepared rows may expire to 'timed_out' with 'not_sent' proof. Recovery of
expired dispatching rows is bounded and keyset-paginated; restart recovery makes
no adapter call and always uses the recoverable
'dispatch_lease_expired' unknown reason.

'MAX_PREPARED_PER_TASK=32' is an ingress flood bound, not a queue. With
'TOOL_QUEUE_CAPACITY=0', the synchronous dispatch claim either succeeds or
terminalizes the prepared row with a deterministic 'not_sent' rejection,
timeout, or cancellation. E1 creates no persistent mutation-uncertainty fence;
that separate concept begins in schema 8.

## E2: fixed Coding Tools MCP VPS outbound adapter

### Dependency boundary

E2 may add the exact direct dependency 'mcp==2.0.0' only after recording:

- immutable package artifacts and license;
- a complete transitive lock with exact versions and hashes;
- supported Python runtime matrix;
- dependency vulnerability and import-surface review;
- offline wheelhouse/reproducible-install verification.

Core contracts, Tool Broker, storage, and migrations may not import MCP SDK,
Pydantic, Starlette, HTTP, or ASGI types. SDK imports remain isolated in
'tools/coding_tools_client.py'. Dynamic installation and floating 'main' or
'latest' dependencies are prohibited.

E2 may use SDK data models only behind a controlled transport facade. It must
not use client behavior that violates this plan: automatic protocol mode,
redirects, environment proxies, GET/SSE reconnect, Last-Event-ID recovery,
message-body debug logging, synthesized MCP headers, or tool-call retry. If the
pinned SDK cannot disable one of those behaviors, E2 implements that bounded
transport step directly and keeps the SDK type conversion behind the same
adapter boundary.

### Exact endpoint and credential policy

The only upstream URI is exactly 'https://mcp.oceanode.space/mcp': scheme
'https', host 'mcp.oceanode.space', default port 443, path '/mcp', and no
userinfo, query, or fragment. Caller input cannot alter it.

The HTTP client must disable redirects and environment proxy inheritance,
validate TLS/SNI/hostname, pin the expected resource audience, and reject
loopback, private, link-local, multicast, reserved, and metadata-service DNS
answers before every connection. DNS rebinding between validation and connect
must fail closed. All 3xx responses and 'Location' headers fail
'redirect_rejected'; no OAuth issuer is followed dynamically.

The connector resolves A/AAAA records under a bounded TTL, rejects the complete
set if any selected address is disallowed, and connects the socket to one
validated IP while retaining 'mcp.oceanode.space' for HTTP Host and TLS SNI/
certificate verification. It verifies the connected peer IP is in the same
validated set. Connection-pool entries are keyed by DNS generation, credential
generation, profile, and catalog observation and are closed at the earliest
corresponding expiry; a pooled connection cannot outlive those bindings.

The outbound bearer is supplied by an injected credential provider and exists
only in memory. It is distinct from the ingress token and mutation approval.
It is sent in the Authorization header on every required HTTP request, never in
a query string, and never logged or persisted.

The controlled client uses 'follow_redirects=False' and 'trust_env=False'.
Catalog input schemas containing any 'x-mcp-header' extension are rejected so
the SDK cannot synthesize caller/tool-controlled 'Mcp-Param-*' headers. SDK
request/response message loggers are disabled or structurally filtered at the
adapter boundary even when the process log level is DEBUG; tests scan DEBUG
output for raw arguments, results, headers, tokens, URLs, and session IDs.

### Explicit protocol profiles

E2 implements two explicit, non-fallback profiles:

~~~text
legacy_2025_11_25
modern_2026_07_28
~~~

The deployed Coding Tools MCP VPS profile remains
'legacy_2025_11_25' until an exact owner-controlled configuration change and
wire verification select modern mode. The profile is deployment-owner
configuration; the caller cannot select it.

- Legacy mode invokes the SDK only with explicit 'mode="legacy"'; 'auto' is
  forbidden. It performs the exact pinned SDK lifecycle, negotiated version
  header, initialized/session behavior, and per-request bearer requirements.
  A server-provided session ID is scoped to one Gateway task/invocation family
  and never shared across tasks.
- Modern mode first performs a separately bounded 'server/discover', verifies
  the returned version/capabilities, and only then constructs a client pinned
  to that exact modern version. Merely setting an SDK protocol-version option
  is not discovery. Modern requests carry body '_meta',
  'MCP-Protocol-Version: 2026-07-28', POST-only JSON/SSE behavior, and modern
  disconnect cancellation semantics.
- Network failure, 4xx/5xx, method-not-found, timeout, malformed response, or
  unsupported content type never causes profile fallback.
- A recognized unsupported-version response is reported with its supported
  versions but still requires an explicit configured profile change before the
  next invocation.
- Reinitialize after legacy session 404 is permitted only for discovery or a
  new not-yet-dispatched invocation. It never replays an existing 'tools/call'.
- SDK legacy SSE recovery, GET stream reconnect, and 'Last-Event-ID' replay are
  disabled. Any stream break after dispatch becomes 'outcome_unknown'.

### Authoritative catalog gate

Before any tool dispatch, E2 obtains exact server metadata and every
'tools/list' page. The canonical catalog digest binds:

- selected profile and negotiated protocol version;
- exact server name/version and tools capability metadata;
- by-name sorted complete tool name/title/description;
- complete bounded 'inputSchema', optional 'outputSchema', and annotations;
- bounded inert icon metadata when present, without fetching any icon URI;
- the tracked local policy digest.

The catalog parser accepts protocol-legal whitespace and object-key order under
the raw byte/depth/node bounds, but rejects duplicate object keys, non-finite
numbers, duplicate cursors, cursor loops, duplicate tool names, external or
local '$ref', remote schema/resource resolution, excessive
pages/tools/schema depth/nodes/bytes, and unknown content variants. It then
normalizes the validated data to internal canonical JSON before digesting.
Tool annotations are untrusted data and never grant permission.

~~~text
MAX_CATALOG_TOOLS = 256
MAX_CATALOG_PAGES = 32
MAX_CATALOG_BYTES = 4_194_304
MAX_TOOL_SCHEMA_BYTES = 262_144
MAX_SCHEMA_DEPTH = 32
MAX_SCHEMA_NODES = 16_384
MAX_CATALOG_CURSOR_BYTES = 4_096
LEGACY_CATALOG_TTL_SECONDS = 0
MAX_CATALOG_TTL_SECONDS = 300
~~~

E2 commits a reviewed canonical 'coding-tools-vps.catalog.lock.json' and a
reviewed local 'coding-tools-vps.policy.json'. The live catalog must match the
lock exactly before dispatch. TTL expiry or 'listChanged' invalidates the gate;
any mismatch is 'catalog_drift' and blocks new calls. Runtime never edits or
auto-accepts a lock file. Upstream titles, descriptions, annotations, and icons
participate in drift detection only. They are never fetched, rendered, or
forwarded to an inbound client; every inbound title, description, schema,
security scheme, and annotation comes from the reviewed local policy.

An observed catalog cache key contains exact endpoint, selected profile,
protocol version, resource audience, credential generation, outbound principal
HMAC, granted scope set, server identity, and MCP 'cacheScope'. In modern mode,
every accepted 'tools/list' page must contain 'cacheScope' exactly 'public' or
'private' and 'ttlMs' as a nonnegative integer. Missing either field, any other
scope value, or any other TTL type/value is 'catalog_malformed'. Every page
must carry the same exact 'cacheScope'. The modern effective cache lifetime in
milliseconds is exactly the minimum of every page TTL, the bounded local
configured TTL, and 'MAX_CATALOG_TTL_SECONDS * 1000', measured from the start
of the catalog observation. Explicit 'ttlMs=0' is valid and means the
observation may serve only the current gate and is not cached. Legacy mode does
not interpret modern cache fields and uses 'LEGACY_CATALOG_TTL_SECONDS=0', so
every new dispatch performs a fresh complete list; it does not depend on an
unproved list-changed channel. Token rotation, 401/403, profile change,
audience/scope change, connection-pool replacement, or profile-specific
'listChanged' invalidates the observation. A catalog learned under one
authentication context is never reused under another.

The connector projection digest '419d0e...' remains only a preflight value. It
cannot satisfy the raw gate.

### HTTP, SSE, and result bounds

~~~text
CONNECT_TIMEOUT_SECONDS = 10
WRITE_TIMEOUT_SECONDS = 30
READ_TIMEOUT_SECONDS = 300
HARD_CALL_TIMEOUT_SECONDS = 600
MAX_HTTP_HEADER_COUNT = 128
MAX_HTTP_HEADER_BYTES = 65_536
MAX_HTTP_COMPRESSED_BYTES = 8_388_608
MAX_HTTP_DECOMPRESSED_BYTES = 8_388_608
MAX_SSE_EVENTS = 4_096
MAX_SSE_EVENT_BYTES = 1_048_576
~~~

The client sends the exact required Accept, Content-Type, version, method, name,
authorization, and session headers for the selected profile. Unknown headers
are not forwarded. Content-Length, streamed bytes, decompression, SSE event
count/size, total normalized result size, item count, per-item bytes,
structured content, and decoded binary bytes are all bounded before use.

A complete correlated response is required. Response ID mismatch, malformed
JSON/SSE, invalid result schema, unknown result variant, incomplete stream, or
bound overflow after dispatch is 'outcome_unknown'. A resource-link URI is
returned as inert data and is never fetched.

Modern 'resultType=input_required' is unsupported because Gateway has no
result-driven continuation loop. It is never success: the Broker records
'input_required_unsupported', sends no 'inputResponses', performs no retry, and
transitions the original invocation to 'outcome_unknown'. A mutating invocation
also opens the schema-8 mutation fence.

### No transport retry

E2 performs no automatic HTTP retry. It does not repeat a POST after connect,
write, read, cancellation, session, or parsing failure. Discovery may be
performed before a new invocation, but discovery never replays a tool call.

## E3: inbound Gateway MCP read-only vertical MVP

### Inbound protocol and composition root

E3 keeps 'server.py' thin: load bounded configuration, initialize schema-7
storage, construct deterministic services and Tool Broker, register explicit
wrappers, start the pinned MCP transport, and shut down cleanly. It contains no
SQL or business rules.

Inbound and outbound protocol profiles are independent. Before an E3
implementation branch is created, a separately authorized isolated test
service must complete a real ChatGPT Web OAuth, initialize/discover,
'tools/list', and harmless read-only call handshake while recording redacted
wire-version evidence. The preferred inbound candidate is modern
'2026-07-28'. If the real client does not negotiate and complete that exact
profile, E3 stops before branch creation and receives an exact reviewed plan
amendment for a pinned 'legacy_2025_11_25' inbound profile. The implementation
never guesses, advertises an unproved version, auto-negotiates between profiles,
or falls back at runtime. The selected profile must then pass the pinned SDK's
in-memory tests, official conformance suite, and a second real ChatGPT Web
connection.

The public ingress bounds are fixed:

~~~text
MAX_INGRESS_HEADER_COUNT = 64
MAX_INGRESS_HEADER_BYTES = 32_768
MAX_INGRESS_BODY_BYTES = 1_114_112
MAX_INGRESS_ENVELOPE_BYTES = 65_536
MAX_INGRESS_JSON_DEPTH = 40
MAX_INGRESS_JSON_VALUES = 16_512
MAX_INGRESS_JSON_KEYS = 8_256
INGRESS_ENVELOPE_DEPTH_ALLOWANCE = 8
INGRESS_ENVELOPE_VALUE_ALLOWANCE = 128
INGRESS_ENVELOPE_KEY_ALLOWANCE = 64
MAX_INGRESS_CONNECTIONS = 64
MAX_INGRESS_UNAUTHENTICATED_IN_FLIGHT = 8
MAX_INGRESS_UNAUTHENTICATED_REQUESTS_PER_MINUTE_PER_IP = 30
MAX_INGRESS_AUTH_SECONDS = 5
MAX_INGRESS_HEADER_SECONDS = 5
MAX_INGRESS_BODY_SECONDS = 30
MAX_INGRESS_IDLE_SECONDS = 30
MAX_INGRESS_SSE_SECONDS = 600
MAX_INGRESS_SSE_EVENTS = 4_096
~~~

The deployment reverse proxy enforces no larger values, connection/rate limits,
and header/body deadlines, while the application independently recounts every
header/body byte and JSON node before authentication or allocation. The
application rejects every 'Content-Encoding', duplicate JSON key, non-finite
number, over-depth/value/key body, slow header/body, excess connection, and
idle/overlong SSE stream. Chunked input is counted while streaming and cannot
bypass the body limit. The pre-auth semaphore and token bucket run before any
credential network call; a forwarded client IP is used only from the exact
trusted proxy allowlist. Bound/rate failures create no task or invocation row.

The body/JSON bounds include a fixed JSON-RPC/MCP/wrapper allowance above one
maximal E1 arguments value. Startup and public-schema tests enforce:
'MAX_INGRESS_BODY_BYTES >= MAX_TOOL_ARGUMENT_BYTES +
MAX_INGRESS_ENVELOPE_BYTES', depth at least argument depth plus 8, values at
least argument values plus 128, and keys at least argument keys plus 64. Local
wrapper/common fields must fit those frozen allowances; an implementation may
not advertise the larger E1 argument limit if its envelope cannot carry it.

The server validates Host and Origin before authentication, rejects DNS
rebinding, and trusts forwarded host/scheme/client values only from an exact
reverse-proxy allowlist. It accepts no anonymous tool call.

E3 chooses RFC 7662 introspection, not local JWT/JWKS validation. The bearer is
always treated as opaque bytes: Gateway never decodes JWT claims or honors
'alg', 'kid', 'jku', 'x5u', 'x5c', embedded keys, token URLs, or token-selected
metadata. A deployment-pinned HTTPS authorization-server issuer and exact
introspection URI are accepted only through reviewed configuration.

The injected verifier POSTs to that one URI with a separate mTLS-bound Gateway
client identity and 'trust_env=false', no redirect, the same DNS/TLS/validated-
IP protections as E2, and exact five-second connect/write/read/whole-operation
timeouts. Request and response headers are capped at 64/32768 bytes; the JSON
response is capped at 65536 bytes, depth 16, 1024 values, and 512 keys, with
duplicate keys and non-finite numbers rejected. Runtime never follows metadata
or JWKS URLs. The accepted RFC 8414 document and introspection endpoint are
captured and hashed during deployment review; dynamic issuer discovery is not
used by request handling.

Every tool call is introspected with no positive cache so revocation is observed
on the next call. The response must contain 'active=true', the exact configured
issuer, exact Gateway resource audience, exact configured ChatGPT 'client_id',
nonempty subject and token 'jti', expiration no more than 900 seconds after
issuance, valid 'iat'/'nbf' under at most 30 seconds clock skew, a bounded finite
scope string, one bounded project ID, and the 'task_ids' extension below. Every
existing-task operation requires a task scope containing its exact operation
task. 'harness_task_create' is the sole exception and follows its project/parent
rule below. If 'azp' is present
it must equal that same client ID. Missing, inactive,
expired, not-yet-valid, overlong, malformed, wrong-audience/client/project/task,
or insufficient-scope responses fail closed. Introspection timeout, mTLS
credential rotation, endpoint outage, malformed response, and revocation also
fail closed without an invocation row; no stale-active result is used.

The verifier returns the stable finite 'IngressIdentity' and the separate
ephemeral 'IngressTokenObservation' used above.
The raw bearer is sent only to the fixed introspection endpoint and is never
forwarded to Coding Tools MCP, logged, or stored. Unauthenticated/forbidden
requests emit only bounded aggregate metrics.

The RFC 7662 'scope' field is one bounded ASCII space-delimited string of
nonempty scope tokens; empty segments, duplicates, control characters, and more
than 'MAX_TOKEN_SCOPES' tokens are rejected, then tokens are sorted into
'current_oauth_scopes'. The reviewed authorization server also returns a
'task_ids' JSON array extension with at most 'MAX_TOKEN_TASK_SCOPE_IDS'
canonical lowercase UUID strings and bounded canonical bytes. Duplicates,
unknown UUID spellings, non-string values, and overflow are rejected, then the
values are sorted into 'current_task_scope_ids'. It may be empty for a
project-level create; child create requires its parent UUID, and every other
task-bound wrapper requires its exact task UUID.

'iat', 'nbf', and 'exp' are all required integer NumericDate values; booleans,
floats, strings, and missing values fail. With trusted server time 'now' and
'skew=30': 'iat <= now + skew', 'nbf <= now + skew', 'exp > now - skew',
'iat < exp', 'nbf <= exp', and '0 < exp - iat <= 900' must all hold. No rule
requires 'iat' to be within 30 seconds behind 'now'.

E3 is an OAuth 2.1 protected resource, not an authorization server. Before its
implementation candidate, deployment freezes one concrete
'GATEWAY_RESOURCE_URI = https://GATEWAY_HOST/mcp' and one external
authorization-server issuer. RFC 9728 metadata is served by GET at the derived
'https://GATEWAY_HOST/.well-known/oauth-protected-resource/mcp' path and
contains the identical resource URI, the one allowed authorization server,
'bearer_methods_supported=["header"]', and the exact scopes below.

Missing/invalid/expired tokens receive 401 with
'WWW-Authenticate: Bearer resource_metadata=".../.well-known/oauth-protected-resource/mcp"'
and the complete required scope set. Valid tokens with insufficient scope
receive 403 plus 'error="insufficient_scope"', the complete wrapper scope set,
and the same metadata URI. The fixed authorization server publishes validated
RFC 8414 or OpenID metadata, accepts the exact RFC 8707 resource indicator, and
supports OAuth 2.1 authorization code with PKCE S256. ChatGPT Web obtains its
client ID through an explicitly selected client-ID metadata document,
pre-registration, or reviewed dynamic registration; Gateway never implements
an open registration endpoint or follows a token-selected issuer.

An introspection transport/outage/mTLS failure returns bounded 503
'ingress_auth_unavailable' with no login challenge; it is not misreported as an
invalid token. Pre-auth rate exhaustion returns 429 'quota_exceeded'. Neither
path creates an invocation row or reuses a previous active response.

Every local tool descriptor declares a top-level 'securitySchemes' array and
the compatibility mirror '_meta.securitySchemes', both generated from the same
reviewed local wrapper policy. Each contains exactly one OAuth 2 scheme with
the complete scope set for that wrapper; no anonymous alternative exists. E3
read-only descriptors set local annotations 'readOnlyHint=true',
'destructiveHint=false', and 'openWorldHint=false'. The descriptor title,
description, input/output schema, security schemes, and annotations never copy
upstream catalog metadata.

When authentication or scope is discovered in a tool-call result path, the
error result also carries the exact challenge string in
'_meta["mcp/www_authenticate"]' as a one-element array. Its resource metadata
URI, error, and required scopes match the HTTP 401/403 challenge above. The
challenge contains no token or caller-specific secret. Tests prove that first
link and later scope step-up trigger the ChatGPT authentication UI and that an
unauthorized call creates no invocation row.

### Exact E3 wrapper allowlist

Gateway-native read-only wrappers:

~~~text
harness_health
harness_task_get
harness_event_list
~~~

Coding Tools MCP VPS wrappers:

~~~text
coding_server_info
coding_check_exec_environment
coding_read_file
coding_list_dir
coding_list_files
coding_search_text
coding_git_status
coding_git_diff
coding_git_log
coding_git_show
coding_git_blame
coding_view_image
~~~

E3 excludes:

~~~text
get_default_cwd
read_output
set_default_cwd
apply_patch
exec_command
write_stdin
kill_session
request_permissions
~~~

Every wrapper fixes one upstream tool and a local argument schema. There is no
'call_tool(name, arguments)' or other arbitrary proxy. Server and environment
metadata are redacted to task-safe fields before return.

Wrapper scopes and narrowed local argument projections are:

| Wrapper group | Required scope | Accepted operation fields beyond common invocation/task assertions |
| --- | --- | --- |
| 'harness_health' | 'harness.read' | none |
| 'harness_task_get' | 'harness.read' | exact canonical task UUID |
| 'harness_event_list' | 'harness.read' | exact task UUID, nonnegative sequence cursor, limit 1..100 |
| 'coding_server_info' | 'coding.read' | none; result is a finite redacted identity/capability projection |
| 'coding_check_exec_environment' | 'coding.read' | none; result omits environment variables, secrets, and unscoped absolute paths |
| 'coding_read_file' | 'coding.read' | canonical task-relative POSIX path, start line, end line, max bytes |
| 'coding_list_dir' | 'coding.read' | canonical task-relative directory, max entries |
| 'coding_list_files' | 'coding.read' | canonical task-relative root, bounded literal/glob pattern, max results |
| 'coding_search_text' | 'coding.read' | bounded UTF-8 query, canonical relative root, bounded include glob, max results |
| 'coding_git_status' | 'coding.read' | no caller flags or cwd |
| 'coding_git_diff' | 'coding.read' | canonical optional relative path and one finite mode: worktree or staged |
| 'coding_git_log' | 'coding.read' | literal 'HEAD' or full lowercase object ID, canonical optional path, limit 1..100 |
| 'coding_git_show' | 'coding.read' | literal 'HEAD' or full lowercase object ID plus canonical optional path |
| 'coding_git_blame' | 'coding.read' | canonical relative file, literal 'HEAD' or full lowercase object ID, bounded line interval |
| 'coding_view_image' | 'coding.read' | canonical relative image path and max decoded bytes |

Common fields are canonical invocation/task UUIDs plus optional expected
catalog/policy digests; the Broker derives effect and actual digests. Git
revision values reject leading dash, abbreviations, ranges, revision operators,
and caller options. Every numeric limit is clamped by the global plan bounds.
E2's raw catalog capture must prove that each local projection can be translated
without adding upstream fields; otherwise the wrapper remains disabled and the
policy digest changes only through review.

All workspace and Git wrappers require a canonical task-relative path or use the
task's fixed workspace root. Caller-supplied cwd, absolute path outside the task
root, drive/UNC substitution, traversal, alternate stream, device path, NUL,
symlink-policy override, or cross-task session identifier is rejected before
dispatch. Gateway performs contract/path policy; Coding Tools MCP still owns the
actual filesystem and sandbox enforcement.

E3 creates a fresh or strictly task-bound outbound session. It does not use
shared default-cwd state. No session ID from one task/principal may be observed
or used by another.

## E4: separately approved mutating coding alpha

### Exact mutation allowlist

E4 first exposes two Gateway-local lifecycle writes:

~~~text
harness_task_create
harness_task_transition
~~~

They use the existing 'TaskStore' contracts and optimistic version rules and
never call Coding Tools MCP. 'harness_task_create' requires both project-level
'harness.write' and 'harness.task.create'; its token project must match the
reviewed workspace mapping, and an optional parent additionally requires exact
parent-task scope. It accepts only a deployment 'workspace_root_id' that resolves
to one fixed root; the caller cannot submit an absolute workspace path. Gateway,
not the caller or token, generates the new task UUID. Bounded title/objective
and the optional in-scope parent are the only other fields.

The create response returns the new UUID, but grants no descendant capability.
Before 'harness_task_get', 'harness_task_transition', or any coding wrapper can
use that task, ChatGPT must refresh or reauthorize and obtain a token whose task
scope contains the exact new UUID. 'harness_task_transition' requires
'harness.write', exact task scope, current expected version, and one existing
finite TaskStatus edge.
Existing storage-owned task events remain the audit authority. These
Gateway-local writes do not require the separate coding-mutation approval.
Their local descriptors publish those exact scope sets, set
'readOnlyHint=false' and 'destructiveHint=true', and request ChatGPT's
write-confirmation UI. Gateway
cannot observe or authenticate that UI action; it is defense in depth only.
The verified scope/project binding, plus exact task/parent scope where
applicable, is the complete authorization boundary for these two local tools.
This exception applies only to the separate Coding Tools human credential below.

### Durable Gateway-local write receipts

Both local wrappers require a caller-generated canonical UUID
'local_write_invocation_id'. MCP JSON-RPC IDs are never idempotency keys. The
schema-1 canonical local-write request identity contains exactly:

~~~text
local_write_schema_version
local_write_invocation_id
wrapper_name
principal_binding_hmac_key_id
principal_binding_hmac_sha256
arguments_sha256
arguments_byte_count
arguments_item_count
policy_sha256
required_scopes_sha256
required_scopes_count
required_task_scopes_sha256
required_task_scopes_count
~~~

Their compact sorted-key wrapper digest is
'local_write_request_sha256'; the digest field itself is not an input.

Actor and trace ID remain audit-only. The stable local-write principal uses the
same external HMAC keyring with domain 'harness-local-write-principal-v1'. Its
'project_create' variant contains issuer, subject, audience, client ID, and
project ID; its 'task_transition' variant contains those fields plus the exact
task UUID. Token ID, times, and observed scope superset remain ephemeral. The
canonical argument object binds workspace-root ID/title/objective/parent for
create, or task UUID/expected version/target status for transition.

The local policy also derives two sorted unique authorization arrays. The
bounded 'required_scopes_json' contains OAuth scopes; the bounded
'required_task_scopes_json' is empty for parentless create, contains exactly the
parent UUID for child create, and contains exactly the target task UUID for
transition. Their SHA-256/count pairs enter the request identity; both canonical
JSON arrays are persisted so an existing-ID call can require fresh token scope
and task-scope supersets. Scope or parent/target capability removal is denied.

The immutable result variants are exactly:

~~~text
task_created = {
  "kind": "task_created",
  "task_event_id": canonical UUID,
  "task_event_sequence": positive integer,
  "task_id": canonical UUID,
  "task_status": "created",
  "task_version": 0
}

task_transitioned = {
  "kind": "task_transitioned",
  "task_event_id": canonical UUID,
  "task_event_sequence": positive integer,
  "task_id": canonical UUID,
  "task_status": finite resulting TaskStatus,
  "task_version": positive integer
}
~~~

'GatewayLocalWriteService' depends on a private
'_GatewayLocalWriteRepository(Protocol)' rather than calling a public
'TaskStore' method inside another transaction. Its storage implementation uses
one 'BEGIN IMMEDIATE': resolve an existing local-write ID before quota or task
state checks; on an exact request/principal match return its immutable receipt;
on any mismatch fail 'idempotency_conflict'. Existing-ID authorization uses the
row's persisted HMAC key ID to recompute the stable principal HMAC and uses the
persisted required scope/task-scope arrays and policy binding, so normal key
rotation or policy-file unavailability does not hide a committed receipt. For a
new ID it validates
current authorization/quota and then atomically performs the existing task
insert or optimistic transition, writes the existing storage-owned
'task.created' or 'task.status_changed' event, and inserts the linked receipt
before commit.
Gateway generates a create task UUID only on this winning path. No response is
returned before commit and no network call occurs inside the transaction.

The result digest covers every result field. A duplicate after response loss,
restart, later task transitions, or a concurrent racing request returns that
first result without another task/event write. A new invocation ID is a new
explicit operation. Failure before commit leaves no task/event/receipt partial
state.

~~~text
LOCAL_WRITE_SCHEMA_VERSION = 1
MAX_LOCAL_WRITE_RECEIPTS_PER_PROJECT = 100_000
MAX_LOCAL_WRITE_RESULT_BYTES = 2_048
MAX_LOCAL_WRITE_REQUIRED_TASK_SCOPES = 1
MAX_LOCAL_WRITE_REQUIRED_TASK_SCOPES_JSON_BYTES = 128
~~~

E4 adds only these Coding Tools MCP wrappers:

~~~text
coding_apply_patch
coding_exec_command
coding_read_output
coding_kill_session
~~~

'coding_read_output' and 'coding_kill_session' apply only to a Gateway-owned
session created by the same task's approved 'coding_exec_command' invocation.
E4 continues to exclude:

~~~text
set_default_cwd
write_stdin
request_permissions
~~~

Gateway does not parse or reimplement shell semantics, Git, PTY, or sandboxing.
It binds and approves the exact canonical arguments and delegates execution to
Coding Tools MCP VPS.

The local mutation projections are closed:

| Wrapper | Accepted fields beyond common invocation/task assertions | Derived/forbidden fields |
| --- | --- | --- |
| 'coding_apply_patch' | one bounded UTF-8 'patch' string | workspace root is fixed by the task; no cwd, absolute root, header, permission, or policy override |
| 'coding_exec_command' | one bounded UTF-8 'command' string and integer 'timeout_ms' in 1..600000 | cwd is the fixed task root; no caller workdir, environment, login-shell flag, sandbox permission, prefix rule, stdin, shell selector, header, or session ID |
| 'coding_read_output' | Gateway 'session_handle' plus 'max_bytes' in 1..MAX_TOOL_RESULT_BYTES | no raw upstream session ID, timeout override, stdin, or header |
| 'coding_kill_session' | Gateway 'session_handle' only | no raw upstream session ID, signal, timeout, permission, or header override |

'session_handle' is a Gateway-generated canonical UUID that exposes no upstream
session bytes and conveys no authority by itself. Task, project, principal,
root, OAuth scope, approval, current session state, and sticky owner must all
match. Fields absent from this table are rejected before prepare. E2 raw catalog
review must prove each projection maps without adding caller-controlled upstream
fields.

'coding_apply_patch' and 'coding_exec_command' require ingress scope
'coding.mutate'. 'coding_read_output' and 'coding_kill_session' require
'coding.session'. Each also requires the distinct approval below; possession of
a broader OAuth scope never substitutes for that approval.

Their reviewed local descriptors never inherit upstream metadata.
'coding_apply_patch', 'coding_exec_command', and 'coding_kill_session' set
'readOnlyHint=false' and 'destructiveHint=true'; 'coding_read_output' sets
'readOnlyHint=true' and 'destructiveHint=false'. All four require the exact
OAuth security scheme above, and the three write/destructive descriptors must
trigger ChatGPT write confirmation independently of the one-use approval.

### Separate human approval domain

Every Coding Tools Broker mutating or session-control invocation requires both:

1. a valid ingress identity with task/project scope; and
2. a distinct one-use human approval credential.

The approval binds authorization UUID, invocation UUID, full
'request_sha256', the stable principal-binding HMAC derived from validated
ingress issuer/subject/audience/client/project/task, task, project,
workspace-root digest, tool/effect, exact arguments digest/counts, catalog
digest, policy/required-scope digests, expiration, high-entropy nonce, and
approver principal HMAC. It never binds one access-token ID or expiry.
Maximum lifetime is 600 seconds. It is signed/verified by a credential domain
that is separate from ingress and outbound MCP credentials and inaccessible to
Coding Tools MCP workspace execution.

A model message, caller boolean, MCP annotation, ingress bearer, or global user
delegation is not the per-invocation credential. E4's initial issuer is an
operator-controlled CLI/provider outside the coding workspace. Raw approval
credentials and signing keys are never stored or returned to ChatGPT.

Mutation uses an explicit two-call flow on the same wrapper. The first call
supplies the final invocation ID and exact arguments: Gateway durably prepares
the invocation, returns its non-secret request/catalog/policy/workspace
challenge digests with 'approval_required', and performs no dispatch. An
operator-controlled CLI obtains a credential for that exact challenge and
registers it through a separate Gateway 'ApprovalRegistrar' channel. The alpha
channel is the fixed Linux Unix-domain socket
'/run/harness-gateway/approval.sock' outside the coding workspace; it is not
TCP, MCP, a tool, or model-visible. A deployment launcher owns and validates
the entire root-owned, non-service-writable path with handle-relative no-follow
operations. The parent is mode 0750; the socket is a single-link socket inode,
owned by the Gateway UID and reviewed operator GID, mode 0660. On restart the
launcher may unlink a stale path only after 'lstat'/dirfd checks prove the exact
type, owner, group, mode, link count, and previously recorded inode; any
symlink, hard-link anomaly, mismatch, or live listener fails startup.

The Gateway receives only the validated listener, sets close-on-exec, accepts
no inherited or ancillary file descriptors, and verifies every peer's exact
configured UID/GID with 'SO_PEERCRED'. One four-byte big-endian length prefix
and one canonical JSON request are allowed per connection. Request bytes are
limited to 16384, read/whole-operation timeout to 5 seconds, concurrent
registrations to 1, and queued connections to 8. Extra frames, trailing bytes,
'SCM_RIGHTS', unknown peers, slow clients, and oversize input fail closed. The
registrar verifies the credential in memory and persists only the immutable
bounded authorization record/digests. Exactly one active authorization may
bind an invocation.

The second MCP call repeats only the same invocation ID and ephemeral arguments;
it carries no approval credential in arguments, headers, bearer claims, or
model context. Gateway re-canonicalizes the arguments, resolves the existing
prepared row before quota, requires exact digest parity, looks up the registered
authorization, and proceeds to non-consuming validation and atomic dispatch
consumption. If registration has not occurred it returns 'approval_required'
and leaves the row prepared. Prepared TTL expiry becomes 'timed_out' and never
consumes the approval.

Approval handling has two phases. Registration verifies signature and binding;
before the dispatch write transaction, Gateway verifies the persisted issue's
expiry, stable principal/request binding, a fresh active token observation with
the persisted required scopes, and current non-use without consuming it. Inside
the final dispatch 'BEGIN IMMEDIATE', it
rechecks catalog/policy, kill switch, deadline, task/workspace fence,
concurrency, state/version, and approval non-use; only then does it insert the
unique use row and CAS 'prepared -> dispatching' in the same transaction. A
pre-dispatch rejection, timeout, cancellation, quota conflict, or drift creates
no use row. The approval remains unconsumed but remains bound to that terminal
invocation and expires naturally.

### Schema 8: '0008_tool_mutation_authorization.sql'

The additive migration introduces immutable local-write receipts and
authorization issue/use/fence/reconciliation records without changing
'0001'-'0007':

~~~text
gateway_local_write_receipts
tool_mutation_authorizations
tool_mutation_authorization_uses
tool_mutation_fences
tool_mutation_reconciliations
tool_execution_sessions
~~~

'gateway_local_write_receipts' uses
'sequence INTEGER PRIMARY KEY AUTOINCREMENT' and stores the unique non-null
local-write invocation UUID/request identity, stable principal key ID/HMAC,
argument and policy digests/counts, bounded canonical required OAuth-scope and
task-scope JSON plus their digests/counts, project/task identity, exact tagged
result fields/digest, actor/trace, completion timestamp, and the linked task
event ID/sequence. It stores no token
observation or raw duplicate arguments. Unique invocation and event indexes,
immutable/no-delete triggers, exact result-tag/nullability checks, per-project
quota, FK/event parity, and canonical result-digest readiness are mandatory.
Readiness reconstructs the linked immutable task event rather than comparing a
receipt with a task row that may have transitioned later.

On every initialize/reopen, readiness parses both persisted scope arrays with
duplicate-key/value and exact canonical-form checks, re-applies all item/byte
bounds and UUID/scope grammar, recomputes each count and SHA-256, and rebuilds
'local_write_request_sha256' from all stored semantic identity fields including
the stored principal HMAC/key ID and argument/policy digests. Any noncanonical
array, bound violation, digest/count mismatch, request-identity mismatch, result
mismatch, or event-link mismatch fails closed.

~~~text
idx_gateway_local_write_receipts_project_order
ux_gateway_local_write_receipts_event
trg_gateway_local_write_receipts_insert_guard
trg_gateway_local_write_receipts_no_update
trg_gateway_local_write_receipts_no_delete
~~~

The invocation UUID and linked task event are separately unique. The project
order index is exactly '(project_id, sequence)'. Schema-8 readiness includes
these exact objects, column identities, and SQL identities.

The remaining authorization/session tables store only digests, scopes, finite
states, expiry, timestamps, registrar-channel identity, and approver/principal
HMAC identifiers. A unique use row
atomically consumes one approval
while transitioning the invocation from 'prepared' to 'dispatching'.
'tool_execution_sessions' stores no raw upstream session ID; it stores the
session digest, root invocation/task/workspace/principal bindings, sticky owner
instance HMAC, state, lease/expiry, current child-control invocation, and
terminal exit/kill/unknown digest metadata.

Every mutating 'outcome_unknown' creates an immutable task/workspace fence. New
mutation preparation fails 'replay_forbidden' while the fence is open. Only a
separately authenticated human reconciliation record may close the fence; it
never rewrites the original invocation outcome.

"One mutation per task" means at most one nonterminal mutation root
concurrently. It does not mean one mutation for the lifetime of the task. Every
later mutation still needs a new invocation and approval. While an execution
session is active, its root remains 'dispatching' and continues to occupy this
slot.

### Session rules

A Coding Tools session is bound to task, originating invocation, the
stable principal-binding HMAC, workspace-root digest,
catalog/policy digests,
sticky Gateway owner instance, and bounded expiry. Its finite state is:

~~~text
active -> exited | killed | outcome_unknown
~~~

Only the live sticky Gateway worker holds the raw upstream session ID; storage
and audit hold a digest. The originating 'coding_exec_command' invocation
remains 'dispatching' for the entire 'active' state. Its
'SESSION_ROOT_LEASE_SECONDS' is fixed in the original dispatch CAS and is never
renewed. When an active handle first returns, 'session_expires_at' is set to
'min(now + MAX_ACTIVE_SESSION_SECONDS, root_lease_expires_at -
TERMINAL_COMMIT_GRACE_SECONDS - DISPATCH_LEASE_SAFETY_SECONDS)'. A nonpositive
remainder is ambiguous and atomically terminalizes the root/session unknown and
opens the fence. Schema 8 may renew its separate short owner-heartbeat lease,
but it cannot alter the schema-7 invocation lease. The root is terminalized only
when a complete correlated result proves process exit, or a complete kill
acknowledgement proves the killed outcome.

Adapter-call occupancy is distinct from durable invocation state. The initial
'coding_exec_command' HTTP call occupies one global/task adapter-call slot.
After an active session is atomically registered, the idle remote process keeps
the mutation-root slot but no adapter-call slot. Exactly one approved
'coding_read_output' or 'coding_kill_session' child may CAS
'current_child_control_invocation' from null and occupy a live adapter-call
slot. Unrelated task calls remain serialized. Canary concurrency 1 therefore
limits simultaneous upstream network calls without deadlocking the one control
child needed by an active root.

The E4/E5 alpha runs exactly one Gateway process worker
('GATEWAY_WORKER_COUNT=1'); readiness fails for zero, more than one, an external
worker pool, or a configuration that can route a later request elsewhere. A
multiworker sticky router requires a later reviewed plan. The single worker and
the persisted owner-instance HMAC jointly ensure that only the process holding
the raw upstream session ID can accept a child.

Each completion is one 'BEGIN IMMEDIATE' transaction with all corresponding
schema-7 transitions/outcomes/events and schema-8 changes:

- non-exit read: terminalize the child 'succeeded', clear current child, keep
  session/root active, and renew only the schema-8 owner-heartbeat lease;
- observed exit: terminalize the child, session, and root 'succeeded', clear
  current child, and release the mutation root;
- confirmed kill: terminalize the child 'succeeded', session 'killed', and root
  'tool_error'/'session_killed', then clear current child;
- ambiguous child or unconfirmed kill: terminalize child/session/root
  'outcome_unknown', clear current child, and create the mutation fence;
- owner loss, process restart, session expiry, root-lease expiry, or session
  loss with no child: terminalize session/root unknown and create the fence in
  one recovery transaction.

Gateway never guesses, persists, reuses, automatically kills, or replays a raw
session ID.

~~~text
MAX_ACTIVE_SESSION_SECONDS = 600
MAX_SESSION_CHILDREN_ACTIVE = 1
SESSION_OWNER_LEASE_SECONDS = 30
SESSION_ROOT_LEASE_SECONDS = 1_260
~~~

'SESSION_ROOT_LEASE_SECONDS' must equal 'MAX_DISPATCH_LEASE_SECONDS' and must be
at least 'HARD_CALL_TIMEOUT_SECONDS + MAX_ACTIVE_SESSION_SECONDS +
CANCEL_GRACE_SECONDS + TERMINAL_COMMIT_GRACE_SECONDS +
DISPATCH_LEASE_SAFETY_SECONDS'. Startup validates both invariants.

## E5: isolated canary, release, and rollback

E5 implementation may prepare and review release artifacts under the staged
development authorization. Starting an externally reachable listener, running
the real ChatGPT/VPS canary, enabling a project, or changing live traffic is a
separate non-coding deployment operation and does not begin without its own
explicit user authorization.

~~~text
MAX_ROLLBACK_DRAIN_SECONDS = 1_320
~~~

This bound equals 'SESSION_ROOT_LEASE_SECONDS + CANCEL_GRACE_SECONDS +
TERMINAL_COMMIT_GRACE_SECONDS + DISPATCH_LEASE_SAFETY_SECONDS'. The kill switch
prevents any new claim after drain start, so every pre-existing legal lease must
expire with recovery/commit margin inside this window.

### Release order

1. E1 complete offline contract/storage/crash tests.
2. E2 mock-wire, recorded-wire, dependency, and official protocol tests.
3. Authenticated read-only live VPS catalog/server probes with zero tool
   mutation.
4. Build and hash the schema-8-compatible feature-disabled rollback binary;
   cold-start it against a copied canary database and run exact recovery/
   readiness checks before any live vertical.
5. ChatGPT Web -> Gateway -> VPS read-only vertical against an isolated scratch
   repository and database. Verify first-link OAuth, a later scope step-up,
   exact tool-scan descriptor/schema/security-scheme/annotation digest from the
   reviewed local policy, and zero upstream metadata leakage.
6. Run 50 consecutive bounded ingress operations: 40 successful read-only
   operations and 10 expected pre-dispatch rejection/fault cases. The 40
   successes cover every E3 wrapper at least twice, two ingress principals,
   two tasks, and at least 10 calls for each principal/task pair. The 10
   negatives cover unauthenticated, insufficient-scope, cross-task, path,
   catalog-drift, idempotency-conflict, pre-dispatch deadline/cancel, oversize,
   and DNS/transport fault classes. The gate requires zero unknown, auth bypass,
   catalog bypass, secret finding, readiness failure, or cross-task observation.
7. Mutation remains default-off until a separately reviewed canary window.
8. Create one scratch task with a fixed local-write ID, simulate response loss,
   recover the same durable receipt without a second task/event, reauthorize for
   the generated UUID, and transition it once with another fixed ID.
9. Prove ChatGPT write confirmation and the independent registrar approval for
   one reversible 'coding_apply_patch' and one approved noninteractive test
   command in the scratch repository.
10. Start one deliberately bounded harmless long-running command in the scratch
   repository, observe the active session through one approved
   'coding_read_output', then obtain a complete acknowledgement from one
   approved 'coding_kill_session'. Verify the single-worker route, root/child
   adapter-call slot behavior, and atomic child/session/root terminal state.
11. The scratch repository is discarded after evidence capture. Gateway never
   automatically applies a compensating mutation for an unknown outcome.
12. Only after all gates pass may the first restricted alpha be enabled for the
   user's project.

Canary global live adapter-call concurrency is 1; an idle active-session root
does not consume that network slot. Mutation is disabled by default and requires
both the deployment kill switch and task policy to be enabled.

### Immediate fence/stop conditions

Any ingress/auth scope bypass, cross-task leakage, catalog/policy integrity
failure, mutating 'outcome_unknown', secret/redaction failure,
schema/FK/readiness failure, duplicate dispatch, unclassified exception, or
result-bound bypass stops new dispatch immediately.

The kill switch:

- rejects new preparation/dispatch;
- moves unsent prepared invocations to 'rejected' with 'not_sent' proof;
- never marks a possibly sent invocation cancelled;
- lets verified read-only terminal writes complete when safe;
- fences ambiguous mutating work as 'outcome_unknown';
- performs no automatic replay, rollback command, kill, or follow-up tool call.

### Observability

Metrics and logs use only finite labels and digests/counts. Required metrics
include prepared/dispatching/terminal counts, latency, catalog drift, auth
failure class, quota rejection, outcome-unknown reason, mutation fences,
terminal-persistence failures, and readiness health. Tool names are included
only from the reviewed local policy. Raw arguments/results/errors/headers/URLs
and high-cardinality tokens or IDs are absent.

### Rollback

- Canary uses an independent database, process credential set, upstream
  session, and scratch repository.
- Rollback stops ingress, activates the kill switch, and drains for at most
  'MAX_ROLLBACK_DRAIN_SECONDS=1320', covering ordinary dispatch and active
  execution sessions. After every lease expires, recovery terminalizes each
  ambiguous call 'outcome_unknown' and creates any required mutation fence. If
  any invocation remains 'dispatching' with an unexpired or unverified lease at
  the deadline, binary replacement is blocked and the worker is not shut down.
  No call is silently cancelled or force-classified.
- Database backup/reopen, release artifact SHA-256 values, dependency lock, and
  the schema-8-compatible rollback binary hash are verified before and after
  canary. The rollback binary performs a real cold start and recovery run
  against a copied database before canary admission.
- Applied migrations are never reversed or edited. No down-migration exists.
- A rollback binary must understand the highest applied schema and run with the
  new feature disabled. A schema-6 binary is not a valid rollback target for a
  schema-7/8 database.
- The direct Coding Tools MCP VPS rescue path remains usable and does not share
  Gateway database, cwd/session, ingress token, approval secret, or process
  state.
- E5 deploys only Harness Gateway. It does not modify, restart, redeploy, or
  reconfigure production Coding Tools MCP VPS.

## Finite failure domain

'ToolFailureCode' is closed to:

~~~text
invalid_contract
invalid_tool
invalid_arguments
task_not_dispatchable
catalog_unavailable
catalog_malformed
catalog_drift
catalog_pagination_loop
protocol_version_unsupported
capability_missing
ingress_unauthenticated
ingress_forbidden
ingress_auth_unavailable
approval_required
approval_invalid
approval_expired
approval_replayed
approval_mismatch
upstream_auth_failed
token_audience_mismatch
endpoint_mismatch
dns_rejected
tls_failed
redirect_rejected
origin_rejected
session_invalid
session_expired
session_killed
quota_exceeded
concurrency_conflict
idempotency_conflict
replay_forbidden
request_timeout_before_dispatch
request_cancelled_before_dispatch
tool_error
protocol_error
response_malformed
response_id_mismatch
response_schema_invalid
input_required_unsupported
result_too_large
storage_unavailable
migration_not_ready
audit_redaction_failed
internal_bounded_error
~~~

Untrusted exception strings do not become public failure text. Errors are mapped
to finite codes and bounded redacted metadata. A redactor, serializer, catalog
parser, or audit canonicalizer failure is fail-closed.

## Failure precedence

The Gateway-local write wrappers use their dedicated read-first receipt
algorithm above after the same ingress envelope/auth prefix. The sequence below
is the Tool Broker invocation path.

Every request first performs the common identity prefix:

1. HTTP size/Host/Origin and protocol envelope bounds when ingress exists;
2. fresh token introspection plus stable principal/audience/client/project/task
   binding when applicable; defer wrapper-scope authorization until the
   existing/new branch identifies its authoritative required scope set;
3. exact wrapper and caller-owned contract validation;
4. task/project/workspace scope;
5. canonical argument digest/counts and the validated ephemeral principal
   projection;
6. lookup by 'invocation_id' before current catalog/profile/policy readiness.

An existing ID then follows a read-first branch. The Broker compares every
caller-owned field, derives the HMAC with the row's persisted key ID, compares
that key ID/HMAC with the durable row, evaluates optional
expected catalog/policy assertions against the persisted digests, and
recomputes 'request_sha256' using those persisted trusted fields and the
persisted original task version/deadline. Any mismatch is
'idempotency_conflict'. The fresh token scopes must be a superset of the row's
persisted required scopes; token ID, times, and extra scopes are ignored for
identity. A matching
'dispatching' or terminal row returns its durable receipt immediately even if
the current catalog/policy is missing or has drifted. A matching 'prepared' row
also returns immediately unless the operation explicitly requests dispatch (or
E4 approval continuation), in which case it joins the dispatch-only suffix
below. No existing-ID branch consumes row quota.

A genuinely new ID follows the create branch:

7. require current task status 'active' and capture its exact version;
8. current catalog/profile/policy readiness, trusted tool/effect/required-scope
   binding, fresh-token scope-superset authorization, and active
   principal-HMAC key ID/HMAC;
9. full canonical request digest using those trusted fields;
10. durable prepare, rechecking active task/version in the write transaction
    and computing the one-time server-derived prepared expiry.

Only explicit advancement of an exact prepared row follows the dispatch
suffix:

11. refresh and compare current catalog/policy/tool/required-scope binding with
    the persisted binding and recheck the fresh token scope superset;
12. E4 approval signature/binding/expiry validation without consumption;
13. one dispatch transaction that rechecks approval non-use, exact active task
    version, catalog/policy, kill switch, fence, row/concurrency quota,
    deadline/cancellation, state and positive adapter budget, then consumes
    approval when required and CASes dispatch;
14. adapter call outside SQLite;
15. response correlation/schema/content/bounds;
16. terminal CAS, event, outcome, and digest commit.

A failure before an invocation is durably prepared creates no invocation row.
A pre-dispatch failure after prepare becomes 'rejected', 'cancelled', or
'timed_out' with 'not_sent' proof. Any ambiguous failure after durable dispatch
becomes 'outcome_unknown'.

## Verification matrix

Every slice runs focused tests, the complete deterministic offline suite,
'compileall', 'git diff --check', exact allowlists, migration/dependency
identity, reopen/readiness/FK checks, independent audits, rollback fixtures, and
local 'git fsck --full'.

E1 must cover:

- every valid/invalid state edge and reason/proof/nullability combination;
- both exact principal-binding variants, every bound, sorted-scope canonical
  bytes for persisted wrapper requirements, stable authenticated fields,
  key-ID domain separation/retention, caller-forged binding rejection, and
  request/HMAC repeatability;
- duplicate IDs in every state, digest conflicts, concurrent duplicate/CAS,
  terminal reads during catalog unavailability/drift, server-derived expiry
  replay, prepared explicit continuation, and task mutation partial index;
- every 'TaskStatus', expected/stored task version, task-transition/prepare and
  task-transition/dispatch race, read-only receipt after terminal task state,
  and terminal worker commit after a task transition;
- crash before/after prepare, dispatch transition, adapter entry, adapter
  return, terminal transition, outcome insert, and commit;
- lease expiry, late worker fencing, restart with zero adapter calls;
- raw-argument/result/token negative storage/log scans;
- reserved-event forgery, audit schema, transition/outcome full-field digest
  chains, exact parent-event/occurred-at/actor/trace parity, ordinal gaps,
  digest-kind matrices, unknown-reason/failure pairing, and outcome/state
  mismatch;
- schema 6->7, exact objects, rollback copy, close/reopen, corruption injection;
- all fixed bounds and result canonicalization variants.

E2 must cover:

- endpoint canonicalization, DNS classes/rebinding, TLS/SNI, no proxy, no
  redirect, independent bearer and audience;
- exact legacy and modern recorded wire with no fallback;
- explicit legacy mode, separate modern discovery/pin, disabled GET/SSE/
  Last-Event-ID recovery, and no SDK 'auto' path;
- lifecycle/version/header/session handling, JSON and SSE responses;
- catalog pagination, cursor loops, duplicate JSON keys, legal noncanonical
  whitespace/key order, schema bombs, '$ref', TTL/cacheScope, credential/token
  rotation, 401/403, listChanged, lock drift, annotations, x-mcp-header
  rejection, modern missing-'ttlMs', missing-'cacheScope', and missing-both
  rejection, explicit modern 'ttlMs=0' current-gate-only behavior,
  public/private/unknown/mixed cacheScope, legacy per-dispatch relisting,
  per-page exact TTL minimum, inert icon/title/description handling, and
  output-schema validation;
- response ID/type/content/status, 'isError', every JSON-valued
  'structuredContent', malformed/truncated/oversize, 'input_required',
  timeout/cancel/session loss, and zero POST retry;
- validated-IP connect with original Host/SNI, peer-IP verification, pool
  generation expiry, and DEBUG-level SDK log secret scans;
- pinned dependency/hash/license/offline installation and SDK isolation.

E3 must cover:

- Host/Origin/reverse-proxy trust and ingress issuer/audience/scope/expiry;
- application and reverse-proxy header/body/JSON/compression limits,
  slow-header/body/idle/SSE clients, chunked oversize, pre-auth concurrency,
  connection flood, per-IP rate limits, trusted forwarded-IP handling, and a
  maximal legal Tool arguments object inside the exact envelope allowances;
- opaque-token RFC 7662 active/inactive/revoked responses, issuer/audience/
  client/azp/time/project/task/scope claims, immediate revocation, OAuth refresh
  and reauthorization, mTLS credential rotation, introspection outage/timeout,
  malicious JWT-looking bearer headers, fixed endpoint, no redirect/JWKS, and
  zero positive auth cache; every required NumericDate inequality and each
  missing/wrong-type/boundary case is explicit; OAuth scope-string and
  'task_ids' extension grammar/order/duplicate/type/count/byte boundaries are
  exhaustive;
- terminal receipt after same-principal token refresh/scope superset, rejection
  after revocation/scope removal/principal change, and proof that token ID,
  times, and current scope tuple never enter durable request/session identity;
- RFC 9728 path/resource identity, WWW-Authenticate 401/403 challenges, fixed
  authorization-server metadata, resource indicator, PKCE/client-registration
  compatibility, and real ChatGPT Web authorization;
- the pre-branch real-client profile probe, modern success, modern rejection
  stop gate, and separately reviewed legacy selection with no fallback;
- per-wrapper local 'securitySchemes' and compatibility mirror, annotations,
  descriptor digest, tool-result 'mcp/www_authenticate', first-link login, and
  scope step-up;
- no task-bound row on unauthenticated input and no token passthrough;
- exact wrapper allowlist and negative generic-proxy scan;
- path/root/session confinement and cross-task/principal isolation;
- official inbound conformance and real ChatGPT Web read-only vertical tests.

E4 must cover:

- project-level create scopes, optional parent-task scope, Gateway-generated
  UUID, no implicit descendant authority, denied new-task access before token
  refresh, and successful exact-task reauthorization/transition afterward;
- local-write commit-then-response-loss recovery, concurrent duplicate, restart
  duplicate, exact first-result replay after later task transitions, same-ID
  argument/principal/tool conflict, new-ID explicit repeat, task/event/receipt
  atomic rollback, OAuth/task-scope removal, scope step-up, active-HMAC-key
  rotation with persisted-key replay after restart, quotas, event linkage,
  sequence monotonicity, both canonical scope-array/count/digest checks,
  reconstructed local request/result digests, and corruption checks;
- approval signature, binding, expiry, replay, mismatch, and atomic consumption;
- prepare then same-principal OAuth refresh then approval/dispatch, plus active
  session read/kill after refresh, while client/project/task/subject changes
  remain rejected;
- first-call prepare/challenge, OS-ACL registrar isolation, zero credential in
  MCP/model context, same-invocation credential-free resubmission,
  non-consuming prevalidation, and no use row on every not-sent failure;
- registrar path/type/owner/mode/inode/stale-socket checks, no-follow and
  close-on-exec behavior, 'SO_PEERCRED' UID/GID allow/deny cases, frame/size/
  timeout/concurrency bounds, and ancillary-descriptor rejection;
- exact mutation parameter projections and rejection of cwd/environment/login/
  permission/stdin/header/raw-session-ID overrides;
- one nonterminal mutation per task, TOCTOU, late worker, fence creation;
- every ambiguous post-dispatch result mapping to unknown and zero replay;
- fixed nonrenewable root lease, separate session heartbeat, live adapter-call
  slot transfer, exact-one-worker readiness, persistent active-session/root
  occupancy, child serialization, each atomic child/session/root/fence matrix,
  confirmed exit/kill, restart/loss, reconciliation, and disabled tools;
- canary-only apply-patch/command evidence with no production workspace impact.

E5 must cover:

- isolated credentials/database/repository/session;
- exact 40-success/10-negative multi-wrapper/principal/task gate and
  mutation-default-off proof;
- real ChatGPT first-link/scope-step-up behavior, exact local tool-scan digest,
  local-write response-loss receipt recovery, write confirmation, registrar
  approval, and an active session exercised through read-output plus confirmed
  kill;
- kill-switch and 1320-second active-session drain behavior at every
  transaction/network boundary;
- zero secret/duplicate/unauthorized/catalog-bypass findings;
- pre-canary hashed schema-8-compatible rollback binary, copied-database cold
  start/recovery, no down-migration, backup/reopen, and rescue path;
- metrics/alerts for unknown, auth, drift, quota, readiness, and fences.

## Explicit non-goals

This plan does not add an LLM provider, model adapter, prompt loop, autonomous
planner, result-driven continuation, second primary Agent, Hermes/Pi runtime,
V4 delegation, embeddings, vector search, arbitrary plugin loading, generic MCP
proxy, alternate coding backend, local shell/file/Git implementation, dynamic
permission escalation, production Coding Tools MCP modification, or experiment
reference.

E5 may release Harness Gateway only after the accepted gates. It never changes
the Coding Tools MCP VPS service itself.

## Review and activation handoff

ChatGPT Web accepted exact E0 plan candidate
'3e7c03438962ff6299b7a4f2f3d978619e0a74a8' under matching request
'plan-review-post-v3-e0-fix1-3e7c03438962-1'. The prior
'modern-cache-hints-must-be-required' finding is closed, and the final review
reports no P0, P1, or P2 findings. This linear documentation-only closeout
records that acceptance. Its own not-yet-created commit identity is omitted
and will be supplied externally for exact-SHA review.

~~~text
change_origin: codex-bootstrap
closeout_scope: documentation-only
required_planning_base: 3a5cb39c2d7cd72272a10ce06079eb3d65146eb6
closeout_required_parent: 3e7c03438962ff6299b7a4f2f3d978619e0a74a8
branch: task/post-v3-execution-plane-plan
plan_scope: post-v3-execution-plane-e0-through-e5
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
implementation_authorized: staged-e1-through-e5-under-exact-review-gates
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
remaining_work: exact closeout review and a separately authorized permanent-ref operation
next_slice_after_closeout: e1-transport-free-tool-broker
next_action: submit the externally reported exact closeout SHA for ChatGPT Web review; do not move refs or begin E1 before closeout acceptance and permanent-ref normalization
~~~

Only after exact closeout acceptance may a matching explicit user authorization
activate the separate atomic permanent-ref fast-forward that completes E0. The
delegated staged development authorization activates E1 preparation only after
that accepted base is remotely verified. The same exact-review/closeout and
separately authorized permanent-ref rule repeats for E2, E3, E4, and the E5
release candidate. Actual E5 canary/deployment is a separately authorized
non-coding operation. V4 remains unactivated.
