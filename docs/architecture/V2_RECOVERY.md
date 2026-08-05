# V2.3 Exact-reference Recovery

V2.3 adds deterministic cross-session recovery for an already-built schema-1,
schema-2, or schema-3 `ContextPacket`. It is accepted on review branch
`task/v2-cross-session-recovery` from the exact documentation closeout
`23653056b053c76496fbff68824c13fdb0d48300` at implementation commit
`b4166d30e9190f98c9210266c007f0f0e37e045b`. The documentation-only closeout
`aa78b7104adc117a4e2852aab3509093daa0c07f` is accepted; the current
`main`, `stable`, and `bootstrap/codex` state is the later post-closeout
synchronization `9e55d3ba9503e4e2531c0e3514191632dcb5fc62`. No experiment
reference or deployment was created.

## Boundary

`RecoveryService` exposes four explicit operations:

- `capture_context(RecoveryCaptureRequest)`
- `list_recoverable_tasks(RecoverableTaskListRequest)`
- `list_manifests(RecoveryManifestListRequest)`
- `recover_context(RecoverContextRequest)`

The Harness remains model-free. Capture receives a packet built by an existing
ContextService operation; recovery requires an explicit manifest UUID and
returns the exact packet bytes. It does not choose a latest manifest, rebuild a
selection, call FTS, read live Skill roots, read the workspace, invoke a model,
resume an Agent loop, or continue a task automatically.

## Contracts and integrity

Recovery manifests use independent `RECOVERY_MANIFEST_SCHEMA_VERSION = 1`.
The existing ContextPacket schema versions 1, 2, and 3 and their canonical
bytes remain unchanged. Each manifest contains the task snapshot identity,
workspace-root digest, event count/watermark, ordered item references,
complete omission metadata, packet digest, audit-event identity, and a
canonical manifest SHA-256 digest.

Capture revalidates the operation task, the current nonterminal TaskRecord, the
complete task-scoped event horizon, exact immutable Memory revisions, and exact
Skill observations/snapshots in one write transaction. The audit event is
inserted before the final manifest digest so its SQLite sequence is bound into
the digest without a cycle. A second capture of a stale packet observes the
new audit event and fails with `snapshot_drift`.

Recovery uses one deferred read transaction. It validates the persisted task
snapshot and current TaskRecord transition relationship, manifest and audit
digests, the bounded first 1,001 task-event prefix, every included event rank,
and exact Memory/Skill source identities before reconstructing the original
packet factory. Failure codes distinguish manifest, audit, event-horizon,
reference, omission-anchor, task-snapshot, and packet-digest corruption.

## Schema 4

`0004_recovery.sql` is additive and leaves `0001_core.sql`,
`0002_memory.sql`, and `0003_skill_snapshots.sql` byte-identical. It adds only:

- `recovery_task_snapshots`
- `recovery_manifests`
- `recovery_manifest_references`
- `recovery_manifest_omissions`

Recovery rows are append-only with restrictive foreign keys, bounded checks,
six named secondary indexes, and twelve immutable/insert-validation triggers.
The 0004 DDL, migration record, Memory/Skill readiness prerequisites, and
recovery schema/history readiness execute in one migration transaction, so a
failed schema-3-to-4 upgrade leaves schema 3 without recovery objects. Readiness
also compares the exact persisted recovery object definitions and rejects extra
recovery-owned objects.
Only the mutable task item is duplicated. Event, Memory, and Skill content is
resolved from existing immutable rows; no source content is copied into a
manifest.

## Verification

The accepted implementation's local CPython 3.14 run passes the
complete deterministic suite (`255` tests, one existing Windows directory-link
privilege skip), `python -m compileall -q src tests`, and `git diff --check`.
The focused recovery suite has 23 tests covering contract/order rules,
schema-2/3 roundtrips, 1,001-event boundaries, cursor continuation and scope,
capture/reopen/recover, stale and skipped-prefix rejection, migration rollback,
trigger guards, audit/reference corruption, finite task errors, watermark/digest
parity, orphan snapshots, and recovery namespace inventory.
ChatGPT Web accepted the exact implementation with no P0, P1, or P2 findings.
The documentation-only closeout `aa78b7104adc117a4e2852aab3509093daa0c07f`
was accepted; the permanent refs subsequently received the state
synchronization `9e55d3ba9503e4e2531c0e3514191632dcb5fc62`. Deployment remains
disabled.
