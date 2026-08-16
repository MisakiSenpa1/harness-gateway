from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway.authority import AuthorityService, OfflineTrustedAuthorityProvider
from harness_gateway.core.contracts import (
    EXPECTED_EMPTY_HEAD_SHA256,
    AuthorityAction,
    AuthorityBinding,
    AuthorityChangeRequest,
    AuthorityEvidence,
    AuthorityHeadSnapshot,
    AuthorityResourceKind,
    TaskCapability,
    TaskCapabilityGrant,
    ToolAuthorizationBlock,
    ToolAuthorizationInternalReason,
    ToolAuthorizationPublicReason,
    authority_evidence_comparison_sha256,
    authority_evidence_id_sha256,
    capture_authority_time,
    operation_task_resource_sha256,
    task_capability_grant_facts,
    MigrationError,
    StorageError,
    ValidationError,
    PrincipalBindingObservation,
    compute_principal_binding_observation_sha256,
    compute_trusted_principal_binding_equality_sha256,
)
from harness_gateway.storage import SQLiteStorage


SCHEMA7_TABLES = {
    "task_capability_lease_versions",
    "task_capability_lease_heads",
    "task_capability_transitions",
    "authority_receipts",
    "authority_expiry_observations",
    "authority_evidence_observations",
    "principal_binding_observations",
    "authority_time_high_water",
    "task_authorization_decisions",
    "tool_admission_decisions",
    "authority_block_audits",
    "containment_requests",
    "containment_attempts",
    "tool_invocations",
    "tool_invocation_transitions",
    "tool_invocation_outcomes",
    "tool_dispatch_claims",
}

SCHEMA8_INDEXES_MATCHING_SCHEMA7_PREFIXES = {
    "idx_tool_mutation_fences_scope_order",
    "idx_tool_mutation_reconciliations_time",
    "ux_tool_mutation_reconciliations_provider_nonce",
}

SCHEMA8_TRIGGERS_MATCHING_SCHEMA7_PREFIXES = {
    "trg_tool_invocation_outcomes_schema8_mutation_fence_parity",
    "trg_tool_invocations_schema8_mutation_guard",
    "trg_tool_mutation_fences_insert_guard",
    "trg_tool_mutation_fences_no_delete",
    "trg_tool_mutation_fences_no_update",
    "trg_tool_mutation_reconciliations_insert_guard",
    "trg_tool_mutation_reconciliations_no_delete",
    "trg_tool_mutation_reconciliations_no_update",
    "trg_tool_mutation_reconciliations_parent_parity",
}

TASK_ID = "11111111-1111-4111-8111-111111111111"
EVENT_ID = "22222222-2222-4222-8222-222222222222"
RECEIPT_ID = "33333333-3333-4333-8333-333333333333"
LEASE_VERSION_ID = "44444444-4444-4444-8444-444444444444"
TRANSITION_ID = "55555555-5555-4555-8555-555555555555"
LEASE_FAMILY_ID = "66666666-6666-4666-8666-666666666666"
EXPIRY_EVENT_ID = "77777777-7777-4777-8777-777777777777"
EXPIRY_OBSERVATION_ID = "88888888-8888-4888-8888-888888888888"
EXPIRY_TRANSITION_ID = "99999999-9999-4999-8999-999999999999"
TIMESTAMP = "2026-08-14T00:00:00.000000Z"
OFFLINE_VERIFY_KEY = b"storage-provider-verify-key-1".ljust(32, b"1")
OFFLINE_VERIFY_KEY_2 = b"storage-provider-verify-key-2".ljust(32, b"2")


def _binding() -> AuthorityBinding:
    return AuthorityBinding(
        project_id="test-project",
        operation_task_id=TASK_ID,
        stable_principal_binding_id="test-principal",
        principal_binding_hmac_key_id="test-hmac-key",
        principal_binding_hmac_sha256="1" * 64,
        execution_target_id="offline-fake",
        workspace_root_sha256="2" * 64,
    )


def _task_read_grants() -> tuple[TaskCapabilityGrant, ...]:
    return (
        TaskCapabilityGrant(
            capability=TaskCapability.TASK_READ,
            resource_kind=AuthorityResourceKind.OPERATION_TASK,
            resource_identity_digest=operation_task_resource_sha256(TASK_ID),
        ),
    )


def _task_write_grants() -> tuple[TaskCapabilityGrant, ...]:
    return (
        TaskCapabilityGrant(
            capability=TaskCapability.TASK_WRITE,
            resource_kind=AuthorityResourceKind.OPERATION_TASK,
            resource_identity_digest=operation_task_resource_sha256(TASK_ID),
        ),
    )


def _canonical_json_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _provider_issue_presentation(
    *,
    receipt_id: str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    nonce: bytes = b"p" * 32,
    evidence_issued_at: str = TIMESTAMP,
    evidence_expires_at: str = "2026-08-14T01:00:00.000000Z",
) -> tuple[bytes, str]:
    binding = _binding()
    grants, _, grants_sha256, grants_count = task_capability_grant_facts(
        _task_read_grants()
    )
    nonce_sha256 = hashlib.sha256(nonce).hexdigest()
    evidence_id = authority_evidence_id_sha256(
        provider_id="offline-provider",
        provider_key_id="offline-key-1",
        action=AuthorityAction.ISSUE,
        lease_family_id=LEASE_FAMILY_ID,
        expected_head_transition_sha256=EXPECTED_EMPTY_HEAD_SHA256,
        project_id=binding.project_id,
        operation_task_id=binding.operation_task_id,
        stable_principal_binding_id=binding.stable_principal_binding_id,
        principal_binding_hmac_key_id=binding.principal_binding_hmac_key_id,
        principal_binding_hmac_sha256=binding.principal_binding_hmac_sha256,
        execution_target_id=binding.execution_target_id,
        workspace_root_sha256=binding.workspace_root_sha256,
        proposed_grants_sha256=grants_sha256,
        proposed_grants_count=grants_count,
        evidence_issued_at=evidence_issued_at,
        evidence_expires_at=evidence_expires_at,
        nonce_sha256=nonce_sha256,
    )
    receipt = {
        "receipt_id": receipt_id,
        "action": AuthorityAction.ISSUE.value,
        "lease_family_id": LEASE_FAMILY_ID,
        "expected_head_transition_sha256": EXPECTED_EMPTY_HEAD_SHA256,
        "binding": {
            "project_id": binding.project_id,
            "operation_task_id": binding.operation_task_id,
            "stable_principal_binding_id": binding.stable_principal_binding_id,
            "principal_binding_hmac_key_id": (
                binding.principal_binding_hmac_key_id
            ),
            "principal_binding_hmac_sha256": (
                binding.principal_binding_hmac_sha256
            ),
            "execution_target_id": binding.execution_target_id,
            "workspace_root_sha256": binding.workspace_root_sha256,
        },
        "proposed_grants": [grant.canonical_value for grant in grants],
        "evidence_issued_at": evidence_issued_at,
        "evidence_expires_at": evidence_expires_at,
        "evidence_id_sha256": evidence_id,
        "nonce_hex": nonce.hex(),
        "external_reference": None,
    }
    signature_preimage = {
        "schema_version": 1,
        "digest_domain": (
            "harness.gateway.authority.offline-presentation-signature.v1"
        ),
        "provider_id": "offline-provider",
        "provider_key_id": "offline-key-1",
        "signature_algorithm": "hmac-sha256",
        "receipt": receipt,
    }
    signature = hmac.new(
        OFFLINE_VERIFY_KEY,
        _canonical_json_bytes(signature_preimage),
        hashlib.sha256,
    ).hexdigest()
    envelope = {
        "schema_version": 1,
        "digest_domain": "harness.gateway.authority.offline-presentation.v1",
        "provider_id": "offline-provider",
        "provider_key_id": "offline-key-1",
        "signature_algorithm": "hmac-sha256",
        "receipt": receipt,
        "signature_sha256": signature,
    }
    return _canonical_json_bytes(envelope), receipt_id


def _provider_rotation_presentation(
    current_head: AuthorityHeadSnapshot,
    *,
    old_binding: AuthorityBinding,
    new_binding: AuthorityBinding,
) -> bytes:
    trusted_equality = compute_trusted_principal_binding_equality_sha256(
        lease_family_id=LEASE_FAMILY_ID,
        binding=new_binding,
        old_provider_id="offline-provider",
        old_provider_key_id="offline-key-1",
        old_principal_binding_hmac_key_id=(
            old_binding.principal_binding_hmac_key_id
        ),
        old_principal_binding_hmac_sha256=(
            old_binding.principal_binding_hmac_sha256
        ),
        new_provider_id="offline-provider-2",
        new_provider_key_id="offline-key-2",
        new_principal_binding_hmac_key_id=(
            new_binding.principal_binding_hmac_key_id
        ),
        new_principal_binding_hmac_sha256=(
            new_binding.principal_binding_hmac_sha256
        ),
        current_head=current_head,
    )
    rotation = {
        "observation_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        "lease_family_id": LEASE_FAMILY_ID,
        "binding": {
            "project_id": new_binding.project_id,
            "operation_task_id": new_binding.operation_task_id,
            "stable_principal_binding_id": (
                new_binding.stable_principal_binding_id
            ),
            "principal_binding_hmac_key_id": (
                new_binding.principal_binding_hmac_key_id
            ),
            "principal_binding_hmac_sha256": (
                new_binding.principal_binding_hmac_sha256
            ),
            "execution_target_id": new_binding.execution_target_id,
            "workspace_root_sha256": new_binding.workspace_root_sha256,
        },
        "old_provider_id": "offline-provider",
        "old_provider_key_id": "offline-key-1",
        "old_principal_binding_hmac_key_id": (
            old_binding.principal_binding_hmac_key_id
        ),
        "old_principal_binding_hmac_sha256": (
            old_binding.principal_binding_hmac_sha256
        ),
        "new_provider_id": "offline-provider-2",
        "new_provider_key_id": "offline-key-2",
        "new_principal_binding_hmac_key_id": (
            new_binding.principal_binding_hmac_key_id
        ),
        "new_principal_binding_hmac_sha256": (
            new_binding.principal_binding_hmac_sha256
        ),
        "expected_current_head": current_head.canonical_value,
        "trusted_equality_claim_sha256": trusted_equality,
        "evidence_issued_at": TIMESTAMP,
        "evidence_expires_at": "2026-08-14T01:00:00.000000Z",
        "nonce_hex": (b"r" * 32).hex(),
    }
    signature_preimage = {
        "schema_version": 1,
        "digest_domain": (
            "harness.gateway.authority."
            "offline-principal-binding-rotation-signature.v1"
        ),
        "provider_id": "offline-provider",
        "provider_key_id": "offline-key-1",
        "signature_algorithm": "hmac-sha256",
        "rotation": rotation,
    }
    signature = hmac.new(
        OFFLINE_VERIFY_KEY,
        _canonical_json_bytes(signature_preimage),
        hashlib.sha256,
    ).hexdigest()
    return _canonical_json_bytes(
        {
            "schema_version": 1,
            "digest_domain": (
                "harness.gateway.authority."
                "offline-principal-binding-rotation.v1"
            ),
            "provider_id": "offline-provider",
            "provider_key_id": "offline-key-1",
            "signature_algorithm": "hmac-sha256",
            "rotation": rotation,
            "signature_sha256": signature,
        }
    )


def _change(
    *,
    action: AuthorityAction,
    lease_family_id: str,
    expected_head_transition_sha256: str,
    proposed_grants: tuple[TaskCapabilityGrant, ...],
    effective_at: str,
    evidence_expires_at: str,
    requested_lease_expires_at: str | None,
    nonce_digit: str,
    current: object | None,
) -> AuthorityChangeRequest:
    binding = _binding()
    _, _, proposed_sha256, proposed_count = task_capability_grant_facts(
        proposed_grants
    )
    evidence_id_sha256 = authority_evidence_id_sha256(
        provider_id="test-provider",
        provider_key_id="test-provider-key",
        action=action,
        lease_family_id=lease_family_id,
        expected_head_transition_sha256=expected_head_transition_sha256,
        project_id=binding.project_id,
        operation_task_id=binding.operation_task_id,
        stable_principal_binding_id=binding.stable_principal_binding_id,
        principal_binding_hmac_key_id=binding.principal_binding_hmac_key_id,
        principal_binding_hmac_sha256=binding.principal_binding_hmac_sha256,
        execution_target_id=binding.execution_target_id,
        workspace_root_sha256=binding.workspace_root_sha256,
        proposed_grants_sha256=proposed_sha256,
        proposed_grants_count=proposed_count,
        evidence_issued_at=effective_at,
        evidence_expires_at=evidence_expires_at,
        nonce_sha256=nonce_digit * 64,
    )
    comparison_sha256 = authority_evidence_comparison_sha256(
        provider_id="test-provider",
        provider_key_id="test-provider-key",
        evidence_id_sha256=evidence_id_sha256,
        nonce_sha256=nonce_digit * 64,
        presented_bytes_sha256="f" * 64,
        action=action,
        lease_family_id=lease_family_id,
        expected_head_transition_sha256=expected_head_transition_sha256,
        project_id=binding.project_id,
        operation_task_id=binding.operation_task_id,
        stable_principal_binding_id=binding.stable_principal_binding_id,
        principal_binding_hmac_key_id=binding.principal_binding_hmac_key_id,
        principal_binding_hmac_sha256=binding.principal_binding_hmac_sha256,
        execution_target_id=binding.execution_target_id,
        workspace_root_sha256=binding.workspace_root_sha256,
        proposed_grants_sha256=proposed_sha256,
        proposed_grants_count=proposed_count,
        evidence_issued_at=effective_at,
        evidence_expires_at=evidence_expires_at,
    )
    evidence = AuthorityEvidence(
        provider_id="test-provider",
        provider_key_id="test-provider-key",
        receipt_id=f"33333333-3333-4333-8333-33333333333{nonce_digit}",
        action=action,
        lease_family_id=lease_family_id,
        expected_head_transition_sha256=expected_head_transition_sha256,
        binding=binding,
        proposed_grants=proposed_grants,
        evidence_issued_at=effective_at,
        evidence_expires_at=evidence_expires_at,
        evidence_id_sha256=evidence_id_sha256,
        nonce_sha256=nonce_digit * 64,
        presented_bytes_sha256="f" * 64,
        presented_receipt_sha256="d" * 64,
        presented_comparison_sha256=comparison_sha256,
    )
    current_lease, current_head = (None, None) if current is None else current
    return AuthorityChangeRequest(
        evidence=evidence,
        actor="test-authority",
        trace_id="test-trace",
        effective_authority_at=effective_at,
        current_head=current_head,
        current_lease=current_lease,
        requested_lease_expires_at=requested_lease_expires_at,
    )


def _with_presented_digest(
    change: AuthorityChangeRequest, presented_bytes_sha256: str
) -> AuthorityChangeRequest:
    evidence = change.evidence
    _, _, proposed_sha256, proposed_count = task_capability_grant_facts(
        evidence.proposed_grants
    )
    comparison = authority_evidence_comparison_sha256(
        provider_id=evidence.provider_id,
        provider_key_id=evidence.provider_key_id,
        evidence_id_sha256=evidence.evidence_id_sha256,
        nonce_sha256=evidence.nonce_sha256,
        presented_bytes_sha256=presented_bytes_sha256,
        action=evidence.action,
        lease_family_id=evidence.lease_family_id,
        expected_head_transition_sha256=evidence.expected_head_transition_sha256,
        project_id=evidence.binding.project_id,
        operation_task_id=evidence.binding.operation_task_id,
        stable_principal_binding_id=evidence.binding.stable_principal_binding_id,
        principal_binding_hmac_key_id=evidence.binding.principal_binding_hmac_key_id,
        principal_binding_hmac_sha256=evidence.binding.principal_binding_hmac_sha256,
        execution_target_id=evidence.binding.execution_target_id,
        workspace_root_sha256=evidence.binding.workspace_root_sha256,
        proposed_grants_sha256=proposed_sha256,
        proposed_grants_count=proposed_count,
        evidence_issued_at=evidence.evidence_issued_at,
        evidence_expires_at=evidence.evidence_expires_at,
    )
    return replace(
        change,
        evidence=replace(
            evidence,
            presented_bytes_sha256=presented_bytes_sha256,
            presented_comparison_sha256=comparison,
        ),
    )


def _insert(connection: sqlite3.Connection, table: str, values: dict[str, object]) -> None:
    columns = ", ".join(values)
    placeholders = ", ".join("?" for _ in values)
    connection.execute(
        f"INSERT INTO {table} ({columns}) VALUES ({placeholders})",
        tuple(values.values()),
    )


def _apply_change(
    storage: SQLiteStorage,
    change: AuthorityChangeRequest,
    *,
    source_now: str | None = None,
    trusted_clock: object | None = None,
):
    if (source_now is None) == (trusted_clock is None):
        raise AssertionError("test must supply exactly one clock source")
    clock = trusted_clock
    if clock is None:
        clock = lambda: source_now
    return storage._apply_authority_change(
        change.evidence,
        requested_lease_expires_at=change.requested_lease_expires_at,
        actor=change.actor,
        trace_id=change.trace_id,
        trusted_clock=clock,
    )


def _insert_task(connection: sqlite3.Connection) -> None:
    _insert(
        connection,
        "tasks",
        {
            "task_id": TASK_ID,
            "workspace_root": "C:/workspace",
            "title": "schema-7 migration test",
            "objective": "exercise exact lifecycle ordering",
            "parent_task_id": None,
            "status": "active",
            "version": 0,
            "created_at": TIMESTAMP,
            "updated_at": TIMESTAMP,
        },
    )


def _insert_event(
    connection: sqlite3.Connection,
    *,
    event_id: str = EVENT_ID,
    event_type: str = "authority.lifecycle_transitioned",
) -> int:
    cursor = connection.execute(
        """
        INSERT INTO harness_events (
            event_id, task_id, event_type, actor, trace_id, parent_event_id,
            payload_json, occurred_at, schema_version
        ) VALUES (?, ?, ?, 'test', 'trace', NULL, '{}', ?, 1)
        """,
        (event_id, TASK_ID, event_type, TIMESTAMP),
    )
    return int(cursor.lastrowid)


def _insert_issue_receipt(
    connection: sqlite3.Connection,
    event_sequence: int,
    *,
    evidence_id_sha256: str = "6" * 64,
    provider_key_id: str = "test-key",
    nonce_sha256: str = "7" * 64,
) -> None:
    _insert(
        connection,
        "authority_receipts",
        {
            "receipt_id": RECEIPT_ID,
            "receipt_schema_version": 1,
            "provider_id": "test-provider",
            "provider_key_id": provider_key_id,
            "action": "issue",
            "lease_family_id": LEASE_FAMILY_ID,
            "expected_head_transition_sha256": "0" * 64,
            "project_id": "test-project",
            "operation_task_id": TASK_ID,
            "stable_principal_binding_id": "test-principal",
            "principal_binding_hmac_key_id": "test-hmac-key",
            "principal_binding_hmac_sha256": "1" * 64,
            "execution_target_id": "offline-fake",
            "workspace_root_sha256": "2" * 64,
            "prior_selected_grants_json": "[]",
            "prior_selected_grants_sha256": "3" * 64,
            "prior_selected_grants_count": 0,
            "prior_effective_grants_json": "[]",
            "prior_effective_grants_sha256": "3" * 64,
            "prior_effective_grants_count": 0,
            "result_selected_grants_json": '["harness.task.read"]',
            "result_selected_grants_sha256": "4" * 64,
            "result_selected_grants_count": 1,
            "result_effective_grants_json": '["harness.task.read"]',
            "result_effective_grants_sha256": "4" * 64,
            "result_effective_grants_count": 1,
            "proposed_grants_json": '["harness.task.read"]',
            "proposed_grants_sha256": "4" * 64,
            "proposed_grants_count": 1,
            "old_lease_sha256": None,
            "new_lease_sha256": "5" * 64,
            "result_selected_lease_sha256": "5" * 64,
            "source_now": TIMESTAMP,
            "authority_time_high_water_before": TIMESTAMP,
            "effective_authority_at": TIMESTAMP,
            "authority_time_high_water_after": TIMESTAMP,
            "authority_time_version": 1,
            "evidence_issued_at": TIMESTAMP,
            "evidence_expires_at": "2026-08-14T01:00:00.000000Z",
            "evidence_id_sha256": evidence_id_sha256,
            "nonce_sha256": nonce_sha256,
            "presented_bytes_sha256": "8" * 64,
            "evidence_comparison_sha256": "9" * 64,
            "consumption_outcome": "accepted_once",
            "authority_transition_id": TRANSITION_ID,
            "authority_audit_event_id": EVENT_ID,
            "authority_audit_event_sequence": event_sequence,
            "external_reference": None,
            "receipt_sha256": "a" * 64,
        },
    )


def _insert_issue_lease(connection: sqlite3.Connection) -> None:
    _insert(
        connection,
        "task_capability_lease_versions",
        {
            "lease_version_id": LEASE_VERSION_ID,
            "lease_schema_version": 1,
            "lease_family_id": LEASE_FAMILY_ID,
            "lease_version": 1,
            "project_id": "test-project",
            "operation_task_id": TASK_ID,
            "stable_principal_binding_id": "test-principal",
            "principal_binding_hmac_key_id": "test-hmac-key",
            "principal_binding_hmac_sha256": "1" * 64,
            "execution_target_id": "offline-fake",
            "workspace_root_sha256": "2" * 64,
            "grants_json": '["harness.task.read"]',
            "grants_sha256": "4" * 64,
            "grants_count": 1,
            "issued_at": TIMESTAMP,
            "not_before": TIMESTAMP,
            "expires_at": "2026-08-14T01:00:00.000000Z",
            "receipt_id": RECEIPT_ID,
            "previous_lease_sha256": None,
            "lease_sha256": "5" * 64,
        },
    )


def _insert_issue_transition(connection: sqlite3.Connection, event_sequence: int) -> None:
    _insert(
        connection,
        "task_capability_transitions",
        {
            "transition_id": TRANSITION_ID,
            "transition_schema_version": 1,
            "sequence": 1,
            "lease_family_id": LEASE_FAMILY_ID,
            "operation_task_id": TASK_ID,
            "head_ordinal": 0,
            "from_head_kind": None,
            "to_head_kind": "active",
            "action": "issue",
            "expected_head_json": "{}",
            "expected_head_sha256": "0" * 64,
            "result_head_json": "{}",
            "result_head_sha256": "b" * 64,
            "selected_lease_version_id": LEASE_VERSION_ID,
            "selected_lease_sha256": "5" * 64,
            "receipt_id": RECEIPT_ID,
            "expiry_observation_id": None,
            "source_now": TIMESTAMP,
            "authority_time_high_water_before": TIMESTAMP,
            "effective_authority_at": TIMESTAMP,
            "authority_time_high_water_after": TIMESTAMP,
            "authority_time_version": 1,
            "actor": "test",
            "trace_id": "trace",
            "event_id": EVENT_ID,
            "event_sequence": event_sequence,
            "previous_sha256": None,
            "transition_sha256": "c" * 64,
        },
    )


def _insert_issue_head(connection: sqlite3.Connection) -> None:
    _insert(
        connection,
        "task_capability_lease_heads",
        {
            "lease_family_id": LEASE_FAMILY_ID,
            "head_schema_version": 1,
            "project_id": "test-project",
            "operation_task_id": TASK_ID,
            "stable_principal_binding_id": "test-principal",
            "execution_target_id": "offline-fake",
            "workspace_root_sha256": "2" * 64,
            "selected_lease_version_id": LEASE_VERSION_ID,
            "selected_lease_sha256": "5" * 64,
            "selected_lease_version": 1,
            "head_kind": "active",
            "head_ordinal": 0,
            "head_transition_id": TRANSITION_ID,
            "head_transition_sha256": "c" * 64,
            "updated_at": TIMESTAMP,
        },
    )


def _insert_expiry_observation(
    connection: sqlite3.Connection, event_sequence: int
) -> None:
    _insert(
        connection,
        "authority_expiry_observations",
        {
            "observation_id": EXPIRY_OBSERVATION_ID,
            "observation_schema_version": 1,
            "lease_family_id": LEASE_FAMILY_ID,
            "operation_task_id": TASK_ID,
            "expected_head_json": "{}",
            "expected_head_sha256": "b" * 64,
            "result_head_json": "{}",
            "result_head_sha256": "d" * 64,
            "prior_selected_grants_json": '["harness.task.read"]',
            "prior_selected_grants_sha256": "4" * 64,
            "prior_selected_grants_count": 1,
            "prior_effective_grants_json": '["harness.task.read"]',
            "prior_effective_grants_sha256": "4" * 64,
            "prior_effective_grants_count": 1,
            "result_selected_grants_json": '["harness.task.read"]',
            "result_selected_grants_sha256": "4" * 64,
            "result_selected_grants_count": 1,
            "result_effective_grants_json": "[]",
            "result_effective_grants_sha256": "3" * 64,
            "result_effective_grants_count": 0,
            "expired_lease_sha256": "5" * 64,
            "source_now": "2026-08-14T01:00:00.000000Z",
            "authority_time_high_water_before": TIMESTAMP,
            "effective_authority_at": "2026-08-14T01:00:00.000000Z",
            "authority_time_high_water_after": "2026-08-14T01:00:00.000000Z",
            "authority_time_version": 2,
            "observation_ordinal": 0,
            "previous_sha256": None,
            "authority_transition_id": EXPIRY_TRANSITION_ID,
            "authority_audit_event_id": EXPIRY_EVENT_ID,
            "authority_audit_event_sequence": event_sequence,
            "observation_sha256": "e" * 64,
        },
    )


class AuthorityStorageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temporary_directory.name) / "harness.db"

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def test_schema7_inventory_survives_schema8_and_denials_remain_digest_only(
        self,
    ) -> None:
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        self.assertEqual(8, storage.schema_version())
        storage.close()

        with closing(sqlite3.connect(self.database_path)) as connection:
            rows = connection.execute(
                "SELECT name FROM sqlite_schema WHERE type='table'"
            ).fetchall()
            table_names = {str(row[0]) for row in rows}
            self.assertTrue(SCHEMA7_TABLES.issubset(table_names))
            index_names = {
                str(row[0])
                for row in connection.execute(
                    """
                    SELECT name FROM sqlite_schema
                    WHERE type='index' AND sql IS NOT NULL
                      AND (name GLOB 'idx_authority_*'
                           OR name GLOB 'ux_authority_*'
                           OR name GLOB 'idx_containment_*'
                           OR name GLOB 'ux_containment_*'
                           OR name GLOB 'idx_tool_*'
                           OR name GLOB 'ux_tool_*'
                           OR name GLOB 'ux_principal_binding_*'
                           OR name GLOB 'ux_task_authorization_*'
                           OR name GLOB 'ux_task_capability_*')
                    """
                ).fetchall()
            }
            self.assertTrue(
                SCHEMA8_INDEXES_MATCHING_SCHEMA7_PREFIXES.issubset(index_names)
            )
            self.assertEqual(
                41, len(index_names - SCHEMA8_INDEXES_MATCHING_SCHEMA7_PREFIXES)
            )

            trigger_names = {
                str(row[0])
                for row in connection.execute(
                    """
                    SELECT name FROM sqlite_schema
                    WHERE type='trigger'
                      AND (name GLOB 'trg_authority_*'
                           OR name GLOB 'trg_containment_*'
                           OR name GLOB 'trg_tool_*'
                           OR name GLOB 'trg_task_capability_*'
                           OR name GLOB 'trg_task_authorization_*'
                           OR name GLOB 'trg_principal_binding_*'
                           OR name='trg_harness_events_schema7_reserved_insert_guard')
                    """
                ).fetchall()
            }
            self.assertTrue(
                SCHEMA8_TRIGGERS_MATCHING_SCHEMA7_PREFIXES.issubset(trigger_names)
            )
            self.assertEqual(
                71, len(trigger_names - SCHEMA8_TRIGGERS_MATCHING_SCHEMA7_PREFIXES)
            )
            denial_columns = {
                str(row[1])
                for row in connection.execute(
                    "PRAGMA table_info(authority_block_audits)"
                ).fetchall()
            }
            self.assertNotIn("operation_task_id", denial_columns)
            self.assertIn("operation_task_sha256", denial_columns)
            self.assertEqual([], connection.execute("PRAGMA foreign_key_check").fetchall())

    def test_reserved_event_write_requires_the_connection_private_gate(self) -> None:
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        storage.close()

        with closing(sqlite3.connect(self.database_path)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            _insert_task(connection)
            connection.commit()

            for denied_value in (0, None):
                with self.subTest(gate_result=denied_value):
                    connection.create_function(
                        "harness_schema7_event_write_allowed",
                        0,
                        lambda value=denied_value: value,
                    )
                    with self.assertRaisesRegex(
                        sqlite3.IntegrityError, "canonical invariant"
                    ):
                        _insert_event(connection)
                    self.assertEqual(
                        0,
                        connection.execute(
                            "SELECT count(*) FROM harness_events WHERE event_id=?",
                            (EVENT_ID,),
                        ).fetchone()[0],
                    )

            connection.create_function(
                "harness_schema7_event_write_allowed", 0, lambda: 1
            )
            _insert_event(connection)
            connection.commit()
            self.assertEqual(
                1,
                connection.execute(
                    "SELECT count(*) FROM harness_events WHERE event_id=?",
                    (EVENT_ID,),
                ).fetchone()[0],
            )

    def test_issue_transaction_accepts_event_receipt_lease_transition_head_order(
        self,
    ) -> None:
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        storage.close()

        with closing(sqlite3.connect(self.database_path)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            connection.create_function(
                "harness_schema7_event_write_allowed", 0, lambda: 1
            )
            connection.execute("BEGIN IMMEDIATE")
            _insert_task(connection)
            event_sequence = _insert_event(connection)

            # The accepted lifecycle order is intentional: the receipt points
            # forward to the preallocated transition, while the transition's
            # receipt FK is immediate and therefore sees this row.
            _insert_issue_receipt(connection, event_sequence)
            _insert_issue_lease(connection)
            _insert_issue_transition(connection, event_sequence)
            _insert_issue_head(connection)
            connection.commit()

            self.assertEqual(
                (RECEIPT_ID, TRANSITION_ID, EVENT_ID),
                connection.execute(
                    """
                    SELECT t.receipt_id, r.authority_transition_id, t.event_id
                    FROM task_capability_transitions AS t
                    JOIN authority_receipts AS r ON r.receipt_id = t.receipt_id
                    WHERE t.transition_id = ?
                    """,
                    (TRANSITION_ID,),
                ).fetchone(),
            )
            self.assertEqual([], connection.execute("PRAGMA foreign_key_check").fetchall())

    def test_transition_receipt_fk_is_immediate_and_receipt_parent_is_deferred(
        self,
    ) -> None:
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        storage.close()

        with closing(sqlite3.connect(self.database_path)) as connection:
            transition_sql = str(
                connection.execute(
                    """
                    SELECT sql FROM sqlite_schema
                    WHERE type='table' AND name='task_capability_transitions'
                    """
                ).fetchone()[0]
            )
            receipt_sql = str(
                connection.execute(
                    """
                    SELECT sql FROM sqlite_schema
                    WHERE type='table' AND name='authority_receipts'
                    """
                ).fetchone()[0]
            )
            transition_receipt_clause = transition_sql.split(
                "FOREIGN KEY (receipt_id)", 1
            )[1].split("FOREIGN KEY (expiry_observation_id)", 1)[0]
            receipt_transition_clause = receipt_sql.split(
                "authority_transition_id TEXT", 1
            )[1].split("authority_audit_event_id TEXT", 1)[0]
            self.assertNotIn("DEFERRABLE", transition_receipt_clause.upper())
            self.assertIn(
                "DEFERRABLE INITIALLY DEFERRED", receipt_transition_clause.upper()
            )

    def test_expiry_observation_can_follow_event_before_its_transition(self) -> None:
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        storage.close()

        with closing(sqlite3.connect(self.database_path)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            connection.create_function(
                "harness_schema7_event_write_allowed", 0, lambda: 1
            )
            connection.execute("BEGIN IMMEDIATE")
            _insert_task(connection)
            issue_sequence = _insert_event(connection)
            _insert_issue_receipt(connection, issue_sequence)
            _insert_issue_lease(connection)
            _insert_issue_transition(connection, issue_sequence)
            _insert_issue_head(connection)
            connection.commit()

            connection.execute("BEGIN IMMEDIATE")
            expiry_sequence = _insert_event(
                connection,
                event_id=EXPIRY_EVENT_ID,
            )
            _insert_expiry_observation(connection, expiry_sequence)
            self.assertEqual(
                EXPIRY_TRANSITION_ID,
                connection.execute(
                    """
                    SELECT authority_transition_id
                    FROM authority_expiry_observations
                    WHERE observation_id=?
                    """,
                    (EXPIRY_OBSERVATION_ID,),
                ).fetchone()[0],
            )
            # The forward transition FK is intentionally deferred; rollback
            # proves the event -> observation prefix is independently legal.
            connection.rollback()

    def test_projection_guards_reject_non_cas_and_delete(self) -> None:
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        storage.close()
        timestamp = "2026-08-14T00:00:00.000000Z"
        digest = "a" * 64
        with closing(sqlite3.connect(self.database_path)) as connection:
            connection.execute(
                """
                INSERT INTO authority_time_high_water (
                    singleton, high_water_schema_version, high_water_at,
                    last_fact_kind, last_fact_id, last_fact_sha256, version
                ) VALUES (1, 1, ?, 'authority_block_audit', ?, ?, 1)
                """,
                (timestamp, "00000000-0000-4000-8000-000000000001", digest),
            )
            connection.commit()
            with self.assertRaisesRegex(sqlite3.IntegrityError, "canonical invariant"):
                connection.execute(
                    "UPDATE authority_time_high_water SET high_water_at=? WHERE singleton=1",
                    ("2026-08-14T00:00:01.000000Z",),
                )
            with self.assertRaisesRegex(sqlite3.IntegrityError, "append-only invariant"):
                connection.execute("DELETE FROM authority_time_high_water")

    def test_apply_authority_change_issue_then_renew_is_one_cas_chain(self) -> None:
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        connection = storage._require_connection()
        _insert_task(connection)
        connection.commit()

        issue = _change(
            action=AuthorityAction.ISSUE,
            lease_family_id=LEASE_FAMILY_ID,
            expected_head_transition_sha256=EXPECTED_EMPTY_HEAD_SHA256,
            proposed_grants=_task_read_grants(),
            effective_at=TIMESTAMP,
            evidence_expires_at="2026-08-14T01:00:00.000000Z",
            requested_lease_expires_at="2026-08-14T00:30:00.000000Z",
            nonce_digit="1",
            current=None,
        )
        issue_receipt = _apply_change(storage, issue, source_now=TIMESTAMP)
        current = storage.read_current_task_authority(_binding())
        self.assertIsNotNone(current)
        assert current is not None
        self.assertEqual(AuthorityAction.ISSUE, issue_receipt.action)
        self.assertEqual(issue.evidence.receipt_id, issue_receipt.receipt_id)
        self.assertEqual(0, current[1].head_ordinal)

        renew_at = "2026-08-14T00:01:00.000000Z"
        renew = _change(
            action=AuthorityAction.RENEW,
            lease_family_id=LEASE_FAMILY_ID,
            expected_head_transition_sha256=current[1].head_transition_sha256,
            proposed_grants=_task_read_grants(),
            effective_at=renew_at,
            evidence_expires_at="2026-08-14T01:01:00.000000Z",
            requested_lease_expires_at="2026-08-14T00:40:00.000000Z",
            nonce_digit="2",
            current=current,
        )
        renew_receipt = _apply_change(storage, renew, source_now=renew_at)
        renewed = storage.read_current_task_authority(_binding())
        assert renewed is not None
        self.assertEqual(AuthorityAction.RENEW, renew_receipt.action)
        self.assertEqual(renew.evidence.receipt_id, renew_receipt.receipt_id)
        self.assertEqual(2, renewed[0].lease_version)
        self.assertEqual(1, renewed[1].head_ordinal)
        self.assertEqual((renew_at, 2), storage.read_authority_time_high_water())
        self.assertEqual(
            (2, 2, 2, 1),
            tuple(
                connection.execute(
                    """
                    SELECT
                      (SELECT count(*) FROM authority_receipts),
                      (SELECT count(*) FROM task_capability_lease_versions),
                      (SELECT count(*) FROM task_capability_transitions),
                      (SELECT count(*) FROM task_capability_lease_heads)
                    """
                ).fetchone()
            ),
        )
        self.assertEqual([], connection.execute("PRAGMA foreign_key_check").fetchall())
        storage.close()

        reopened = SQLiteStorage(self.database_path)
        reopened.initialize()
        self.assertEqual(renewed, reopened.read_current_task_authority(_binding()))
        reopened.close()

    def test_verified_provider_service_issues_rotates_and_bad_signature_is_noop(
        self,
    ) -> None:
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        connection = storage._require_connection()
        _insert_task(connection)
        connection.commit()
        presentation, receipt_id = _provider_issue_presentation()
        provider = OfflineTrustedAuthorityProvider(
            "offline-provider-2",
            {"offline-key-2": OFFLINE_VERIFY_KEY_2},
            retained_provider_keys={
                "offline-provider": {"offline-key-1": OFFLINE_VERIFY_KEY}
            },
        )
        clock_states: list[bool] = []

        def locked_clock() -> str:
            clock_states.append(connection.in_transaction)
            return TIMESTAMP

        service = AuthorityService(
            storage,
            clock=locked_clock,
            authority_provider=provider,
            principal_binding_resolver=lambda task_id: (
                _binding()
                if task_id == TASK_ID
                else (_ for _ in ()).throw(RuntimeError("unknown task"))
            ),
        )
        receipt = service.apply_authority_change(
            presentation,
            requested_lease_expires_at="2026-08-14T00:30:00.000000Z",
            actor="test-authority",
            trace_id="test-provider-sqlite",
        )
        self.assertEqual([True], clock_states)
        self.assertEqual(receipt_id, receipt.receipt_id)
        current = storage.read_current_task_authority(_binding())
        assert current is not None
        self.assertEqual(receipt_id, current[0].receipt_id)
        self.assertEqual("active", current[1].head_kind.value)
        self.assertEqual((TIMESTAMP, 1), storage.read_authority_time_high_water())
        before = tuple(
            connection.execute(
                """
                SELECT (SELECT count(*) FROM harness_events),
                       (SELECT count(*) FROM authority_receipts),
                       (SELECT count(*) FROM task_capability_lease_versions),
                       (SELECT count(*) FROM task_capability_transitions),
                       (SELECT count(*) FROM task_capability_lease_heads),
                       (SELECT version FROM authority_time_high_water WHERE singleton=1)
                """
            ).fetchone()
        )
        tampered = json.loads(presentation)
        tampered["signature_sha256"] = "0" * 64
        with self.assertRaisesRegex(
            ValidationError, "authority evidence verification failed"
        ):
            service.apply_authority_change(
                _canonical_json_bytes(tampered),
                requested_lease_expires_at="2026-08-14T00:30:00.000000Z",
                actor="test-authority",
                trace_id="test-provider-sqlite-bad-signature",
            )
        self.assertEqual([True], clock_states)
        after = tuple(
            connection.execute(
                """
                SELECT (SELECT count(*) FROM harness_events),
                       (SELECT count(*) FROM authority_receipts),
                       (SELECT count(*) FROM task_capability_lease_versions),
                       (SELECT count(*) FROM task_capability_transitions),
                       (SELECT count(*) FROM task_capability_lease_heads),
                       (SELECT version FROM authority_time_high_water WHERE singleton=1)
                """
            ).fetchone()
        )
        self.assertEqual(before, after)
        stale_presentation, _ = _provider_issue_presentation(
            receipt_id="cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            nonce=b"q" * 32,
        )
        rejected = service.apply_authority_change(
            stale_presentation,
            requested_lease_expires_at="2026-08-14T00:30:00.000000Z",
            actor="test-authority",
            trace_id="test-provider-sqlite-stale-head",
        )
        self.assertIsInstance(rejected, ToolAuthorizationBlock)
        assert isinstance(rejected, ToolAuthorizationBlock)
        self.assertEqual(
            ToolAuthorizationInternalReason.AMBIGUOUS_HEAD,
            rejected.internal_reason,
        )
        self.assertIsNotNone(rejected.audit_id)
        self.assertEqual([True, True, True], clock_states)
        self.assertEqual(
            (1, 1, 1, 2),
            tuple(
                connection.execute(
                    """
                    SELECT (SELECT count(*) FROM authority_receipts),
                           (SELECT count(*) FROM authority_evidence_observations),
                           (SELECT count(*) FROM authority_block_audits),
                           (SELECT version FROM authority_time_high_water WHERE singleton=1)
                    """
                ).fetchone()
            ),
        )
        new_binding = AuthorityBinding(
            project_id=_binding().project_id,
            operation_task_id=TASK_ID,
            stable_principal_binding_id=_binding().stable_principal_binding_id,
            principal_binding_hmac_key_id="test-hmac-key-2",
            principal_binding_hmac_sha256="9" * 64,
            execution_target_id=_binding().execution_target_id,
            workspace_root_sha256=_binding().workspace_root_sha256,
        )
        rotation = _provider_rotation_presentation(
            current[1], old_binding=_binding(), new_binding=new_binding
        )
        observation = service.rotate_principal_binding(
            rotation,
            actor="test-authority",
            trace_id="test-provider-sqlite-rotation",
        )
        self.assertEqual([True, True, True, True], clock_states)
        self.assertEqual(new_binding, observation.binding)
        self.assertEqual(current[1], observation.current_head)
        self.assertIsNone(storage.read_current_task_authority(_binding()))
        rotated = storage.read_current_task_authority(new_binding)
        assert rotated is not None
        self.assertEqual(current[0].lease_sha256, rotated[0].lease_sha256)
        self.assertEqual(current[1], rotated[1])
        self.assertEqual((TIMESTAMP, 3), storage.read_authority_time_high_water())
        storage.close()

    def test_signed_future_and_expired_evidence_leave_sqlite_unchanged(self) -> None:
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        connection = storage._require_connection()
        _insert_task(connection)
        connection.commit()
        provider = OfflineTrustedAuthorityProvider(
            "offline-provider",
            {"offline-key-1": OFFLINE_VERIFY_KEY},
        )
        clock_states: list[bool] = []

        def locked_clock() -> str:
            clock_states.append(connection.in_transaction)
            return TIMESTAMP

        service = AuthorityService(
            storage,
            clock=locked_clock,
            authority_provider=provider,
            principal_binding_resolver=lambda task_id: (
                _binding()
                if task_id == TASK_ID
                else (_ for _ in ()).throw(RuntimeError("unknown task"))
            ),
        )
        cases = (
            _provider_issue_presentation(
                receipt_id="dddddddd-dddd-4ddd-8ddd-dddddddddddd",
                nonce=b"f" * 32,
                evidence_issued_at="2026-08-14T00:01:00.000000Z",
                evidence_expires_at="2026-08-14T01:00:00.000000Z",
            )[0],
            _provider_issue_presentation(
                receipt_id="eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
                nonce=b"e" * 32,
                evidence_issued_at="2026-08-13T23:00:00.000000Z",
                evidence_expires_at=TIMESTAMP,
            )[0],
        )
        for index, presentation in enumerate(cases, start=1):
            with self.assertRaisesRegex(
                ValidationError, "lifecycle transaction failed"
            ):
                service.apply_authority_change(
                    presentation,
                    requested_lease_expires_at="2026-08-14T00:30:00.000000Z",
                    actor="test-authority",
                    trace_id=f"test-invalid-evidence-{index}",
                )
            self.assertEqual(index, len(clock_states))
            self.assertTrue(all(clock_states))
            self.assertEqual(
                (0, 0, 0, 0, 0, None),
                tuple(
                    connection.execute(
                        """
                        SELECT (SELECT count(*) FROM harness_events),
                               (SELECT count(*) FROM authority_receipts),
                               (SELECT count(*) FROM authority_evidence_observations),
                               (SELECT count(*) FROM authority_block_audits),
                               (SELECT count(*) FROM task_capability_lease_heads),
                               (SELECT version FROM authority_time_high_water WHERE singleton=1)
                        """
                    ).fetchone()
                ),
            )
            self.assertEqual((None, 0), storage.read_authority_time_high_water())
        storage.close()

    def test_authority_change_classifier_persists_every_lifecycle_action(self) -> None:
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        connection = storage._require_connection()
        _insert_task(connection)
        connection.commit()
        read = _task_read_grants()
        write = _task_write_grants()
        read_write = task_capability_grant_facts(read + write)[0]

        steps = (
            (
                AuthorityAction.ISSUE,
                read,
                "2026-08-14T00:00:00.000000Z",
                "2026-08-14T00:20:00.000000Z",
                "c",
            ),
            (
                AuthorityAction.GRANT,
                read_write,
                "2026-08-14T00:01:00.000000Z",
                "2026-08-14T00:30:00.000000Z",
                "d",
            ),
            (
                AuthorityAction.RESTRICT,
                read,
                "2026-08-14T00:02:00.000000Z",
                "2026-08-14T00:25:00.000000Z",
                "e",
            ),
            (
                AuthorityAction.REPLACE,
                write,
                "2026-08-14T00:03:00.000000Z",
                "2026-08-14T00:26:00.000000Z",
                "f",
            ),
            (
                AuthorityAction.RENEW,
                write,
                "2026-08-14T00:04:00.000000Z",
                "2026-08-14T00:35:00.000000Z",
                "0",
            ),
            (
                AuthorityAction.REVOKE,
                (),
                "2026-08-14T00:05:00.000000Z",
                None,
                "1",
            ),
            (
                AuthorityAction.REISSUE,
                read,
                "2026-08-14T00:06:00.000000Z",
                "2026-08-14T00:40:00.000000Z",
                "2",
            ),
        )
        current = None
        receipt_actions: list[AuthorityAction] = []
        for action, grants, effective_at, lease_expires_at, nonce_digit in steps:
            expected = (
                EXPECTED_EMPTY_HEAD_SHA256
                if current is None
                else current[1].head_transition_sha256
            )
            change = _change(
                action=action,
                lease_family_id=LEASE_FAMILY_ID,
                expected_head_transition_sha256=expected,
                proposed_grants=grants,
                effective_at=effective_at,
                evidence_expires_at="2026-08-14T01:00:00.000000Z",
                requested_lease_expires_at=lease_expires_at,
                nonce_digit=nonce_digit,
                current=current,
            )
            receipt = _apply_change(storage,
                change, source_now=effective_at
            )
            receipt_actions.append(receipt.action)
            current = storage.read_current_task_authority(_binding())
            assert current is not None

        self.assertEqual([step[0] for step in steps], receipt_actions)
        assert current is not None
        self.assertEqual("active", current[1].head_kind.value)
        self.assertEqual(6, current[1].head_ordinal)
        self.assertEqual(6, current[0].lease_version)
        self.assertEqual(read, current[0].grants)
        self.assertEqual(
            (7, 6, 7, 1, 7),
            tuple(
                connection.execute(
                    """
                    SELECT (SELECT count(*) FROM authority_receipts),
                           (SELECT count(*) FROM task_capability_lease_versions),
                           (SELECT count(*) FROM task_capability_transitions),
                           (SELECT count(*) FROM task_capability_lease_heads),
                           (SELECT version FROM authority_time_high_water WHERE singleton=1)
                    """
                ).fetchone()
            ),
        )
        storage.close()

    def test_apply_authority_change_rejects_stale_head_without_partial_rows(self) -> None:
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        connection = storage._require_connection()
        _insert_task(connection)
        connection.commit()
        issue = _change(
            action=AuthorityAction.ISSUE,
            lease_family_id=LEASE_FAMILY_ID,
            expected_head_transition_sha256=EXPECTED_EMPTY_HEAD_SHA256,
            proposed_grants=_task_read_grants(),
            effective_at=TIMESTAMP,
            evidence_expires_at="2026-08-14T01:00:00.000000Z",
            requested_lease_expires_at="2026-08-14T00:30:00.000000Z",
            nonce_digit="3",
            current=None,
        )
        _apply_change(storage, issue, source_now=TIMESTAMP)
        stale = storage.read_current_task_authority(_binding())
        assert stale is not None
        first_renew_at = "2026-08-14T00:01:00.000000Z"
        first_renew = _change(
            action=AuthorityAction.RENEW,
            lease_family_id=LEASE_FAMILY_ID,
            expected_head_transition_sha256=stale[1].head_transition_sha256,
            proposed_grants=_task_read_grants(),
            effective_at=first_renew_at,
            evidence_expires_at="2026-08-14T01:01:00.000000Z",
            requested_lease_expires_at="2026-08-14T00:40:00.000000Z",
            nonce_digit="4",
            current=stale,
        )
        _apply_change(storage, first_renew, source_now=first_renew_at)
        before = tuple(
            connection.execute(
                """
                SELECT
                  (SELECT count(*) FROM harness_events),
                  (SELECT count(*) FROM authority_receipts),
                  (SELECT count(*) FROM task_capability_transitions)
                """
            ).fetchone()
        )
        stale_renew = _change(
            action=AuthorityAction.RENEW,
            lease_family_id=LEASE_FAMILY_ID,
            expected_head_transition_sha256=stale[1].head_transition_sha256,
            proposed_grants=_task_read_grants(),
            effective_at="2026-08-14T00:02:00.000000Z",
            evidence_expires_at="2026-08-14T01:02:00.000000Z",
            requested_lease_expires_at="2026-08-14T00:50:00.000000Z",
            nonce_digit="5",
            current=stale,
        )
        rejection_clock_states: list[bool] = []

        def rejection_clock() -> str:
            rejection_clock_states.append(connection.in_transaction)
            return "2026-08-14T00:02:00.000000Z"

        rejected = _apply_change(
            storage, stale_renew, trusted_clock=rejection_clock
        )
        self.assertIsInstance(rejected, ToolAuthorizationBlock)
        assert isinstance(rejected, ToolAuthorizationBlock)
        self.assertEqual(
            ToolAuthorizationInternalReason.AMBIGUOUS_HEAD,
            rejected.internal_reason,
        )
        self.assertEqual([True, True], rejection_clock_states)
        after = tuple(
            connection.execute(
                """
                SELECT
                  (SELECT count(*) FROM harness_events),
                  (SELECT count(*) FROM authority_receipts),
                  (SELECT count(*) FROM task_capability_transitions)
                """
            ).fetchone()
        )
        self.assertEqual(before[0] + 2, after[0])
        self.assertEqual(before[1:], after[1:])
        self.assertEqual(
            (1, 1),
            tuple(
                connection.execute(
                    """
                    SELECT (SELECT count(*) FROM authority_evidence_observations),
                           (SELECT count(*) FROM authority_block_audits)
                    """
                ).fetchone()
            ),
        )
        self.assertEqual(3, storage.read_authority_time_high_water()[1])
        storage.close()

    def test_record_authorization_block_is_digest_only_and_advances_time(self) -> None:
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        connection = storage._require_connection()
        _insert_task(connection)
        connection.commit()
        grants = _task_read_grants()
        block = ToolAuthorizationBlock(
            ToolAuthorizationPublicReason.CAPABILITY_REQUIRED,
            ToolAuthorizationInternalReason.GRANT_MISSING,
            grants,
        )
        clock_states: list[bool] = []

        def locked_clock() -> str:
            clock_states.append(connection.in_transaction)
            return TIMESTAMP

        recorded = storage.record_authorization_block(
            block=block,
            authorization_phase="prepare",
            authority_binding=_binding(),
            invocation_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            request_sha256="b" * 64,
            tool_binding_sha256="c" * 64,
            required_grants=grants,
            trusted_clock=locked_clock,
            actor="test-authority",
            trace_id="test-trace",
        )
        self.assertEqual([True], clock_states)
        self.assertIsNotNone(recorded.audit_id)
        row = connection.execute("SELECT * FROM authority_block_audits").fetchone()
        assert row is not None
        self.assertEqual("full", row["record_shape"])
        self.assertEqual(operation_task_resource_sha256(TASK_ID), row["operation_task_sha256"])
        self.assertNotIn(TASK_ID, tuple(row))
        self.assertEqual((TIMESTAMP, 1), storage.read_authority_time_high_water())
        event = connection.execute(
            "SELECT event_type, task_id, parent_event_id FROM harness_events WHERE event_id=?",
            (row["event_id"],),
        ).fetchone()
        self.assertEqual(("authority.block_recorded", TASK_ID, None), tuple(event))
        storage.close()

    def test_authorization_block_chain_saturates_without_unbounded_rows(self) -> None:
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        connection = storage._require_connection()
        _insert_task(connection)
        connection.commit()
        grants = _task_read_grants()
        original = ToolAuthorizationBlock(
            ToolAuthorizationPublicReason.CAPABILITY_REQUIRED,
            ToolAuthorizationInternalReason.GRANT_MISSING,
            grants,
        )
        last = original
        for index in range(10):
            high_water, version = storage.read_authority_time_high_water()
            authority_time = capture_authority_time(
                TIMESTAMP,
                high_water_before=high_water,
                previous_version=version,
            )
            last = storage.record_authorization_block(
                block=original,
                authorization_phase="prepare",
                authority_binding=_binding(),
                invocation_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                request_sha256="b" * 64,
                tool_binding_sha256="c" * 64,
                required_grants=grants,
                authority_time=authority_time,
                actor="test-authority",
                trace_id=f"test-trace-{index}",
            )
        self.assertEqual(ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE, last.decision)
        self.assertEqual(ToolAuthorizationInternalReason.QUOTA, last.internal_reason)
        shapes = [
            row[0]
            for row in connection.execute(
                "SELECT record_shape FROM authority_block_audits ORDER BY aggregation_ordinal"
            ).fetchall()
        ]
        self.assertEqual(["full"] + ["delta"] * 8 + ["saturation"], shapes)
        self.assertEqual((TIMESTAMP, 10), storage.read_authority_time_high_water())

        high_water, version = storage.read_authority_time_high_water()
        no_op_time = capture_authority_time(
            TIMESTAMP, high_water_before=high_water, previous_version=version
        )
        no_op = storage.record_authorization_block(
            block=original,
            authorization_phase="prepare",
            authority_binding=_binding(),
            invocation_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            request_sha256="b" * 64,
            tool_binding_sha256="c" * 64,
            required_grants=grants,
            authority_time=no_op_time,
            actor="test-authority",
            trace_id="test-trace-after-saturation",
        )
        self.assertEqual(ToolAuthorizationInternalReason.QUOTA, no_op.internal_reason)
        self.assertEqual(10, connection.execute("SELECT count(*) FROM authority_block_audits").fetchone()[0])
        self.assertEqual((TIMESTAMP, 10), storage.read_authority_time_high_water())
        storage.close()
        reopened = SQLiteStorage(self.database_path)
        reopened.initialize()
        self.assertEqual((TIMESTAMP, 10), reopened.read_authority_time_high_water())
        reopened.close()

    def test_exact_evidence_duplicate_is_observed_and_returns_original_receipt(
        self,
    ) -> None:
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        connection = storage._require_connection()
        _insert_task(connection)
        connection.commit()
        issue = _change(
            action=AuthorityAction.ISSUE,
            lease_family_id=LEASE_FAMILY_ID,
            expected_head_transition_sha256=EXPECTED_EMPTY_HEAD_SHA256,
            proposed_grants=_task_read_grants(),
            effective_at=TIMESTAMP,
            evidence_expires_at="2026-08-14T01:00:00.000000Z",
            requested_lease_expires_at="2026-08-14T00:30:00.000000Z",
            nonce_digit="8",
            current=None,
        )
        clock_calls: list[bool] = []
        locked_at = "2026-08-14T00:00:00.000001Z"

        def locked_clock() -> str:
            clock_calls.append(connection.in_transaction)
            return locked_at

        original = _apply_change(storage,
            issue, trusted_clock=locked_clock
        )
        self.assertEqual([True], clock_calls)
        self.assertEqual(
            locked_at, original.authority_time.effective_authority_at
        )
        current = storage.read_current_task_authority(_binding())
        assert current is not None
        expired_at = issue.evidence.evidence_expires_at
        expired = replace(
            issue,
            effective_authority_at=expired_at,
            current_head=current[1],
            current_lease=current[0],
            requested_lease_expires_at="2026-08-14T01:30:00.000000Z",
        )
        with self.assertRaisesRegex(ValidationError, "evidence is not effective"):
            _apply_change(storage, expired, source_now=expired_at)
        self.assertEqual(
            (0, 0, 1),
            tuple(
                connection.execute(
                    """
                    SELECT (SELECT count(*) FROM authority_evidence_observations),
                           (SELECT count(*) FROM authority_block_audits),
                           (SELECT version FROM authority_time_high_water WHERE singleton=1)
                    """
                ).fetchone()
            ),
        )
        duplicate_at = "2026-08-14T00:01:00.000000Z"
        duplicate = replace(
            issue,
            effective_authority_at=duplicate_at,
            current_head=current[1],
            current_lease=current[0],
        )
        returned = _apply_change(storage,
            duplicate, source_now=duplicate_at
        )
        self.assertEqual(original, returned)
        row = connection.execute(
            "SELECT * FROM authority_evidence_observations"
        ).fetchone()
        assert row is not None
        self.assertEqual("idempotent_duplicate", row["observation_kind"])
        self.assertEqual(original.receipt_id, row["original_receipt_id"])
        self.assertIsNone(row["linked_block_audit_id"])
        self.assertEqual(
            (1, 0, 2),
            tuple(
                connection.execute(
                    """
                    SELECT (SELECT count(*) FROM authority_receipts),
                           (SELECT count(*) FROM authority_block_audits),
                           (SELECT version FROM authority_time_high_water WHERE singleton=1)
                    """
                ).fetchone()
            ),
        )
        storage.close()
        reopened = SQLiteStorage(self.database_path)
        reopened.initialize()
        self.assertEqual((duplicate_at, 2), reopened.read_authority_time_high_water())
        reopened.close()

    def test_conflicting_evidence_reuse_commits_observation_and_paired_denial(
        self,
    ) -> None:
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        connection = storage._require_connection()
        _insert_task(connection)
        connection.commit()
        issue = _change(
            action=AuthorityAction.ISSUE,
            lease_family_id=LEASE_FAMILY_ID,
            expected_head_transition_sha256=EXPECTED_EMPTY_HEAD_SHA256,
            proposed_grants=_task_read_grants(),
            effective_at=TIMESTAMP,
            evidence_expires_at="2026-08-14T01:00:00.000000Z",
            requested_lease_expires_at="2026-08-14T00:30:00.000000Z",
            nonce_digit="9",
            current=None,
        )
        _apply_change(storage, issue, source_now=TIMESTAMP)
        original_head = storage.read_current_task_authority(_binding())
        assert original_head is not None
        conflict_at = "2026-08-14T00:01:00.000000Z"
        conflict = _with_presented_digest(
            replace(
                issue,
                effective_authority_at=conflict_at,
                current_head=original_head[1],
                current_lease=original_head[0],
            ),
            "e" * 64,
        )
        with self.assertRaisesRegex(StorageError, "conflicting_reuse"):
            _apply_change(storage, conflict, source_now=conflict_at)
        observation = connection.execute(
            "SELECT * FROM authority_evidence_observations"
        ).fetchone()
        audit = connection.execute(
            "SELECT * FROM authority_block_audits"
        ).fetchone()
        assert observation is not None and audit is not None
        self.assertEqual("conflicting_reuse", observation["observation_kind"])
        self.assertEqual("authority_change_denial", audit["record_kind"])
        self.assertEqual("evidence_replay", audit["internal_reason"])
        self.assertEqual("d" * 64, audit["presented_receipt_sha256"])
        self.assertNotEqual(
            conflict.evidence.presented_bytes_sha256,
            audit["presented_receipt_sha256"],
        )
        self.assertEqual(observation["linked_block_audit_id"], audit["audit_id"])
        self.assertEqual(observation["observation_sha256"], audit["evidence_observation_sha256"])
        event_types = [
            row[0]
            for row in connection.execute(
                "SELECT event_type FROM harness_events ORDER BY sequence"
            ).fetchall()
        ]
        self.assertEqual(
            [
                "authority.lifecycle_transitioned",
                "authority.evidence_observed",
                "authority.block_recorded",
            ],
            event_types,
        )
        self.assertEqual(original_head, storage.read_current_task_authority(_binding()))
        self.assertEqual((conflict_at, 2), storage.read_authority_time_high_water())
        self.assertNotIn(TASK_ID, tuple(audit))
        self.assertNotIn(issue.evidence.receipt_id, tuple(audit))
        storage.close()
        reopened = SQLiteStorage(self.database_path)
        reopened.initialize()
        self.assertEqual((conflict_at, 2), reopened.read_authority_time_high_water())
        reopened.close()

    def test_nonce_replay_with_new_evidence_identity_is_observed_and_denied(
        self,
    ) -> None:
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        connection = storage._require_connection()
        _insert_task(connection)
        connection.commit()
        issue = _change(
            action=AuthorityAction.ISSUE,
            lease_family_id=LEASE_FAMILY_ID,
            expected_head_transition_sha256=EXPECTED_EMPTY_HEAD_SHA256,
            proposed_grants=_task_read_grants(),
            effective_at=TIMESTAMP,
            evidence_expires_at="2026-08-14T01:00:00.000000Z",
            requested_lease_expires_at="2026-08-14T00:30:00.000000Z",
            nonce_digit="a",
            current=None,
        )
        original = _apply_change(storage, issue, source_now=TIMESTAMP)
        replay_at = "2026-08-14T00:01:00.000000Z"
        replay = _change(
            action=AuthorityAction.ISSUE,
            lease_family_id=LEASE_FAMILY_ID,
            expected_head_transition_sha256=EXPECTED_EMPTY_HEAD_SHA256,
            proposed_grants=_task_read_grants(),
            effective_at=replay_at,
            evidence_expires_at="2026-08-14T01:01:00.000000Z",
            requested_lease_expires_at="2026-08-14T00:31:00.000000Z",
            nonce_digit="a",
            current=None,
        )
        self.assertNotEqual(
            issue.evidence.evidence_id_sha256, replay.evidence.evidence_id_sha256
        )
        with self.assertRaisesRegex(StorageError, "replay_rejected"):
            _apply_change(storage, replay, source_now=replay_at)
        observation = connection.execute(
            "SELECT * FROM authority_evidence_observations"
        ).fetchone()
        assert observation is not None
        self.assertEqual("replay_rejected", observation["observation_kind"])
        self.assertEqual("provider_key_nonce", observation["original_match_domain"])
        self.assertEqual(original.receipt_id, observation["original_receipt_id"])
        self.assertEqual(
            1,
            connection.execute(
                "SELECT count(*) FROM authority_block_audits"
            ).fetchone()[0],
        )
        self.assertEqual((replay_at, 2), storage.read_authority_time_high_water())
        storage.close()

    def test_rejected_original_pair_precedes_idempotent_and_nonce_observations(
        self,
    ) -> None:
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        connection = storage._require_connection()
        _insert_task(connection)
        connection.commit()
        rejected = _change(
            action=AuthorityAction.ISSUE,
            lease_family_id=LEASE_FAMILY_ID,
            expected_head_transition_sha256=EXPECTED_EMPTY_HEAD_SHA256,
            proposed_grants=_task_read_grants(),
            effective_at=TIMESTAMP,
            evidence_expires_at="2026-08-14T01:00:00.000000Z",
            requested_lease_expires_at="2026-08-14T00:30:00.000000Z",
            nonce_digit="b",
            current=None,
        )
        block = storage._record_rejected_authority_change(
            rejected.evidence,
            actor=rejected.actor,
            trace_id=rejected.trace_id,
            trusted_clock=lambda: TIMESTAMP,
            internal_reason=ToolAuthorizationInternalReason.BINDING_MISMATCH,
        )
        self.assertIsNotNone(block.audit_id)
        first = connection.execute(
            "SELECT * FROM authority_evidence_observations"
        ).fetchone()
        assert first is not None
        self.assertEqual("rejected_original", first["observation_kind"])
        self.assertEqual("self", first["original_match_domain"])
        self.assertEqual(block.audit_id, first["linked_block_audit_id"])
        self.assertEqual(
            ["authority.evidence_observed", "authority.block_recorded"],
            [
                row[0]
                for row in connection.execute(
                    "SELECT event_type FROM harness_events ORDER BY sequence"
                ).fetchall()
            ],
        )

        duplicate_at = "2026-08-14T00:01:00.000000Z"
        with self.assertRaisesRegex(StorageError, "idempotent_duplicate"):
            _apply_change(storage,
                replace(rejected, effective_authority_at=duplicate_at),
                source_now=duplicate_at,
            )
        observations = connection.execute(
            """
            SELECT observation_kind, evidence_ordinal, previous_sha256,
                   linked_block_audit_id
            FROM authority_evidence_observations
            ORDER BY authority_time_version
            """
        ).fetchall()
        self.assertEqual(
            [("rejected_original", 0), ("idempotent_duplicate", 1)],
            [(row[0], row[1]) for row in observations],
        )
        self.assertEqual(first["observation_sha256"], observations[1][2])
        self.assertIsNone(observations[1][3])

        replay_at = "2026-08-14T00:02:00.000000Z"
        replay = _change(
            action=AuthorityAction.ISSUE,
            lease_family_id=LEASE_FAMILY_ID,
            expected_head_transition_sha256=EXPECTED_EMPTY_HEAD_SHA256,
            proposed_grants=_task_read_grants(),
            effective_at=replay_at,
            evidence_expires_at="2026-08-14T01:02:00.000000Z",
            requested_lease_expires_at="2026-08-14T00:32:00.000000Z",
            nonce_digit="b",
            current=None,
        )
        with self.assertRaisesRegex(StorageError, "replay_rejected"):
            _apply_change(storage, replay, source_now=replay_at)
        self.assertEqual(
            (3, 2, 3),
            tuple(
                connection.execute(
                    """
                    SELECT (SELECT count(*) FROM authority_evidence_observations),
                           (SELECT count(*) FROM authority_block_audits),
                           (SELECT version FROM authority_time_high_water WHERE singleton=1)
                    """
                ).fetchone()
            ),
        )
        self.assertEqual(0, connection.execute("SELECT count(*) FROM authority_receipts").fetchone()[0])
        storage.close()

    def test_receipt_rejects_existing_rejected_original_evidence_identity(
        self,
    ) -> None:
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        connection = storage._require_connection()
        _insert_task(connection)
        connection.commit()
        rejected = _change(
            action=AuthorityAction.ISSUE,
            lease_family_id=LEASE_FAMILY_ID,
            expected_head_transition_sha256=EXPECTED_EMPTY_HEAD_SHA256,
            proposed_grants=_task_read_grants(),
            effective_at=TIMESTAMP,
            evidence_expires_at="2026-08-14T01:00:00.000000Z",
            requested_lease_expires_at="2026-08-14T00:30:00.000000Z",
            nonce_digit="c",
            current=None,
        )
        storage._record_rejected_authority_change(
            rejected.evidence,
            actor=rejected.actor,
            trace_id=rejected.trace_id,
            trusted_clock=lambda: TIMESTAMP,
            internal_reason=ToolAuthorizationInternalReason.BINDING_MISMATCH,
        )
        rejected_evidence_id = rejected.evidence.evidence_id_sha256
        self.assertEqual(
            ("rejected_original", rejected_evidence_id),
            tuple(
                connection.execute(
                    """
                    SELECT observation_kind, evidence_id_sha256
                    FROM authority_evidence_observations
                    """
                ).fetchone()
            ),
        )
        storage.close()

        with closing(sqlite3.connect(self.database_path)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            connection.create_function(
                "harness_schema7_event_write_allowed", 0, lambda: 1
            )
            connection.execute("BEGIN IMMEDIATE")
            event_sequence = _insert_event(connection)
            with self.assertRaisesRegex(
                sqlite3.IntegrityError, "schema7 evidence conflict"
            ):
                _insert_issue_receipt(
                    connection,
                    event_sequence,
                    evidence_id_sha256=rejected_evidence_id,
                )
            connection.rollback()
            self.assertEqual(
                0,
                connection.execute(
                    "SELECT count(*) FROM authority_receipts"
                ).fetchone()[0],
            )
            self.assertEqual(
                1,
                connection.execute(
                    """
                    SELECT count(*) FROM authority_evidence_observations
                    WHERE observation_kind='rejected_original'
                      AND evidence_id_sha256=?
                    """,
                    (rejected_evidence_id,),
                ).fetchone()[0],
            )

            distinct_evidence_id = "0" * 64
            self.assertNotEqual(rejected_evidence_id, distinct_evidence_id)
            connection.execute("BEGIN IMMEDIATE")
            event_sequence = _insert_event(connection)
            with self.assertRaisesRegex(
                sqlite3.IntegrityError, "schema7 evidence replay"
            ):
                _insert_issue_receipt(
                    connection,
                    event_sequence,
                    evidence_id_sha256=distinct_evidence_id,
                    provider_key_id=rejected.evidence.provider_key_id,
                    nonce_sha256=rejected.evidence.nonce_sha256,
                )
            connection.rollback()
            self.assertEqual(
                0,
                connection.execute(
                    "SELECT count(*) FROM authority_receipts"
                ).fetchone()[0],
            )

    def test_principal_binding_observation_rotates_positive_hmac_mapping(self) -> None:
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        connection = storage._require_connection()
        _insert_task(connection)
        connection.commit()
        issue = _change(
            action=AuthorityAction.ISSUE,
            lease_family_id=LEASE_FAMILY_ID,
            expected_head_transition_sha256=EXPECTED_EMPTY_HEAD_SHA256,
            proposed_grants=_task_read_grants(),
            effective_at=TIMESTAMP,
            evidence_expires_at="2026-08-14T01:00:00.000000Z",
            requested_lease_expires_at="2026-08-14T00:30:00.000000Z",
            nonce_digit="6",
            current=None,
        )
        _apply_change(storage, issue, source_now=TIMESTAMP)
        current = storage.read_current_task_authority(_binding())
        assert current is not None
        observed_at = "2026-08-14T00:01:00.000000Z"
        authority_time = capture_authority_time(
            observed_at,
            high_water_before=TIMESTAMP,
            previous_version=1,
        )
        new_binding = AuthorityBinding(
            project_id="test-project",
            operation_task_id=TASK_ID,
            stable_principal_binding_id="test-principal",
            principal_binding_hmac_key_id="test-hmac-key-2",
            principal_binding_hmac_sha256="3" * 64,
            execution_target_id="offline-fake",
            workspace_root_sha256="2" * 64,
        )
        trusted_sha256 = compute_trusted_principal_binding_equality_sha256(
            lease_family_id=LEASE_FAMILY_ID,
            binding=new_binding,
            old_provider_id="test-provider",
            old_provider_key_id="test-provider-key",
            old_principal_binding_hmac_key_id="test-hmac-key",
            old_principal_binding_hmac_sha256="1" * 64,
            new_provider_id="test-provider",
            new_provider_key_id="test-provider-key-2",
            new_principal_binding_hmac_key_id="test-hmac-key-2",
            new_principal_binding_hmac_sha256="3" * 64,
            current_head=current[1],
        )
        observation_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        event_id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        observation_sha256 = compute_principal_binding_observation_sha256(
            observation_id=observation_id,
            lease_family_id=LEASE_FAMILY_ID,
            binding=new_binding,
            old_provider_id="test-provider",
            old_provider_key_id="test-provider-key",
            old_principal_binding_hmac_key_id="test-hmac-key",
            old_principal_binding_hmac_sha256="1" * 64,
            new_provider_id="test-provider",
            new_provider_key_id="test-provider-key-2",
            new_principal_binding_hmac_key_id="test-hmac-key-2",
            new_principal_binding_hmac_sha256="3" * 64,
            trusted_equality_evidence_sha256=trusted_sha256,
            current_head=current[1],
            authority_time=authority_time,
            actor="test-authority",
            trace_id="test-trace",
            observation_ordinal=0,
            previous_sha256=None,
            event_id=event_id,
        )
        observation = PrincipalBindingObservation(
            observation_id=observation_id,
            lease_family_id=LEASE_FAMILY_ID,
            binding=new_binding,
            old_provider_id="test-provider",
            old_provider_key_id="test-provider-key",
            old_principal_binding_hmac_key_id="test-hmac-key",
            old_principal_binding_hmac_sha256="1" * 64,
            new_provider_id="test-provider",
            new_provider_key_id="test-provider-key-2",
            new_principal_binding_hmac_key_id="test-hmac-key-2",
            new_principal_binding_hmac_sha256="3" * 64,
            trusted_equality_evidence_sha256=trusted_sha256,
            current_head=current[1],
            authority_time=authority_time,
            actor="test-authority",
            trace_id="test-trace",
            observation_ordinal=0,
            previous_sha256=None,
            event_id=event_id,
            observation_sha256=observation_sha256,
        )
        locked_observed_at = "2026-08-14T00:01:00.000001Z"
        clock_states: list[bool] = []

        def principal_clock() -> str:
            clock_states.append(connection.in_transaction)
            return locked_observed_at

        committed = storage._commit_principal_binding_observation(
            observation, trusted_clock=principal_clock
        )
        self.assertEqual([True], clock_states)
        self.assertEqual(
            locked_observed_at, committed.authority_time.effective_authority_at
        )
        self.assertNotEqual(observation.observation_sha256, committed.observation_sha256)
        self.assertIsNone(storage.read_current_task_authority(_binding()))
        rotated = storage.read_current_task_authority(new_binding)
        self.assertIsNotNone(rotated)
        assert rotated is not None
        self.assertEqual(current[0].lease_sha256, rotated[0].lease_sha256)
        self.assertEqual(current[1], rotated[1])
        self.assertEqual(
            (locked_observed_at, 2), storage.read_authority_time_high_water()
        )
        storage.close()
        reopened = SQLiteStorage(self.database_path)
        reopened.initialize()
        self.assertIsNone(reopened.read_current_task_authority(_binding()))
        self.assertIsNotNone(reopened.read_current_task_authority(new_binding))
        reopened.close()

    def test_observe_authority_expiry_fences_at_equality(self) -> None:
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        connection = storage._require_connection()
        _insert_task(connection)
        connection.commit()
        expires_at = "2026-08-14T00:02:00.000000Z"
        issue = _change(
            action=AuthorityAction.ISSUE,
            lease_family_id=LEASE_FAMILY_ID,
            expected_head_transition_sha256=EXPECTED_EMPTY_HEAD_SHA256,
            proposed_grants=_task_read_grants(),
            effective_at=TIMESTAMP,
            evidence_expires_at="2026-08-14T01:00:00.000000Z",
            requested_lease_expires_at=expires_at,
            nonce_digit="7",
            current=None,
        )
        _apply_change(storage, issue, source_now=TIMESTAMP)
        expiry_clock_states: list[bool] = []

        def expiry_clock() -> str:
            expiry_clock_states.append(connection.in_transaction)
            return expires_at

        observation = AuthorityService(storage, clock=expiry_clock).observe_authority_expiry(
            _binding(),
            actor="test-authority",
            trace_id="test-expiry",
        )
        self.assertEqual([True], expiry_clock_states)
        current = storage.read_current_task_authority(_binding())
        assert current is not None
        self.assertEqual("expired_observed", current[1].head_kind.value)
        self.assertEqual(1, current[1].head_ordinal)
        self.assertEqual((), current[0].effective_grants(current[1], expires_at))
        self.assertEqual(expires_at, observation.authority_time.effective_authority_at)
        self.assertEqual((expires_at, 2), storage.read_authority_time_high_water())
        self.assertEqual(
            1,
            connection.execute(
                "SELECT count(*) FROM authority_expiry_observations"
            ).fetchone()[0],
        )
        storage.close()
        reopened = SQLiteStorage(self.database_path)
        reopened.initialize()
        self.assertEqual((expires_at, 2), reopened.read_authority_time_high_water())
        reopened.close()

    def test_reopen_rejects_owned_schema_corruption(self) -> None:
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        storage.close()
        with closing(sqlite3.connect(self.database_path)) as connection:
            connection.execute("PRAGMA writable_schema=ON")
            connection.execute(
                """
                UPDATE sqlite_schema
                SET sql = replace(sql, 'audit_schema_version <> 1',
                                       'audit_schema_version <> 2')
                WHERE type='trigger'
                  AND name='trg_authority_block_audits_insert_guard'
                """
            )
            connection.commit()
        reopened = SQLiteStorage(self.database_path)
        with self.assertRaises(MigrationError):
            reopened.initialize()


if __name__ == "__main__":
    unittest.main()
