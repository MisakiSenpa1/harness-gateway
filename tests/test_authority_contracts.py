from __future__ import annotations

import dataclasses
import hashlib
import json
import tempfile
import unittest

from harness_gateway.core.contracts import (
    AUTHORITY_SCHEMA_VERSION,
    EXPECTED_EMPTY_HEAD_SHA256,
    MAX_AUTHORITY_AUDIT_PAYLOAD_BYTES,
    MAX_AUTHORITY_CLOCK_SKEW_SECONDS,
    MAX_PRINCIPAL_HMAC_KEY_ID_BYTES,
    MAX_TASK_CAPABILITY_GRANTS,
    MAX_TASK_CAPABILITY_LEASE_SECONDS,
    TASK_CAPABILITY_LEASE_SCHEMA_VERSION,
    TASK_CAPABILITY_SCHEMA_VERSION,
    AuthorityAction,
    AuthorityBinding,
    AuthorityBlockAudit,
    AuthorityBlockRecordKind,
    AuthorityBlockRecordShape,
    AuthorityChangeRequest,
    AuthorityEvidence,
    AuthorityEvidenceObservation,
    AuthorityEvidenceObservationKind,
    AuthorityEvidenceOriginalMatchDomain,
    AuthorityEvidenceOriginalRecordKind,
    AuthorityExpiryObservation,
    AuthorityHeadKind,
    AuthorityHeadResultIntent,
    AuthorityHeadSnapshot,
    AuthorityIdentifierKind,
    AuthorityLifecycleBundle,
    AuthorityReceipt,
    AuthorityTime,
    AuthorityTransition,
    AuthorizationPhase,
    PrincipalBindingObservation,
    TaskCapability,
    TaskCapabilityGrant,
    TaskCapabilityLease,
    TaskAuthorizationDecision,
    ToolAuthorizationInternalReason,
    ToolAuthorizationPublicReason,
    AuthorityResourceKind,
    ValidationError,
    authority_evidence_id_sha256,
    authority_evidence_comparison_sha256,
    authority_block_grants_sha256,
    authority_block_window_start,
    authority_identifier_sha256,
    canonicalize_task_capability_grants,
    capture_authority_time,
    compute_authority_block_aggregation_key_sha256,
    compute_authority_block_audit_sha256,
    compute_authority_block_binding_sha256,
    compute_authority_evidence_observation_sha256,
    compute_authority_expiry_observation_sha256,
    compute_authority_receipt_sha256,
    compute_authority_transition_sha256,
    compute_principal_binding_observation_sha256,
    compute_task_capability_lease_sha256,
    compute_task_authorization_sha256,
    compute_trusted_principal_binding_equality_sha256,
    execution_target_resource_sha256,
    operation_task_resource_sha256,
    presented_authority_evidence_sha256,
    task_capability_grant_facts,
    tool_transition_intent_sha256,
    workspace_root_resource_sha256,
)
from harness_gateway.core.tasks import normalize_workspace_root


TASK_ID = "00000000-0000-4000-8000-000000000001"
CASE_TASK_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
TASK_SHA = "d342a915b293b5b7923d3dfde66848a02dd20c939b81f7bc3a71e8390ef01827"
LEASE_ID = "00000000-0000-4000-8000-000000000010"
LEASE_FAMILY_ID = "00000000-0000-4000-8000-000000000020"
RECEIPT_ID = "00000000-0000-4000-8000-000000000030"
HEAD_TRANSITION_ID = "00000000-0000-4000-8000-000000000040"
TRANSITION_ID = "00000000-0000-4000-8000-000000000041"
EVENT_ID = "00000000-0000-4000-8000-000000000042"
OBSERVATION_ID = "00000000-0000-4000-8000-000000000043"
AUDIT_ID = "00000000-0000-4000-8000-000000000044"
INVOCATION_ID = "00000000-0000-4000-8000-000000000045"
AUTHORIZATION_ID = "00000000-0000-4000-8000-000000000046"
ISSUED_AT = "2026-08-14T00:00:00.000000Z"
EXPIRES_AT = "2026-08-14T01:00:00.000000Z"


def _semantic_digest(domain: str, **members: object) -> str:
    value = {
        "schema_version": 1,
        "digest_domain": domain,
        **members,
    }
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _grant(
    capability: TaskCapability = TaskCapability.TASK_READ,
    resource_kind: AuthorityResourceKind = AuthorityResourceKind.OPERATION_TASK,
    digest: str = TASK_SHA,
) -> TaskCapabilityGrant:
    return TaskCapabilityGrant(capability, resource_kind, digest)


def _binding(**changes: object) -> AuthorityBinding:
    values: dict[str, object] = {
        "project_id": "project-a",
        "operation_task_id": TASK_ID,
        "stable_principal_binding_id": "binding-a",
        "principal_binding_hmac_key_id": "hmac-key-1",
        "principal_binding_hmac_sha256": "1" * 64,
        "execution_target_id": "offline-local",
        "workspace_root_sha256": "2" * 64,
    }
    values.update(changes)
    return AuthorityBinding(**values)  # type: ignore[arg-type]


def _lease(
    *,
    lease_version: int = 1,
    previous_lease_sha256: str | None = None,
    lease_version_id: str = LEASE_ID,
    issued_at: str = ISSUED_AT,
    not_before: str = ISSUED_AT,
    expires_at: str = EXPIRES_AT,
) -> TaskCapabilityLease:
    binding = _binding()
    grants = (_grant(),)
    digest = compute_task_capability_lease_sha256(
        lease_version_id=lease_version_id,
        lease_family_id=LEASE_FAMILY_ID,
        lease_version=lease_version,
        binding=binding,
        grants=grants,
        issued_at=issued_at,
        not_before=not_before,
        expires_at=expires_at,
        receipt_id=RECEIPT_ID,
        previous_lease_sha256=previous_lease_sha256,
    )
    return TaskCapabilityLease(
        lease_version_id=lease_version_id,
        lease_family_id=LEASE_FAMILY_ID,
        lease_version=lease_version,
        binding=binding,
        grants=grants,
        issued_at=issued_at,
        not_before=not_before,
        expires_at=expires_at,
        receipt_id=RECEIPT_ID,
        previous_lease_sha256=previous_lease_sha256,
        lease_sha256=digest,
    )


def _head(
    lease: TaskCapabilityLease,
    *,
    head_kind: AuthorityHeadKind = AuthorityHeadKind.ACTIVE,
    selected_lease_version: int | None = None,
) -> AuthorityHeadSnapshot:
    return AuthorityHeadSnapshot(
        head_kind=head_kind,
        selected_lease_version_id=lease.lease_version_id,
        selected_lease_sha256=lease.lease_sha256,
        selected_lease_version=(
            lease.lease_version
            if selected_lease_version is None
            else selected_lease_version
        ),
        head_ordinal=0,
        head_transition_id=HEAD_TRANSITION_ID,
        head_transition_sha256="a" * 64,
    )


def _time() -> AuthorityTime:
    return capture_authority_time(ISSUED_AT, high_water_before=None)


def _evidence(
    *,
    action: AuthorityAction = AuthorityAction.ISSUE,
    expected_head_transition_sha256: str = EXPECTED_EMPTY_HEAD_SHA256,
    proposed_grants: tuple[TaskCapabilityGrant, ...] | None = None,
) -> AuthorityEvidence:
    grants = (_grant(),) if proposed_grants is None else proposed_grants
    _, _, proposed_sha, proposed_count = task_capability_grant_facts(grants)
    presented_sha = presented_authority_evidence_sha256(b'{"authority":"evidence"}')
    values: dict[str, object] = {
        "provider_id": "offline-provider",
        "provider_key_id": "offline-key-1",
        "receipt_id": RECEIPT_ID,
        "action": action,
        "lease_family_id": LEASE_FAMILY_ID,
        "expected_head_transition_sha256": expected_head_transition_sha256,
        "binding": _binding(),
        "proposed_grants": grants,
        "evidence_issued_at": ISSUED_AT,
        "evidence_expires_at": "2026-08-14T00:10:00.000000Z",
        "nonce_sha256": "4" * 64,
        "presented_bytes_sha256": presented_sha,
        "presented_receipt_sha256": "5" * 64,
    }
    binding = values["binding"]
    assert isinstance(binding, AuthorityBinding)
    evidence_id = authority_evidence_id_sha256(
        provider_id=str(values["provider_id"]),
        provider_key_id=str(values["provider_key_id"]),
        action=action,
        lease_family_id=LEASE_FAMILY_ID,
        expected_head_transition_sha256=expected_head_transition_sha256,
        project_id=binding.project_id,
        operation_task_id=binding.operation_task_id,
        stable_principal_binding_id=binding.stable_principal_binding_id,
        principal_binding_hmac_key_id=binding.principal_binding_hmac_key_id,
        principal_binding_hmac_sha256=binding.principal_binding_hmac_sha256,
        execution_target_id=binding.execution_target_id,
        workspace_root_sha256=binding.workspace_root_sha256,
        proposed_grants_sha256=proposed_sha,
        proposed_grants_count=proposed_count,
        evidence_issued_at=ISSUED_AT,
        evidence_expires_at="2026-08-14T00:10:00.000000Z",
        nonce_sha256="4" * 64,
    )
    comparison = authority_evidence_comparison_sha256(
        provider_id="offline-provider",
        provider_key_id="offline-key-1",
        evidence_id_sha256=evidence_id,
        nonce_sha256="4" * 64,
        presented_bytes_sha256=presented_sha,
        action=action,
        lease_family_id=LEASE_FAMILY_ID,
        expected_head_transition_sha256=expected_head_transition_sha256,
        project_id=binding.project_id,
        operation_task_id=binding.operation_task_id,
        stable_principal_binding_id=binding.stable_principal_binding_id,
        principal_binding_hmac_key_id=binding.principal_binding_hmac_key_id,
        principal_binding_hmac_sha256=binding.principal_binding_hmac_sha256,
        execution_target_id=binding.execution_target_id,
        workspace_root_sha256=binding.workspace_root_sha256,
        proposed_grants_sha256=proposed_sha,
        proposed_grants_count=proposed_count,
        evidence_issued_at=ISSUED_AT,
        evidence_expires_at="2026-08-14T00:10:00.000000Z",
    )
    return AuthorityEvidence(
        **values,  # type: ignore[arg-type]
        evidence_id_sha256=evidence_id,
        presented_comparison_sha256=comparison,
    )


def _issue_receipt_and_lease() -> tuple[AuthorityReceipt, TaskCapabilityLease]:
    authority_time = _time()
    lease = _lease()
    evidence = _evidence()
    digest = compute_authority_receipt_sha256(
        receipt_id=RECEIPT_ID,
        provider_id=evidence.provider_id,
        provider_key_id=evidence.provider_key_id,
        action=AuthorityAction.ISSUE,
        lease_family_id=LEASE_FAMILY_ID,
        expected_head_transition_sha256=EXPECTED_EMPTY_HEAD_SHA256,
        binding=evidence.binding,
        prior_selected_grants=(),
        prior_effective_grants=(),
        result_selected_grants=lease.grants,
        result_effective_grants=lease.grants,
        proposed_grants=evidence.proposed_grants,
        old_lease_sha256=None,
        new_lease_sha256=lease.lease_sha256,
        result_selected_lease_sha256=lease.lease_sha256,
        authority_time=authority_time,
        evidence_issued_at=evidence.evidence_issued_at,
        evidence_expires_at=evidence.evidence_expires_at,
        evidence_id_sha256=evidence.evidence_id_sha256,
        nonce_sha256=evidence.nonce_sha256,
        presented_bytes_sha256=evidence.presented_bytes_sha256,
        evidence_comparison_sha256=evidence.presented_comparison_sha256,
        consumption_outcome="accepted_once",
        authority_transition_id=TRANSITION_ID,
        authority_audit_event_id=EVENT_ID,
        external_reference=None,
    )
    receipt = AuthorityReceipt(
        receipt_id=RECEIPT_ID,
        provider_id=evidence.provider_id,
        provider_key_id=evidence.provider_key_id,
        action=AuthorityAction.ISSUE,
        lease_family_id=LEASE_FAMILY_ID,
        expected_head_transition_sha256=EXPECTED_EMPTY_HEAD_SHA256,
        binding=evidence.binding,
        prior_selected_grants=(),
        prior_effective_grants=(),
        result_selected_grants=lease.grants,
        result_effective_grants=lease.grants,
        proposed_grants=evidence.proposed_grants,
        old_lease_sha256=None,
        new_lease_sha256=lease.lease_sha256,
        result_selected_lease_sha256=lease.lease_sha256,
        authority_time=authority_time,
        evidence_issued_at=evidence.evidence_issued_at,
        evidence_expires_at=evidence.evidence_expires_at,
        evidence_id_sha256=evidence.evidence_id_sha256,
        nonce_sha256=evidence.nonce_sha256,
        presented_bytes_sha256=evidence.presented_bytes_sha256,
        evidence_comparison_sha256=evidence.presented_comparison_sha256,
        authority_transition_id=TRANSITION_ID,
        authority_audit_event_id=EVENT_ID,
        receipt_sha256=digest,
    )
    return receipt, lease


class AuthorityContractTests(unittest.TestCase):
    def test_schema_and_bound_constants_are_frozen(self) -> None:
        self.assertEqual(1, AUTHORITY_SCHEMA_VERSION)
        self.assertEqual(1, TASK_CAPABILITY_SCHEMA_VERSION)
        self.assertEqual(1, TASK_CAPABILITY_LEASE_SCHEMA_VERSION)
        self.assertEqual(32, MAX_TASK_CAPABILITY_GRANTS)
        self.assertEqual(3_600, MAX_TASK_CAPABILITY_LEASE_SECONDS)
        self.assertEqual(30, MAX_AUTHORITY_CLOCK_SKEW_SECONDS)
        self.assertEqual(64, MAX_PRINCIPAL_HMAC_KEY_ID_BYTES)
        self.assertEqual("0" * 64, EXPECTED_EMPTY_HEAD_SHA256)

    def test_grant_canonical_json_and_digest_are_exact(self) -> None:
        grant = _grant()
        grants, canonical, digest, count = task_capability_grant_facts((grant,))
        expected_json = (
            '[{"capability":"harness.task.read",'
            '"resource_identity_digest":"' + TASK_SHA + '",'
            '"resource_kind":"operation_task"}]'
        )
        self.assertEqual((grant,), grants)
        self.assertEqual(expected_json, canonical)
        self.assertEqual(1, count)
        self.assertEqual(
            _semantic_digest(
                "harness.gateway.authority.grants.v1",
                grants_json=json.loads(expected_json),
                grants_count=1,
            ),
            digest,
        )

    def test_grant_requires_canonical_values_and_exact_resource_matrix(self) -> None:
        with self.assertRaises(ValidationError):
            TaskCapabilityGrant(
                "HARNESS.TASK.READ",  # type: ignore[arg-type]
                AuthorityResourceKind.OPERATION_TASK,
                TASK_SHA,
            )
        with self.assertRaises(ValidationError):
            _grant(digest="A" * 64)
        with self.assertRaises(ValidationError):
            _grant(resource_kind=AuthorityResourceKind.EXECUTION_TARGET)

        target = _grant(
            TaskCapability.PROCESS_EXEC,
            AuthorityResourceKind.EXECUTION_TARGET,
            "3" * 64,
        )
        workspace = _grant(
            TaskCapability.PROCESS_EXEC,
            AuthorityResourceKind.WORKSPACE_ROOT,
            "4" * 64,
        )
        self.assertEqual(
            (target, workspace),
            tuple(sorted((workspace, target), key=lambda item: item.canonical_value["resource_kind"])),
        )

    def test_grant_tuple_rejects_unsorted_duplicate_and_empty_when_required(self) -> None:
        read = _grant()
        write = _grant(TaskCapability.TASK_WRITE)
        with self.assertRaises(ValidationError):
            canonicalize_task_capability_grants((write, read))
        with self.assertRaises(ValidationError):
            canonicalize_task_capability_grants((read, read))
        with self.assertRaises(ValidationError):
            canonicalize_task_capability_grants((), require_nonempty=True)

    def test_resource_digests_use_normalized_canonical_preimages(self) -> None:
        self.assertEqual(TASK_SHA, operation_task_resource_sha256(TASK_ID))
        with self.assertRaises(ValidationError):
            operation_task_resource_sha256(CASE_TASK_ID.upper())
        with self.assertRaises(ValidationError):
            execution_target_resource_sha256("OFFLINE-local")

        with tempfile.TemporaryDirectory() as root:
            normalized = normalize_workspace_root(root)
            expected = _semantic_digest(
                "harness.gateway.resource.workspace_root.v1",
                workspace_root=normalized,
            )
            self.assertEqual(expected, workspace_root_resource_sha256(root))

    def test_authority_binding_is_strict_and_family_key_is_stable(self) -> None:
        binding = _binding()
        rotated = _binding(
            principal_binding_hmac_key_id="hmac-key-2",
            principal_binding_hmac_sha256="3" * 64,
        )
        self.assertEqual(binding.stable_family_key, rotated.stable_family_key)
        self.assertNotEqual(
            binding.principal_binding_hmac_sha256,
            rotated.principal_binding_hmac_sha256,
        )
        with self.assertRaises(ValidationError):
            _binding(operation_task_id=CASE_TASK_ID.upper())
        with self.assertRaises(ValidationError):
            _binding(execution_target_id="OFFLINE-local")
        with self.assertRaises(ValidationError):
            _binding(principal_binding_hmac_key_id="HMAC-key-1")
        with self.assertRaises(ValidationError):
            _binding(workspace_root_sha256="A" * 64)

    def test_trusted_time_genesis_and_monotonic_clamp(self) -> None:
        source = "2026-08-14T00:00:00.000000Z"
        genesis = capture_authority_time(
            source, high_water_before=None, previous_version=0
        )
        self.assertEqual(source, genesis.source_now)
        self.assertEqual(source, genesis.authority_time_high_water_before)
        self.assertEqual(source, genesis.effective_authority_at)
        self.assertEqual(source, genesis.authority_time_high_water_after)
        self.assertEqual(1, genesis.authority_time_version)

        before = "2026-08-14T00:00:20.000000Z"
        clamped = capture_authority_time(
            "2026-08-14T00:00:10.000000Z",
            high_water_before=before,
            previous_version=1,
        )
        self.assertEqual(before, clamped.effective_authority_at)
        self.assertEqual(before, clamped.authority_time_high_water_after)
        self.assertEqual(2, clamped.authority_time_version)

    def test_trusted_time_rejects_version_gaps_and_excessive_rollback(self) -> None:
        source = "2026-08-14T00:00:00.000000Z"
        before = "2026-08-14T00:00:30.000000Z"
        allowed = capture_authority_time(
            source, high_water_before=before, previous_version=1
        )
        self.assertEqual(before, allowed.effective_authority_at)
        with self.assertRaises(ValidationError):
            capture_authority_time(
                source,
                high_water_before="2026-08-14T00:00:30.000001Z",
                previous_version=1,
            )
        with self.assertRaises(ValidationError):
            capture_authority_time(source, high_water_before=None, previous_version=1)
        with self.assertRaises(ValidationError):
            capture_authority_time(source, high_water_before=before, previous_version=0)
        with self.assertRaises(ValidationError):
            AuthorityTime(
                source_now=source,
                authority_time_high_water_before=before,
                effective_authority_at=before,
                authority_time_high_water_after=source,
                authority_time_version=2,
            )

    def test_lease_digest_and_linkage_are_exact(self) -> None:
        lease = _lease()
        self.assertEqual(
            compute_task_capability_lease_sha256(
                lease_version_id=lease.lease_version_id,
                lease_family_id=lease.lease_family_id,
                lease_version=lease.lease_version,
                binding=lease.binding,
                grants=lease.grants,
                issued_at=lease.issued_at,
                not_before=lease.not_before,
                expires_at=lease.expires_at,
                receipt_id=lease.receipt_id,
                previous_lease_sha256=lease.previous_lease_sha256,
            ),
            lease.lease_sha256,
        )
        with self.assertRaises(ValidationError):
            dataclasses.replace(lease, lease_sha256="f" * 64)
        with self.assertRaises(ValidationError):
            compute_task_capability_lease_sha256(
                lease_version_id=LEASE_ID,
                lease_family_id=LEASE_FAMILY_ID,
                lease_version=1,
                binding=_binding(),
                grants=(_grant(),),
                issued_at=ISSUED_AT,
                not_before=ISSUED_AT,
                expires_at=EXPIRES_AT,
                receipt_id=RECEIPT_ID,
                previous_lease_sha256="e" * 64,
            )
        with self.assertRaises(ValidationError):
            compute_task_capability_lease_sha256(
                lease_version_id=LEASE_ID,
                lease_family_id=LEASE_FAMILY_ID,
                lease_version=2,
                binding=_binding(),
                grants=(_grant(),),
                issued_at=ISSUED_AT,
                not_before=ISSUED_AT,
                expires_at=EXPIRES_AT,
                receipt_id=RECEIPT_ID,
                previous_lease_sha256=None,
            )
        second = _lease(lease_version=2, previous_lease_sha256=lease.lease_sha256)
        self.assertEqual(2, second.lease_version)

    def test_lease_window_is_equal_start_and_bounded(self) -> None:
        with self.assertRaises(ValidationError):
            compute_task_capability_lease_sha256(
                lease_version_id=LEASE_ID,
                lease_family_id=LEASE_FAMILY_ID,
                lease_version=1,
                binding=_binding(),
                grants=(_grant(),),
                issued_at=ISSUED_AT,
                not_before="2026-08-14T00:00:00.000001Z",
                expires_at=EXPIRES_AT,
                receipt_id=RECEIPT_ID,
                previous_lease_sha256=None,
            )
        with self.assertRaises(ValidationError):
            compute_task_capability_lease_sha256(
                lease_version_id=LEASE_ID,
                lease_family_id=LEASE_FAMILY_ID,
                lease_version=1,
                binding=_binding(),
                grants=(_grant(),),
                issued_at=ISSUED_AT,
                not_before=ISSUED_AT,
                expires_at="2026-08-14T01:00:00.000001Z",
                receipt_id=RECEIPT_ID,
                previous_lease_sha256=None,
            )

    def test_head_digest_and_half_open_effective_grants(self) -> None:
        lease = _lease()
        head = _head(lease)
        self.assertEqual(
            _semantic_digest(
                "harness.gateway.authority.head-snapshot.v1",
                **head.canonical_value,
            ),
            head.head_sha256,
        )
        self.assertEqual(lease.grants, lease.effective_grants(head, ISSUED_AT))
        self.assertEqual((), lease.effective_grants(head, EXPIRES_AT))
        self.assertEqual(
            (),
            lease.effective_grants(
                _head(lease, head_kind=AuthorityHeadKind.REVOKED), ISSUED_AT
            ),
        )
        self.assertEqual(
            (), lease.effective_grants(_head(lease, selected_lease_version=2), ISSUED_AT)
        )
        with self.assertRaises(ValidationError):
            lease.effective_grants(object(), ISSUED_AT)  # type: ignore[arg-type]

    def test_evidence_id_conformance_vector_and_presented_bytes_digest(self) -> None:
        self.assertEqual(
            "e57b755933acd944ff6e73379f5c0a502347b23daa2f766866417e957803d13f",
            authority_evidence_id_sha256(
                provider_id="offline-provider",
                provider_key_id="offline-key-1",
                action="issue",
                lease_family_id="00000000-0000-4000-8000-000000000010",
                expected_head_transition_sha256="0" * 64,
                project_id="project-a",
                operation_task_id=TASK_ID,
                stable_principal_binding_id="binding-a",
                principal_binding_hmac_key_id="hmac-key-1",
                principal_binding_hmac_sha256="1" * 64,
                execution_target_id="offline-local",
                workspace_root_sha256="2" * 64,
                proposed_grants_sha256="3" * 64,
                proposed_grants_count=1,
                evidence_issued_at="2026-08-12T00:00:00.000000Z",
                evidence_expires_at="2026-08-12T00:10:00.000000Z",
                nonce_sha256="4" * 64,
            ),
        )
        presented = b'{"authority":"evidence"}'
        self.assertEqual(
            hashlib.sha256(presented).hexdigest(),
            presented_authority_evidence_sha256(presented),
        )
        with self.assertRaises(ValidationError):
            presented_authority_evidence_sha256(b"")
        with self.assertRaises(ValidationError):
            presented_authority_evidence_sha256(
                b"x" * (MAX_AUTHORITY_AUDIT_PAYLOAD_BYTES + 1)
            )

    def test_authorization_phase_edges_and_public_digest_helper_are_exact(self) -> None:
        lease = _lease()
        head = _head(lease)
        transition_intent = tool_transition_intent_sha256(
            invocation_id=INVOCATION_ID,
            request_sha256="5" * 64,
            phase=AuthorizationPhase.PREPARE,
            invocation_expected_state="absent",
            invocation_expected_version=-1,
            invocation_authorized_state="prepared",
            invocation_authorized_version=0,
            invocation_transition_id=TRANSITION_ID,
        )
        digest = compute_task_authorization_sha256(
            authorization_id=AUTHORIZATION_ID,
            authorization_phase=AuthorizationPhase.PREPARE,
            invocation_id=INVOCATION_ID,
            request_sha256="5" * 64,
            operation_task_id=TASK_ID,
            operation_task_version=0,
            invocation_expected_state="absent",
            invocation_expected_version=-1,
            invocation_authorized_state="prepared",
            invocation_authorized_version=0,
            invocation_transition_id=TRANSITION_ID,
            authorized_transition_intent_sha256=transition_intent,
            binding=_binding(),
            lease=lease,
            head=head,
            tool_binding_sha256="7" * 64,
            required_grants=lease.grants,
            effective_grants=lease.grants,
            authority_time=_time(),
        )
        decision = TaskAuthorizationDecision(
            authorization_id=AUTHORIZATION_ID,
            authorization_phase=AuthorizationPhase.PREPARE,
            invocation_id=INVOCATION_ID,
            request_sha256="5" * 64,
            operation_task_id=TASK_ID,
            operation_task_version=0,
            invocation_expected_state="absent",
            invocation_expected_version=-1,
            invocation_authorized_state="prepared",
            invocation_authorized_version=0,
            invocation_transition_id=TRANSITION_ID,
            authorized_transition_intent_sha256=transition_intent,
            binding=_binding(),
            lease=lease,
            head=head,
            tool_binding_sha256="7" * 64,
            required_grants=lease.grants,
            effective_grants=lease.grants,
            authority_time=_time(),
            authorization_sha256=digest,
        )
        self.assertTrue(decision.allowed)
        with self.assertRaises(ValidationError):
            dataclasses.replace(
                decision,
                invocation_expected_state="prepared",
                invocation_expected_version=0,
            )

    def test_change_request_freezes_version_action_result_window(self) -> None:
        evidence = _evidence()
        request = AuthorityChangeRequest(
            evidence=evidence,
            actor="tester",
            trace_id="trace-1",
            effective_authority_at=ISSUED_AT,
            current_head=None,
            current_lease=None,
            requested_lease_expires_at=EXPIRES_AT,
        )
        self.assertEqual(EXPIRES_AT, request.requested_lease_expires_at)
        with self.assertRaises(ValidationError):
            dataclasses.replace(request, requested_lease_expires_at=None)

    def test_receipt_transition_and_lifecycle_bundle_close_digest_dag(self) -> None:
        receipt, lease = _issue_receipt_and_lease()
        intent = AuthorityHeadResultIntent(
            head_kind=AuthorityHeadKind.ACTIVE,
            selected_lease_version_id=lease.lease_version_id,
            selected_lease_sha256=lease.lease_sha256,
            selected_lease_version=lease.lease_version,
            head_ordinal=0,
            head_transition_id=TRANSITION_ID,
        )
        transition_digest = compute_authority_transition_sha256(
            transition_id=TRANSITION_ID,
            lease_family_id=LEASE_FAMILY_ID,
            operation_task_id=TASK_ID,
            head_ordinal=0,
            from_head_kind=None,
            to_head_kind=AuthorityHeadKind.ACTIVE,
            action=AuthorityAction.ISSUE,
            expected_head=None,
            result_head=intent,
            selected_lease_version_id=lease.lease_version_id,
            selected_lease_sha256=lease.lease_sha256,
            receipt_id=receipt.receipt_id,
            receipt_sha256=receipt.receipt_sha256,
            expiry_observation_id=None,
            expiry_observation_sha256=None,
            authority_time=receipt.authority_time,
            actor="tester",
            trace_id="trace-1",
            event_id=EVENT_ID,
            previous_sha256=None,
        )
        transition = AuthorityTransition(
            transition_id=TRANSITION_ID,
            lease_family_id=LEASE_FAMILY_ID,
            operation_task_id=TASK_ID,
            head_ordinal=0,
            from_head_kind=None,
            to_head_kind=AuthorityHeadKind.ACTIVE,
            action=AuthorityAction.ISSUE,
            expected_head=None,
            result_head=intent,
            selected_lease_version_id=lease.lease_version_id,
            selected_lease_sha256=lease.lease_sha256,
            receipt_id=receipt.receipt_id,
            receipt_sha256=receipt.receipt_sha256,
            expiry_observation_id=None,
            expiry_observation_sha256=None,
            authority_time=receipt.authority_time,
            actor="tester",
            trace_id="trace-1",
            event_id=EVENT_ID,
            previous_sha256=None,
            transition_sha256=transition_digest,
        )
        result_head = AuthorityHeadSnapshot(
            head_kind=AuthorityHeadKind.ACTIVE,
            selected_lease_version_id=lease.lease_version_id,
            selected_lease_sha256=lease.lease_sha256,
            selected_lease_version=lease.lease_version,
            head_ordinal=0,
            head_transition_id=TRANSITION_ID,
            head_transition_sha256=transition_digest,
        )
        AuthorityLifecycleBundle(receipt, lease, transition, result_head)
        with self.assertRaises(ValidationError):
            dataclasses.replace(receipt, receipt_sha256="f" * 64)
        with self.assertRaises(ValidationError):
            dataclasses.replace(receipt, proposed_grants=())

    def test_expiry_observation_commits_selected_but_no_effective_grants(self) -> None:
        lease = _lease()
        expected_head = _head(lease)
        result_head = AuthorityHeadResultIntent(
            head_kind=AuthorityHeadKind.EXPIRED_OBSERVED,
            selected_lease_version_id=lease.lease_version_id,
            selected_lease_sha256=lease.lease_sha256,
            selected_lease_version=lease.lease_version,
            head_ordinal=1,
            head_transition_id=TRANSITION_ID,
        )
        time = capture_authority_time(EXPIRES_AT, high_water_before=None)
        digest = compute_authority_expiry_observation_sha256(
            observation_id=OBSERVATION_ID,
            lease_family_id=LEASE_FAMILY_ID,
            operation_task_id=TASK_ID,
            expected_head=expected_head,
            result_head=result_head,
            prior_selected_grants=lease.grants,
            prior_effective_grants=(),
            result_selected_grants=lease.grants,
            result_effective_grants=(),
            expired_lease_sha256=lease.lease_sha256,
            authority_time=time,
            observation_ordinal=0,
            previous_sha256=None,
            authority_transition_id=TRANSITION_ID,
            authority_audit_event_id=EVENT_ID,
        )
        observation = AuthorityExpiryObservation(
            observation_id=OBSERVATION_ID,
            lease_family_id=LEASE_FAMILY_ID,
            operation_task_id=TASK_ID,
            expected_head=expected_head,
            result_head=result_head,
            prior_selected_grants=lease.grants,
            prior_effective_grants=(),
            result_selected_grants=lease.grants,
            result_effective_grants=(),
            expired_lease_sha256=lease.lease_sha256,
            authority_time=time,
            observation_ordinal=0,
            previous_sha256=None,
            authority_transition_id=TRANSITION_ID,
            authority_audit_event_id=EVENT_ID,
            observation_sha256=digest,
        )
        self.assertEqual(AuthorityHeadKind.EXPIRED_OBSERVED, observation.result_head.head_kind)

    def test_evidence_observation_matrix_and_digest_are_closed(self) -> None:
        evidence = _evidence()
        digest = compute_authority_evidence_observation_sha256(
            observation_id=OBSERVATION_ID,
            evidence=evidence,
            original_match_domain=AuthorityEvidenceOriginalMatchDomain.SELF,
            original_record_kind=AuthorityEvidenceOriginalRecordKind.SELF,
            original_receipt_id=None,
            original_observation_id=None,
            original_comparison_sha256=evidence.presented_comparison_sha256,
            observation_kind=AuthorityEvidenceObservationKind.REJECTED_ORIGINAL,
            authority_time=_time(),
            evidence_ordinal=0,
            previous_sha256=None,
            linked_block_audit_id=AUDIT_ID,
            event_id=EVENT_ID,
        )
        observation = AuthorityEvidenceObservation(
            observation_id=OBSERVATION_ID,
            evidence=evidence,
            original_match_domain=AuthorityEvidenceOriginalMatchDomain.SELF,
            original_record_kind=AuthorityEvidenceOriginalRecordKind.SELF,
            original_receipt_id=None,
            original_observation_id=None,
            original_comparison_sha256=evidence.presented_comparison_sha256,
            observation_kind=AuthorityEvidenceObservationKind.REJECTED_ORIGINAL,
            authority_time=_time(),
            evidence_ordinal=0,
            previous_sha256=None,
            linked_block_audit_id=AUDIT_ID,
            event_id=EVENT_ID,
            observation_sha256=digest,
        )
        with self.assertRaises(ValidationError):
            dataclasses.replace(observation, linked_block_audit_id=None)

    def test_principal_binding_observation_is_authority_neutral_and_exact(self) -> None:
        binding = _binding()
        head = _head(_lease())
        trusted = compute_trusted_principal_binding_equality_sha256(
            lease_family_id=LEASE_FAMILY_ID,
            binding=binding,
            old_provider_id="offline-provider",
            old_provider_key_id="offline-key-1",
            old_principal_binding_hmac_key_id="hmac-key-1",
            old_principal_binding_hmac_sha256="1" * 64,
            new_provider_id="offline-provider",
            new_provider_key_id="offline-key-2",
            new_principal_binding_hmac_key_id="hmac-key-2",
            new_principal_binding_hmac_sha256="2" * 64,
            current_head=head,
        )
        kwargs = {
            "observation_id": OBSERVATION_ID,
            "lease_family_id": LEASE_FAMILY_ID,
            "binding": binding,
            "old_provider_id": "offline-provider",
            "old_provider_key_id": "offline-key-1",
            "old_principal_binding_hmac_key_id": "hmac-key-1",
            "old_principal_binding_hmac_sha256": "1" * 64,
            "new_provider_id": "offline-provider",
            "new_provider_key_id": "offline-key-2",
            "new_principal_binding_hmac_key_id": "hmac-key-2",
            "new_principal_binding_hmac_sha256": "2" * 64,
            "trusted_equality_evidence_sha256": trusted,
            "current_head": head,
            "authority_time": _time(),
            "actor": "tester",
            "trace_id": "trace-1",
            "observation_ordinal": 0,
            "previous_sha256": None,
            "event_id": EVENT_ID,
        }
        digest = compute_principal_binding_observation_sha256(**kwargs)  # type: ignore[arg-type]
        observation = PrincipalBindingObservation(
            **kwargs, observation_sha256=digest  # type: ignore[arg-type]
        )
        self.assertEqual(head, observation.current_head)
        with self.assertRaises(ValidationError):
            dataclasses.replace(observation, trusted_equality_evidence_sha256="f" * 64)

    def test_digest_only_block_full_record_and_aggregation_key(self) -> None:
        binding = _binding()
        project_sha = authority_identifier_sha256(
            AuthorityIdentifierKind.PROJECT, binding.project_id
        )
        stable_sha = authority_identifier_sha256(
            AuthorityIdentifierKind.STABLE_PRINCIPAL_BINDING,
            binding.stable_principal_binding_id,
        )
        task_sha = operation_task_resource_sha256(binding.operation_task_id)
        target_sha = execution_target_resource_sha256(binding.execution_target_id)
        binding_sha = compute_authority_block_binding_sha256(
            project_sha256=project_sha,
            operation_task_sha256=task_sha,
            stable_principal_binding_sha256=stable_sha,
            execution_target_sha256=target_sha,
            workspace_root_sha256=binding.workspace_root_sha256,
        )
        invocation_sha = authority_identifier_sha256(
            AuthorityIdentifierKind.TOOL_INVOCATION, INVOCATION_ID
        )
        required_sha, required_count = authority_block_grants_sha256((_grant(),))
        missing_sha, missing_count = authority_block_grants_sha256(
            (_grant(),), missing=True
        )
        optional = {
            "authority_action": None,
            "provider_id_sha256": None,
            "provider_key_id_sha256": None,
            "expected_head_transition_sha256": None,
            "receipt_id_sha256": None,
            "presented_receipt_sha256": None,
            "evidence_id_sha256": None,
            "nonce_sha256": None,
            "evidence_observation_sha256": None,
        }
        aggregation = compute_authority_block_aggregation_key_sha256(
            record_kind=AuthorityBlockRecordKind.TOOL_AUTHORIZATION_DENIAL,
            public_reason=ToolAuthorizationPublicReason.CAPABILITY_REQUIRED,
            internal_reason=ToolAuthorizationInternalReason.GRANT_MISSING,
            binding_sha256=binding_sha,
            invocation_id_sha256=invocation_sha,
            request_sha256="5" * 64,
            tool_binding_sha256="6" * 64,
            required_grants_sha256=required_sha,
            required_grants_count=required_count,
            missing_grants_sha256=missing_sha,
            missing_grants_count=missing_count,
            **optional,
        )
        time = _time()
        fields = {
            "audit_id": AUDIT_ID,
            "record_kind": AuthorityBlockRecordKind.TOOL_AUTHORIZATION_DENIAL,
            "record_shape": AuthorityBlockRecordShape.FULL,
            "window_start": authority_block_window_start(time.effective_authority_at),
            "aggregation_key_sha256": aggregation,
            "aggregation_ordinal": 0,
            "public_reason": ToolAuthorizationPublicReason.CAPABILITY_REQUIRED,
            "internal_reason": ToolAuthorizationInternalReason.GRANT_MISSING,
            "project_sha256": project_sha,
            "operation_task_sha256": task_sha,
            "stable_principal_binding_sha256": stable_sha,
            "execution_target_sha256": target_sha,
            "workspace_root_sha256": binding.workspace_root_sha256,
            "binding_sha256": binding_sha,
            "authority_time": time,
            "previous_sha256": None,
            "occurrence_count": 1,
            "invocation_id_sha256": invocation_sha,
            "request_sha256": "5" * 64,
            "tool_binding_sha256": "6" * 64,
            "required_grants_sha256": required_sha,
            "required_grants_count": required_count,
            "missing_grants_sha256": missing_sha,
            "missing_grants_count": missing_count,
            **optional,
            "created_at": time.effective_authority_at,
            "event_id": EVENT_ID,
        }
        record_digest = compute_authority_block_audit_sha256(**fields)  # type: ignore[arg-type]
        block = AuthorityBlockAudit(
            **fields, record_sha256=record_digest  # type: ignore[arg-type]
        )
        self.assertEqual(aggregation, block.aggregation_key_sha256)
        with self.assertRaises(ValidationError):
            dataclasses.replace(block, missing_grants_sha256=None)


if __name__ == "__main__":
    unittest.main()
