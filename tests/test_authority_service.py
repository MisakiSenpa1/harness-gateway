from __future__ import annotations

import dataclasses
import hashlib
import hmac
import json
import unittest
from typing import Callable

import harness_gateway.authority as authority_api
from harness_gateway.authority import AuthorityService, OfflineTrustedAuthorityProvider
from harness_gateway.core.contracts import (
    AuthorityAction,
    AuthorityBinding,
    AuthorityEvidence,
    AuthorityExpiryObservation,
    AuthorityHeadKind,
    AuthorityHeadResultIntent,
    AuthorityHeadSnapshot,
    AuthorityReceipt,
    AuthorityResourceKind,
    AuthorizationPhase,
    PrincipalBindingObservation,
    PrincipalBindingRotationEvidence,
    TaskAuthorizationDecision,
    TaskCapability,
    TaskCapabilityGrant,
    TaskCapabilityLease,
    ToolAdapterId,
    ToolAuthorizationBlock,
    ToolAuthorizationInternalReason,
    ToolAuthorizationPublicReason,
    ToolBinding,
    ToolEffect,
    ToolInvocation,
    ToolInvocationRequest,
    ToolInvocationState,
    ValidationError,
    authority_evidence_id_sha256,
    capture_authority_time,
    compute_authority_receipt_sha256,
    compute_authority_expiry_observation_sha256,
    compute_principal_binding_observation_sha256,
    compute_task_capability_lease_sha256,
    compute_trusted_principal_binding_equality_sha256,
    operation_task_resource_sha256,
    task_capability_grant_facts,
    tool_argument_facts,
)


TASK_ID = "00000000-0000-4000-8000-000000000001"
INVOCATION_ID = "00000000-0000-4000-8000-000000000002"
LEASE_ID = "00000000-0000-4000-8000-000000000003"
FAMILY_ID = "00000000-0000-4000-8000-000000000004"
RECEIPT_ID = "00000000-0000-4000-8000-000000000005"
HEAD_TRANSITION_ID = "00000000-0000-4000-8000-000000000006"
AUTHORITY_TRANSITION_ID = "00000000-0000-4000-8000-000000000007"
AUDIT_ID = "00000000-0000-4000-8000-000000000008"
NOW = "2026-08-15T00:00:00.000000Z"
NOW_LATER = "2026-08-15T00:00:01.000000Z"
EXPIRES = "2026-08-15T01:00:00.000000Z"
DEADLINE = "2026-08-15T01:00:00.000000Z"
VERIFY_KEY_1 = b"offline-authority-verify-key-1!"[:32].ljust(32, b"1")
VERIFY_KEY_2 = b"offline-authority-verify-key-2!"[:32].ljust(32, b"2")


def _binding(**changes: object) -> AuthorityBinding:
    values: dict[str, object] = {
        "project_id": "project-a",
        "operation_task_id": TASK_ID,
        "stable_principal_binding_id": "principal-a",
        "principal_binding_hmac_key_id": "hmac-key-1",
        "principal_binding_hmac_sha256": "1" * 64,
        "execution_target_id": "offline-local",
        "workspace_root_sha256": "2" * 64,
    }
    values.update(changes)
    return AuthorityBinding(**values)  # type: ignore[arg-type]


def _grant(capability: TaskCapability = TaskCapability.TASK_READ) -> TaskCapabilityGrant:
    return TaskCapabilityGrant(
        capability,
        AuthorityResourceKind.OPERATION_TASK,
        operation_task_resource_sha256(TASK_ID),
    )


def _lease(
    *,
    binding: AuthorityBinding | None = None,
    grants: tuple[TaskCapabilityGrant, ...] | None = None,
    issued_at: str = NOW,
    expires_at: str = EXPIRES,
) -> TaskCapabilityLease:
    selected_binding = binding or _binding()
    selected_grants = grants or (_grant(),)
    digest = compute_task_capability_lease_sha256(
        lease_version_id=LEASE_ID,
        lease_family_id=FAMILY_ID,
        lease_version=1,
        binding=selected_binding,
        grants=selected_grants,
        issued_at=issued_at,
        not_before=issued_at,
        expires_at=expires_at,
        receipt_id=RECEIPT_ID,
        previous_lease_sha256=None,
    )
    return TaskCapabilityLease(
        lease_version_id=LEASE_ID,
        lease_family_id=FAMILY_ID,
        lease_version=1,
        binding=selected_binding,
        grants=selected_grants,
        issued_at=issued_at,
        not_before=issued_at,
        expires_at=expires_at,
        receipt_id=RECEIPT_ID,
        previous_lease_sha256=None,
        lease_sha256=digest,
    )


def _head(
    lease: TaskCapabilityLease,
    kind: AuthorityHeadKind = AuthorityHeadKind.ACTIVE,
) -> AuthorityHeadSnapshot:
    return AuthorityHeadSnapshot(
        head_kind=kind,
        selected_lease_version_id=lease.lease_version_id,
        selected_lease_sha256=lease.lease_sha256,
        selected_lease_version=lease.lease_version,
        head_ordinal=0,
        head_transition_id=HEAD_TRANSITION_ID,
        head_transition_sha256="3" * 64,
    )


def _tool_binding(
    grants: tuple[TaskCapabilityGrant, ...] | None = None,
) -> ToolBinding:
    return ToolBinding.create(
        adapter_id=ToolAdapterId.OFFLINE_FAKE.value,
        tool_name="offline.echo",
        effect=ToolEffect.READ_ONLY,
        execution_target_id="offline-local",
        required_grants=grants or (_grant(),),
    )


def _request(arguments_json: str = '{"secret":"not-for-audit"}') -> ToolInvocationRequest:
    return ToolInvocationRequest(
        invocation_id=INVOCATION_ID,
        operation_task_id=TASK_ID,
        tool_name="offline.echo",
        arguments_json=arguments_json,
        actor="tester",
        trace_id="trace-a",
        deadline_at=DEADLINE,
    )


def _canonical_json_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _presentation(
    *,
    provider_id: str = "offline-provider",
    provider_key_id: str = "offline-key-1",
    verify_key: bytes = VERIFY_KEY_1,
    action: AuthorityAction = AuthorityAction.RENEW,
    binding: AuthorityBinding | None = None,
    grants: tuple[TaskCapabilityGrant, ...] | None = None,
    nonce: bytes = b"n" * 32,
) -> bytes:
    selected_binding = binding or _binding()
    selected_grants = grants if grants is not None else (_grant(),)
    canonical_grants, _, grants_sha256, grants_count = task_capability_grant_facts(
        selected_grants
    )
    nonce_sha256 = hashlib.sha256(nonce).hexdigest()
    evidence_id = authority_evidence_id_sha256(
        provider_id=provider_id,
        provider_key_id=provider_key_id,
        action=action,
        lease_family_id=FAMILY_ID,
        expected_head_transition_sha256="3" * 64,
        project_id=selected_binding.project_id,
        operation_task_id=selected_binding.operation_task_id,
        stable_principal_binding_id=selected_binding.stable_principal_binding_id,
        principal_binding_hmac_key_id=selected_binding.principal_binding_hmac_key_id,
        principal_binding_hmac_sha256=selected_binding.principal_binding_hmac_sha256,
        execution_target_id=selected_binding.execution_target_id,
        workspace_root_sha256=selected_binding.workspace_root_sha256,
        proposed_grants_sha256=grants_sha256,
        proposed_grants_count=grants_count,
        evidence_issued_at=NOW,
        evidence_expires_at="2026-08-15T00:05:00.000000Z",
        nonce_sha256=nonce_sha256,
    )
    receipt = {
        "receipt_id": RECEIPT_ID,
        "action": action.value,
        "lease_family_id": FAMILY_ID,
        "expected_head_transition_sha256": "3" * 64,
        "binding": {
            "project_id": selected_binding.project_id,
            "operation_task_id": selected_binding.operation_task_id,
            "stable_principal_binding_id": selected_binding.stable_principal_binding_id,
            "principal_binding_hmac_key_id": selected_binding.principal_binding_hmac_key_id,
            "principal_binding_hmac_sha256": selected_binding.principal_binding_hmac_sha256,
            "execution_target_id": selected_binding.execution_target_id,
            "workspace_root_sha256": selected_binding.workspace_root_sha256,
        },
        "proposed_grants": [grant.canonical_value for grant in canonical_grants],
        "evidence_issued_at": NOW,
        "evidence_expires_at": "2026-08-15T00:05:00.000000Z",
        "evidence_id_sha256": evidence_id,
        "nonce_hex": nonce.hex(),
        "external_reference": None,
    }
    signature_preimage = {
        "schema_version": 1,
        "digest_domain": (
            "harness.gateway.authority.offline-presentation-signature.v1"
        ),
        "provider_id": provider_id,
        "provider_key_id": provider_key_id,
        "signature_algorithm": "hmac-sha256",
        "receipt": receipt,
    }
    signature = hmac.new(
        verify_key, _canonical_json_bytes(signature_preimage), hashlib.sha256
    ).hexdigest()
    envelope = {
        "schema_version": 1,
        "digest_domain": "harness.gateway.authority.offline-presentation.v1",
        "provider_id": provider_id,
        "provider_key_id": provider_key_id,
        "signature_algorithm": "hmac-sha256",
        "receipt": receipt,
        "signature_sha256": signature,
    }
    return _canonical_json_bytes(envelope)


def _rotation_presentation(
    *,
    current_head: AuthorityHeadSnapshot,
    old_binding: AuthorityBinding | None = None,
    new_binding: AuthorityBinding | None = None,
    signing_provider_id: str = "offline-provider",
    signing_provider_key_id: str = "offline-key-1",
    signing_key: bytes = VERIFY_KEY_1,
    new_provider_id: str = "offline-provider-2",
    new_provider_key_id: str = "offline-key-2",
    nonce: bytes = b"b" * 32,
) -> bytes:
    old = old_binding or _binding()
    new = new_binding or _binding(
        principal_binding_hmac_key_id="hmac-key-2",
        principal_binding_hmac_sha256="9" * 64,
    )
    claim = compute_trusted_principal_binding_equality_sha256(
        lease_family_id=FAMILY_ID,
        binding=new,
        old_provider_id=signing_provider_id,
        old_provider_key_id=signing_provider_key_id,
        old_principal_binding_hmac_key_id=old.principal_binding_hmac_key_id,
        old_principal_binding_hmac_sha256=old.principal_binding_hmac_sha256,
        new_provider_id=new_provider_id,
        new_provider_key_id=new_provider_key_id,
        new_principal_binding_hmac_key_id=new.principal_binding_hmac_key_id,
        new_principal_binding_hmac_sha256=new.principal_binding_hmac_sha256,
        current_head=current_head,
    )
    rotation = {
        "observation_id": "00000000-0000-4000-8000-000000000012",
        "lease_family_id": FAMILY_ID,
        "binding": {
            "project_id": new.project_id,
            "operation_task_id": new.operation_task_id,
            "stable_principal_binding_id": new.stable_principal_binding_id,
            "principal_binding_hmac_key_id": new.principal_binding_hmac_key_id,
            "principal_binding_hmac_sha256": new.principal_binding_hmac_sha256,
            "execution_target_id": new.execution_target_id,
            "workspace_root_sha256": new.workspace_root_sha256,
        },
        "old_provider_id": signing_provider_id,
        "old_provider_key_id": signing_provider_key_id,
        "old_principal_binding_hmac_key_id": old.principal_binding_hmac_key_id,
        "old_principal_binding_hmac_sha256": old.principal_binding_hmac_sha256,
        "new_provider_id": new_provider_id,
        "new_provider_key_id": new_provider_key_id,
        "new_principal_binding_hmac_key_id": new.principal_binding_hmac_key_id,
        "new_principal_binding_hmac_sha256": new.principal_binding_hmac_sha256,
        "expected_current_head": current_head.canonical_value,
        "trusted_equality_claim_sha256": claim,
        "evidence_issued_at": NOW,
        "evidence_expires_at": "2026-08-15T00:05:00.000000Z",
        "nonce_hex": nonce.hex(),
    }
    signature_preimage = {
        "schema_version": 1,
        "digest_domain": (
            "harness.gateway.authority."
            "offline-principal-binding-rotation-signature.v1"
        ),
        "provider_id": signing_provider_id,
        "provider_key_id": signing_provider_key_id,
        "signature_algorithm": "hmac-sha256",
        "rotation": rotation,
    }
    signature = hmac.new(
        signing_key, _canonical_json_bytes(signature_preimage), hashlib.sha256
    ).hexdigest()
    return _canonical_json_bytes(
        {
            "schema_version": 1,
            "digest_domain": (
                "harness.gateway.authority."
                "offline-principal-binding-rotation.v1"
            ),
            "provider_id": signing_provider_id,
            "provider_key_id": signing_provider_key_id,
            "signature_algorithm": "hmac-sha256",
            "rotation": rotation,
            "signature_sha256": signature,
        }
    )


def _principal_observation(
    evidence: PrincipalBindingRotationEvidence,
) -> PrincipalBindingObservation:
    authority_time = capture_authority_time(
        NOW, high_water_before=None, previous_version=0
    )


    event_id = "00000000-0000-4000-8000-000000000013"
    digest = compute_principal_binding_observation_sha256(
        observation_id=evidence.observation_id,
        lease_family_id=evidence.lease_family_id,
        binding=evidence.binding,
        old_provider_id=evidence.old_provider_id,
        old_provider_key_id=evidence.old_provider_key_id,
        old_principal_binding_hmac_key_id=(
            evidence.old_principal_binding_hmac_key_id
        ),
        old_principal_binding_hmac_sha256=(
            evidence.old_principal_binding_hmac_sha256
        ),
        new_provider_id=evidence.new_provider_id,
        new_provider_key_id=evidence.new_provider_key_id,
        new_principal_binding_hmac_key_id=(
            evidence.new_principal_binding_hmac_key_id
        ),
        new_principal_binding_hmac_sha256=(
            evidence.new_principal_binding_hmac_sha256
        ),
        trusted_equality_evidence_sha256=evidence.trusted_equality_claim_sha256,
        current_head=evidence.expected_current_head,
        authority_time=authority_time,
        actor="tester",
        trace_id="trace-a",
        observation_ordinal=0,
        previous_sha256=None,
        event_id=event_id,
    )
    return PrincipalBindingObservation(
        observation_id=evidence.observation_id,
        lease_family_id=evidence.lease_family_id,
        binding=evidence.binding,
        old_provider_id=evidence.old_provider_id,
        old_provider_key_id=evidence.old_provider_key_id,
        old_principal_binding_hmac_key_id=(
            evidence.old_principal_binding_hmac_key_id
        ),
        old_principal_binding_hmac_sha256=(
            evidence.old_principal_binding_hmac_sha256
        ),
        new_provider_id=evidence.new_provider_id,
        new_provider_key_id=evidence.new_provider_key_id,
        new_principal_binding_hmac_key_id=(
            evidence.new_principal_binding_hmac_key_id
        ),
        new_principal_binding_hmac_sha256=(
            evidence.new_principal_binding_hmac_sha256
        ),
        trusted_equality_evidence_sha256=evidence.trusted_equality_claim_sha256,
        current_head=evidence.expected_current_head,
        authority_time=authority_time,
        actor="tester",
        trace_id="trace-a",
        observation_ordinal=0,
        previous_sha256=None,
        event_id=event_id,
        observation_sha256=digest,
    )


def _expiry_observation(
    lease: TaskCapabilityLease,
    head: AuthorityHeadSnapshot,
) -> AuthorityExpiryObservation:
    authority_time = capture_authority_time(
        EXPIRES, high_water_before=None, previous_version=0
    )
    observation_id = "00000000-0000-4000-8000-000000000014"
    transition_id = "00000000-0000-4000-8000-000000000015"
    event_id = "00000000-0000-4000-8000-000000000016"
    result_head = AuthorityHeadResultIntent(
        head_kind=AuthorityHeadKind.EXPIRED_OBSERVED,
        selected_lease_version_id=lease.lease_version_id,
        selected_lease_sha256=lease.lease_sha256,
        selected_lease_version=lease.lease_version,
        head_ordinal=head.head_ordinal + 1,
        head_transition_id=transition_id,
    )
    digest = compute_authority_expiry_observation_sha256(
        observation_id=observation_id,
        lease_family_id=lease.lease_family_id,
        operation_task_id=lease.binding.operation_task_id,
        expected_head=head,
        result_head=result_head,
        prior_selected_grants=lease.grants,
        prior_effective_grants=(),
        result_selected_grants=lease.grants,
        result_effective_grants=(),
        expired_lease_sha256=lease.lease_sha256,
        authority_time=authority_time,
        observation_ordinal=0,
        previous_sha256=None,
        authority_transition_id=transition_id,
        authority_audit_event_id=event_id,
    )
    return AuthorityExpiryObservation(
        observation_id=observation_id,
        lease_family_id=lease.lease_family_id,
        operation_task_id=lease.binding.operation_task_id,
        expected_head=head,
        result_head=result_head,
        prior_selected_grants=lease.grants,
        prior_effective_grants=(),
        result_selected_grants=lease.grants,
        result_effective_grants=(),
        expired_lease_sha256=lease.lease_sha256,
        authority_time=authority_time,
        observation_ordinal=0,
        previous_sha256=None,
        authority_transition_id=transition_id,
        authority_audit_event_id=event_id,
        observation_sha256=digest,
    )


class _Clock:
    def __init__(self, *values: object) -> None:
        self.values = list(values)
        self.calls = 0

    def __call__(self) -> str:
        self.calls += 1
        value = self.values.pop(0)
        if isinstance(value, BaseException):
            raise value
        return value  # type: ignore[return-value]


class _Repository:
    def __init__(
        self,
        current: tuple[TaskCapabilityLease, AuthorityHeadSnapshot] | None,
    ) -> None:
        self.current = current
        self.high_water: tuple[str | None, int] = (None, 0)
        self.reads = 0
        self.blocks: list[dict[str, object]] = []
        self.block_result: ToolAuthorizationBlock | None = None
        self.lifecycle_calls: list[tuple[AuthorityEvidence, str | None, str, str, str]] = []
        self.receipt: AuthorityReceipt | ToolAuthorizationBlock | None = None
        self.rotation_calls: list[
            tuple[PrincipalBindingRotationEvidence, str, str, str]
        ] = []
        self.rotation_result: PrincipalBindingObservation | None = None
        self.expiry_calls: list[tuple[AuthorityBinding, str, str, str]] = []
        self.expiry_clock: Callable[[], str] | None = None
        self.expiry_result: AuthorityExpiryObservation | None = None

    def read_authority_time_high_water(self) -> tuple[str | None, int]:
        return self.high_water

    def read_current_task_authority(
        self, binding: AuthorityBinding
    ) -> tuple[TaskCapabilityLease, AuthorityHeadSnapshot] | None:
        self.reads += 1
        return self.current

    def record_authorization_block(self, **kwargs: object) -> ToolAuthorizationBlock:
        self.blocks.append(dict(kwargs))
        block = kwargs["block"]
        assert isinstance(block, ToolAuthorizationBlock)
        if self.block_result is not None:
            return self.block_result
        return dataclasses.replace(block, audit_id=AUDIT_ID)

    def _apply_authority_change(
        self,
        evidence: AuthorityEvidence,
        *,
        requested_lease_expires_at: str | None,
        actor: str,
        trace_id: str,
        trusted_clock: Callable[[], str],
    ) -> AuthorityReceipt | ToolAuthorizationBlock:
        source_now = trusted_clock()
        self.lifecycle_calls.append(
            (evidence, requested_lease_expires_at, actor, trace_id, source_now)
        )
        assert self.receipt is not None
        if isinstance(self.receipt, ToolAuthorizationBlock):
            # The positive transaction rolled back; the independent paired
            # rejection transaction captures its own trusted time.
            trusted_clock()
        return self.receipt

    def _observe_authority_expiry(
        self,
        binding: AuthorityBinding,
        *,
        actor: str,
        trace_id: str,
        trusted_clock: Callable[[], str],
    ) -> AuthorityExpiryObservation:
        self.expiry_clock = trusted_clock
        source_now = trusted_clock()
        self.expiry_calls.append((binding, actor, trace_id, source_now))
        assert self.expiry_result is not None
        return self.expiry_result

    def _commit_principal_binding_rotation(
        self,
        evidence: PrincipalBindingRotationEvidence,
        *,
        actor: str,
        trace_id: str,
        trusted_clock: Callable[[], str],
    ) -> PrincipalBindingObservation:
        source_now = trusted_clock()
        self.rotation_calls.append((evidence, actor, trace_id, source_now))
        assert self.rotation_result is not None
        return self.rotation_result


def _service(
    repository: object,
    *,
    clock: _Clock,
    trusted_binding: AuthorityBinding | None = None,
    authority_provider: object | None = None,
) -> AuthorityService:
    binding = trusted_binding or _binding()
    return AuthorityService(
        repository,  # type: ignore[arg-type]
        clock=clock,
        authority_provider=authority_provider,  # type: ignore[arg-type]
        principal_binding_resolver=lambda task_id: (
            binding
            if task_id == binding.operation_task_id
            else (_ for _ in ()).throw(RuntimeError("unknown task"))
        ),
    )


def _prepare_kwargs(
    request: ToolInvocationRequest,
    binding: ToolBinding,
    authority_binding: AuthorityBinding,
) -> dict[str, object]:
    _, digest, byte_count, item_count = tool_argument_facts(request.arguments_json)
    return {
        "request": request,
        "binding": binding,
        "principal_binding": authority_binding,
        "principal_binding_hmac_key_id": authority_binding.principal_binding_hmac_key_id,
        "principal_binding_hmac_sha256": authority_binding.principal_binding_hmac_sha256,
        "operation_task_version": 7,
        "arguments_sha256": digest,
        "arguments_byte_count": byte_count,
        "arguments_item_count": item_count,
    }


def _prepared_invocation(
    request: ToolInvocationRequest,
    binding: ToolBinding,
    authority_binding: AuthorityBinding,
    lease: TaskCapabilityLease,
    head: AuthorityHeadSnapshot,
    decision: TaskAuthorizationDecision,
) -> ToolInvocation:
    _, digest, byte_count, item_count = tool_argument_facts(request.arguments_json)
    _, grants_json, grants_sha, grants_count = task_capability_grant_facts(
        binding.required_grants, require_nonempty=True
    )
    return ToolInvocation(
        invocation_schema_version=1,
        invocation_id=request.invocation_id,
        operation_task_id=request.operation_task_id,
        operation_task_version=7,
        project_id=authority_binding.project_id,
        stable_principal_binding_id=authority_binding.stable_principal_binding_id,
        principal_binding_hmac_key_id=authority_binding.principal_binding_hmac_key_id,
        principal_binding_hmac_sha256=authority_binding.principal_binding_hmac_sha256,
        execution_target_id=authority_binding.execution_target_id,
        workspace_root_sha256=authority_binding.workspace_root_sha256,
        adapter_id=ToolAdapterId.OFFLINE_FAKE,
        tool_name=binding.tool_name,
        effect=binding.effect,
        arguments_sha256=digest,
        arguments_byte_count=byte_count,
        arguments_item_count=item_count,
        request_sha256=decision.request_sha256,
        tool_binding_sha256=binding.tool_binding_sha256,
        required_grants_json=grants_json,
        required_grants_sha256=grants_sha,
        required_grants_count=grants_count,
        deadline_at=request.deadline_at,
        prepared_expires_at="2026-08-15T00:05:00.000000Z",
        retry_of_invocation_id=None,
        prepare_authorization_id=decision.authorization_id,
        prepare_authorization_sha256=decision.authorization_sha256,
        prepare_admission_id="00000000-0000-4000-8000-000000000010",
        prepare_admission_sha256="4" * 64,
        prepare_capability_lease_family_id=lease.lease_family_id,
        prepare_capability_lease_version_id=lease.lease_version_id,
        prepare_capability_lease_version=lease.lease_version,
        prepare_capability_lease_sha256=lease.lease_sha256,
        prepare_current_head_ordinal=head.head_ordinal,
        prepare_current_head_transition_id=head.head_transition_id,
        prepare_current_head_transition_sha256=head.head_transition_sha256,
        dispatch_authorization_id=None,
        dispatch_authorization_sha256=None,
        dispatch_admission_id=None,
        dispatch_admission_sha256=None,
        dispatch_capability_lease_family_id=None,
        dispatch_capability_lease_version_id=None,
        dispatch_capability_lease_version=None,
        dispatch_capability_lease_sha256=None,
        dispatch_current_head_ordinal=None,
        dispatch_current_head_transition_id=None,
        dispatch_current_head_transition_sha256=None,
        state=ToolInvocationState.PREPARED,
        state_version=0,
        created_at=NOW,
        updated_at=NOW,
        dispatched_at=None,
        terminal_at=None,
        actor=request.actor,
        trace_id=request.trace_id,
        current_transition_ordinal=0,
    )


class AuthorityServiceTests(unittest.TestCase):
    def test_authority_repository_is_not_part_of_public_authority_surface(self) -> None:
        self.assertNotIn("AuthorityRepository", authority_api.__all__)
        self.assertFalse(hasattr(authority_api, "AuthorityRepository"))

    def test_prepare_allow_uses_exact_typed_binding_and_one_clock_read(self) -> None:
        authority_binding = _binding()
        lease = _lease(binding=authority_binding)
        repository = _Repository((lease, _head(lease)))
        clock = _Clock(NOW)
        request = _request()
        tool_binding = _tool_binding()
        result = _service(repository, clock=clock).authorize_prepare(
            **_prepare_kwargs(request, tool_binding, authority_binding)
        )
        self.assertIsInstance(result, TaskAuthorizationDecision)
        assert isinstance(result, TaskAuthorizationDecision)
        self.assertTrue(result.allowed)
        self.assertIs(AuthorizationPhase.PREPARE, result.authorization_phase)
        self.assertEqual(authority_binding, result.binding)
        self.assertEqual("absent", result.invocation_expected_state)
        self.assertEqual("prepared", result.invocation_authorized_state)
        self.assertEqual(1, result.authority_time.authority_time_version)
        self.assertEqual(1, clock.calls)
        self.assertEqual(1, repository.reads)
        self.assertEqual([], repository.blocks)

    def test_positive_authority_requires_resolver_and_rejects_hmac_substitution(self) -> None:
        lease = _lease()
        repository = _Repository((lease, _head(lease)))
        clock = _Clock(NOW, NOW)
        request = _request()
        tool_binding = _tool_binding()
        facts = _prepare_kwargs(request, tool_binding, _binding())
        result = AuthorityService(repository, clock=clock).authorize_prepare(**facts)
        self.assertEqual(
            ToolAuthorizationInternalReason.AUDIT_FAILURE,
            result.internal_reason,
        )
        missing_binding = _prepare_kwargs(request, tool_binding, _binding())
        missing_binding.pop("principal_binding")
        missing_binding.pop("principal_binding_hmac_key_id")
        missing_binding.pop("principal_binding_hmac_sha256")
        result = _service(repository, clock=clock).authorize_prepare(
            **missing_binding
        )
        self.assertEqual(
            ToolAuthorizationInternalReason.AUDIT_FAILURE,
            result.internal_reason,
        )
        mismatched = _prepare_kwargs(request, tool_binding, _binding())
        mismatched["principal_binding_hmac_sha256"] = "9" * 64
        result = _service(repository, clock=clock).authorize_prepare(
            **mismatched
        )
        self.assertEqual(
            ToolAuthorizationInternalReason.AUDIT_FAILURE,
            result.internal_reason,
        )
        self.assertEqual(0, repository.reads)
        self.assertEqual(0, clock.calls)

    def test_missing_grants_are_exact_and_audit_receives_no_raw_arguments(self) -> None:
        authority_binding = _binding()
        lease = _lease(binding=authority_binding, grants=(_grant(),))
        repository = _Repository((lease, _head(lease)))
        request = _request()
        missing = _grant(TaskCapability.TASK_WRITE)
        tool_binding = _tool_binding((missing,))
        result = _service(repository, clock=_Clock(NOW)).authorize_prepare(
            **_prepare_kwargs(request, tool_binding, authority_binding)
        )
        self.assertEqual(
            ToolAuthorizationPublicReason.CAPABILITY_REQUIRED, result.decision
        )
        self.assertEqual((missing,), result.missing_grants)
        self.assertEqual(AUDIT_ID, result.audit_id)
        self.assertEqual(1, len(repository.blocks))
        recorded = repository.blocks[0]
        self.assertNotIn("request", recorded)
        self.assertNotIn("arguments_json", recorded)
        self.assertNotIn("not-for-audit", repr(recorded))

    def test_audit_saturation_maps_exact_denial_to_generic_quota(self) -> None:
        authority_binding = _binding()
        lease = _lease(binding=authority_binding, grants=(_grant(),))
        request = _request()
        missing = _grant(TaskCapability.TASK_WRITE)
        for audit_id in (AUDIT_ID, None):
            with self.subTest(audit_id=audit_id):
                repository = _Repository((lease, _head(lease)))
                repository.block_result = ToolAuthorizationBlock(
                    ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                    ToolAuthorizationInternalReason.QUOTA,
                    audit_id=audit_id,
                )
                result = _service(repository, clock=_Clock(NOW)).authorize_prepare(
                    **_prepare_kwargs(
                        request, _tool_binding((missing,)), authority_binding
                    )
                )
                self.assertEqual(
                    ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                    result.decision,
                )
                self.assertEqual(
                    ToolAuthorizationInternalReason.QUOTA,
                    result.internal_reason,
                )
                self.assertEqual((), result.missing_grants)
                self.assertEqual(audit_id, result.audit_id)

    def test_expired_revoked_and_future_authority_are_finite(self) -> None:
        authority_binding = _binding()
        request = _request()
        tool_binding = _tool_binding()
        cases = (
            (
                _lease(binding=authority_binding),
                EXPIRES,
                AuthorityHeadKind.ACTIVE,
                ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                ToolAuthorizationInternalReason.MISSING_FAMILY_OR_HEAD,
            ),
            (
                _lease(binding=authority_binding),
                NOW,
                AuthorityHeadKind.REVOKED,
                ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                ToolAuthorizationInternalReason.MISSING_FAMILY_OR_HEAD,
            ),
            (
                _lease(
                    binding=authority_binding,
                    issued_at="2026-08-15T00:10:00.000000Z",
                    expires_at="2026-08-15T01:10:00.000000Z",
                ),
                NOW,
                AuthorityHeadKind.ACTIVE,
                ToolAuthorizationPublicReason.OPERATION_UNAVAILABLE,
                ToolAuthorizationInternalReason.FUTURE_ACTIVATION,
            ),
        )
        for lease, now, kind, public, internal in cases:
            with self.subTest(internal=internal.value):
                repository = _Repository((lease, _head(lease, kind)))
                result = _service(repository, clock=_Clock(now)).authorize_prepare(
                    **_prepare_kwargs(request, tool_binding, authority_binding)
                )
                self.assertEqual(public, result.decision)
                self.assertEqual(internal, result.internal_reason)
                self.assertEqual((), result.missing_grants)
                self.assertEqual(AUDIT_ID, result.audit_id)

    def test_repository_binding_mismatch_is_generic(self) -> None:
        authority_binding = _binding()
        different_binding = _binding(workspace_root_sha256="8" * 64)
        lease = _lease(binding=different_binding)
        repository = _Repository((lease, _head(lease)))
        result = _service(repository, clock=_Clock(NOW)).authorize_prepare(
            **_prepare_kwargs(_request(), _tool_binding(), authority_binding)
        )
        self.assertEqual(
            ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE, result.decision
        )
        self.assertEqual(
            ToolAuthorizationInternalReason.AUDIT_FAILURE,
            result.internal_reason,
        )
        self.assertEqual((), result.missing_grants)

    def test_repository_proven_hmac_rotation_preserves_stable_family(self) -> None:
        lease_binding = _binding()
        current_binding = _binding(
            principal_binding_hmac_key_id="hmac-key-2",
            principal_binding_hmac_sha256="9" * 64,
        )
        lease = _lease(binding=lease_binding)
        repository = _Repository((lease, _head(lease)))
        result = _service(
            repository, clock=_Clock(NOW), trusted_binding=current_binding
        ).authorize_prepare(
            **_prepare_kwargs(_request(), _tool_binding(), current_binding)
        )
        self.assertIsInstance(result, TaskAuthorizationDecision)
        assert isinstance(result, TaskAuthorizationDecision)
        self.assertEqual(current_binding, result.binding)
        self.assertEqual(lease_binding, result.lease.binding)

    def test_clock_failure_is_finite_nonleaking_and_does_not_audit(self) -> None:
        authority_binding = _binding()
        lease = _lease(binding=authority_binding)
        repository = _Repository((lease, _head(lease)))
        clock = _Clock(RuntimeError("secret-clock-token"))
        result = _service(repository, clock=clock).authorize_prepare(
            **_prepare_kwargs(_request(), _tool_binding(), authority_binding)
        )
        self.assertEqual(
            ToolAuthorizationInternalReason.UNTRUSTED_CLOCK,
            result.internal_reason,
        )
        self.assertNotIn("secret", repr(result))
        self.assertEqual(1, clock.calls)
        self.assertEqual(0, repository.reads)
        self.assertEqual([], repository.blocks)

    def test_dispatch_revalidates_prepared_invocation_and_advances_edge(self) -> None:
        authority_binding = _binding()
        lease = _lease(binding=authority_binding)
        head = _head(lease)
        repository = _Repository((lease, head))
        clock = _Clock(NOW, NOW_LATER)
        service = _service(repository, clock=clock)
        request = _request()
        binding = _tool_binding()
        prepared = service.authorize_prepare(
            **_prepare_kwargs(request, binding, authority_binding)
        )
        assert isinstance(prepared, TaskAuthorizationDecision)
        invocation = _prepared_invocation(
            request, binding, authority_binding, lease, head, prepared
        )
        repository.high_water = (NOW, 1)
        result = service.authorize_dispatch(
            request=request,
            binding=binding,
            principal_binding=authority_binding,
            principal_binding_hmac_key_id=authority_binding.principal_binding_hmac_key_id,
            principal_binding_hmac_sha256=authority_binding.principal_binding_hmac_sha256,
            invocation=invocation,
        )
        self.assertIsInstance(result, TaskAuthorizationDecision)
        assert isinstance(result, TaskAuthorizationDecision)
        self.assertIs(AuthorizationPhase.DISPATCH, result.authorization_phase)
        self.assertEqual("prepared", result.invocation_expected_state)
        self.assertEqual(0, result.invocation_expected_version)
        self.assertEqual("dispatching", result.invocation_authorized_state)
        self.assertEqual(1, result.invocation_authorized_version)
        self.assertEqual(2, result.authority_time.authority_time_version)
        self.assertEqual(2, clock.calls)

    def test_offline_provider_verifies_exact_bytes_and_retained_rotated_keys(self) -> None:
        provider = OfflineTrustedAuthorityProvider(
            "offline-provider",
            {
                "offline-key-1": VERIFY_KEY_1,
                "offline-key-2": VERIFY_KEY_2,
            },
        )
        first_bytes = _presentation()
        second_bytes = _presentation(
            provider_key_id="offline-key-2",
            verify_key=VERIFY_KEY_2,
            nonce=b"r" * 32,
        )
        first = provider.present(first_bytes)
        second = provider.present(second_bytes)
        self.assertEqual("offline-key-1", first.provider_key_id)
        self.assertEqual("offline-key-2", second.provider_key_id)
        self.assertEqual(RECEIPT_ID, first.receipt_id)
        first_receipt_bytes = _canonical_json_bytes(json.loads(first_bytes)["receipt"])
        self.assertEqual(
            hashlib.sha256(first_receipt_bytes).hexdigest(),
            first.presented_receipt_sha256,
        )
        self.assertEqual(
            hashlib.sha256(first_bytes).hexdigest(), first.presented_bytes_sha256
        )
        self.assertEqual(
            hashlib.sha256(second_bytes).hexdigest(), second.presented_bytes_sha256
        )
        self.assertNotEqual(first.evidence_id_sha256, second.evidence_id_sha256)
        self.assertNotIn(VERIFY_KEY_1.hex(), repr(provider))
        self.assertNotIn(VERIFY_KEY_2.hex(), repr(provider))

        rotated_provider = OfflineTrustedAuthorityProvider(
            "offline-provider-2",
            {"offline-key-2": VERIFY_KEY_2},
            retained_provider_keys={
                "offline-provider": {"offline-key-1": VERIFY_KEY_1}
            },
        )
        rotated_bytes = _presentation(
            provider_id="offline-provider-2",
            provider_key_id="offline-key-2",
            verify_key=VERIFY_KEY_2,
            nonce=b"p" * 32,
        )
        self.assertEqual(
            "offline-provider", rotated_provider.present(first_bytes).provider_id
        )
        self.assertEqual(
            "offline-provider-2", rotated_provider.present(rotated_bytes).provider_id
        )

    def test_offline_provider_rejects_noncanonical_unknown_key_and_bad_signature(self) -> None:
        provider = OfflineTrustedAuthorityProvider(
            "offline-provider", {"offline-key-1": VERIFY_KEY_1}
        )
        canonical = _presentation()
        parsed = json.loads(canonical)
        noncanonical = json.dumps(parsed, indent=2).encode("utf-8")
        unknown_key = _presentation(
            provider_key_id="offline-key-2", verify_key=VERIFY_KEY_2
        )
        tampered = dict(parsed)
        tampered["signature_sha256"] = "0" * 64
        cases = (noncanonical, unknown_key, _canonical_json_bytes(tampered))
        for presented in cases:
            with self.subTest(length=len(presented)):
                with self.assertRaises(ValidationError) as caught:
                    provider.present(presented)
                self.assertNotIn(VERIFY_KEY_1.hex(), str(caught.exception))

    def test_offline_provider_closes_user_action_and_grant_matrix(self) -> None:
        provider = OfflineTrustedAuthorityProvider(
            "offline-provider", {"offline-key-1": VERIFY_KEY_1}
        )
        revoked = provider.present(
            _presentation(action=AuthorityAction.REVOKE, grants=())
        )
        self.assertIs(AuthorityAction.REVOKE, revoked.action)
        self.assertEqual((), revoked.proposed_grants)
        for presented in (
            _presentation(action=AuthorityAction.RENEW, grants=()),
            _presentation(action=AuthorityAction.REVOKE, grants=(_grant(),)),
        ):
            with self.assertRaises(ValidationError):
                provider.present(presented)

    def test_signed_principal_rotation_is_provider_verified_and_service_bounded(self) -> None:
        old_binding = _binding()
        lease = _lease(binding=old_binding)
        head = _head(lease)
        provider = OfflineTrustedAuthorityProvider(
            "offline-provider-2",
            {"offline-key-2": VERIFY_KEY_2},
            retained_provider_keys={
                "offline-provider": {"offline-key-1": VERIFY_KEY_1}
            },
        )
        presented = _rotation_presentation(
            current_head=head, old_binding=old_binding
        )
        evidence = provider.present_binding_rotation(presented)
        self.assertIsInstance(evidence, PrincipalBindingRotationEvidence)
        self.assertEqual(head, evidence.expected_current_head)
        self.assertEqual("offline-provider", evidence.old_provider_id)
        self.assertEqual("offline-provider-2", evidence.new_provider_id)
        self.assertEqual(
            hashlib.sha256(presented).hexdigest(), evidence.presented_bytes_sha256
        )
        with self.assertRaises(ValidationError):
            dataclasses.replace(
                evidence, trusted_equality_claim_sha256="0" * 64
            )

        repository = _Repository((lease, head))
        repository.rotation_result = _principal_observation(evidence)
        clock = _Clock(NOW)
        result = _service(
            repository, clock=clock, authority_provider=provider
        ).rotate_principal_binding(
            presented,
            actor="tester",
            trace_id="trace-a",
        )
        self.assertEqual(repository.rotation_result, result)
        self.assertEqual(
            [(evidence, "tester", "trace-a", NOW)], repository.rotation_calls
        )
        self.assertEqual(1, clock.calls)

    def test_principal_rotation_rejects_bad_signature_before_clock_or_repository(self) -> None:
        lease = _lease()
        head = _head(lease)
        provider = OfflineTrustedAuthorityProvider(
            "offline-provider-2",
            {"offline-key-2": VERIFY_KEY_2},
            retained_provider_keys={
                "offline-provider": {"offline-key-1": VERIFY_KEY_1}
            },
        )
        parsed = json.loads(_rotation_presentation(current_head=head))
        parsed["signature_sha256"] = "0" * 64
        repository = _Repository((lease, head))
        clock = _Clock(NOW)
        with self.assertRaises(ValidationError) as caught:
            _service(
                repository, clock=clock, authority_provider=provider
            ).rotate_principal_binding(
                _canonical_json_bytes(parsed),
                actor="tester",
                trace_id="trace-a",
            )
        self.assertEqual(0, clock.calls)
        self.assertEqual([], repository.rotation_calls)
        self.assertNotIn(VERIFY_KEY_1.hex(), str(caught.exception))

    def test_expiry_uses_only_service_bound_clock_once_under_repository_control(self) -> None:
        binding = _binding()
        lease = _lease(binding=binding)
        head = _head(lease)
        repository = _Repository((lease, head))
        repository.expiry_result = _expiry_observation(lease, head)
        clock = _Clock(EXPIRES)
        service = _service(repository, clock=clock)

        result = service.observe_authority_expiry(
            binding,
            actor="tester",
            trace_id="trace-expiry",
        )

        self.assertEqual(repository.expiry_result, result)
        self.assertEqual(
            [(binding, "tester", "trace-expiry", EXPIRES)],
            repository.expiry_calls,
        )
        self.assertEqual(1, clock.calls)
        assert repository.expiry_clock is not None
        self.assertIs(service, getattr(repository.expiry_clock, "__self__", None))
        self.assertEqual(
            "_read_clock", getattr(repository.expiry_clock, "__name__", None)
        )

    def test_expiry_rejects_caller_time_and_raw_repository_bypass(self) -> None:
        class RawOnlyRepository:
            calls = 0

            def observe_authority_expiry(self, **kwargs: object) -> object:
                del kwargs
                self.calls += 1
                raise RuntimeError("secret-raw-expiry-token")

        repository = RawOnlyRepository()
        clock = _Clock(EXPIRES)
        service = _service(repository, clock=clock)
        with self.assertRaises(TypeError):
            service.observe_authority_expiry(  # type: ignore[call-arg]
                _binding(),
                source_now=EXPIRES,
                actor="tester",
                trace_id="trace-expiry",
            )
        with self.assertRaises(ValidationError) as caught:
            service.observe_authority_expiry(
                _binding(), actor="tester", trace_id="trace-expiry"
            )
        self.assertNotIn("secret", str(caught.exception))
        self.assertEqual(0, repository.calls)
        self.assertEqual(0, clock.calls)

    def test_expiry_repository_failure_is_finite_and_nonleaking(self) -> None:
        class FailingRepository:
            calls = 0

            def _observe_authority_expiry(
                self,
                binding: AuthorityBinding,
                *,
                actor: str,
                trace_id: str,
                trusted_clock: Callable[[], str],
            ) -> object:
                del binding, actor, trace_id
                self.calls += 1
                trusted_clock()
                raise RuntimeError("secret-expiry-repository-token")

        repository = FailingRepository()
        clock = _Clock(EXPIRES)
        with self.assertRaises(ValidationError) as caught:
            _service(repository, clock=clock).observe_authority_expiry(
                _binding(), actor="tester", trace_id="trace-expiry"
            )
        self.assertNotIn("secret", str(caught.exception))
        self.assertEqual(1, repository.calls)
        self.assertEqual(1, clock.calls)

    def test_lifecycle_calls_repository_once_with_one_trusted_clock_value(self) -> None:
        binding = _binding()
        lease = _lease(binding=binding)
        head = _head(lease)
        grants = lease.grants
        provider = OfflineTrustedAuthorityProvider(
            "offline-provider", {"offline-key-1": VERIFY_KEY_1}
        )
        presented = _presentation(binding=binding, grants=grants)
        evidence = provider.present(presented)
        authority_time = capture_authority_time(
            NOW, high_water_before=None, previous_version=0
        )
        new_lease_sha256 = "7" * 64
        audit_event_id = "00000000-0000-4000-8000-000000000011"
        receipt_sha256 = compute_authority_receipt_sha256(
            receipt_id=RECEIPT_ID,
            provider_id=evidence.provider_id,
            provider_key_id=evidence.provider_key_id,
            action=AuthorityAction.RENEW,
            lease_family_id=FAMILY_ID,
            expected_head_transition_sha256=head.head_transition_sha256,
            binding=binding,
            prior_selected_grants=grants,
            prior_effective_grants=grants,
            result_selected_grants=grants,
            result_effective_grants=grants,
            proposed_grants=grants,
            old_lease_sha256=lease.lease_sha256,
            new_lease_sha256=new_lease_sha256,
            result_selected_lease_sha256=new_lease_sha256,
            authority_time=authority_time,
            evidence_issued_at=evidence.evidence_issued_at,
            evidence_expires_at=evidence.evidence_expires_at,
            evidence_id_sha256=evidence.evidence_id_sha256,
            nonce_sha256=evidence.nonce_sha256,
            presented_bytes_sha256=evidence.presented_bytes_sha256,
            evidence_comparison_sha256=evidence.presented_comparison_sha256,
            consumption_outcome="accepted_once",
            authority_transition_id=AUTHORITY_TRANSITION_ID,
            authority_audit_event_id=audit_event_id,
            external_reference=None,
        )
        receipt = AuthorityReceipt(
            receipt_id=RECEIPT_ID,
            provider_id=evidence.provider_id,
            provider_key_id=evidence.provider_key_id,
            action=AuthorityAction.RENEW,
            lease_family_id=FAMILY_ID,
            expected_head_transition_sha256=head.head_transition_sha256,
            binding=binding,
            prior_selected_grants=grants,
            prior_effective_grants=grants,
            result_selected_grants=grants,
            result_effective_grants=grants,
            proposed_grants=grants,
            old_lease_sha256=lease.lease_sha256,
            new_lease_sha256=new_lease_sha256,
            result_selected_lease_sha256=new_lease_sha256,
            authority_time=authority_time,
            evidence_issued_at=evidence.evidence_issued_at,
            evidence_expires_at=evidence.evidence_expires_at,
            evidence_id_sha256=evidence.evidence_id_sha256,
            nonce_sha256=evidence.nonce_sha256,
            presented_bytes_sha256=evidence.presented_bytes_sha256,
            evidence_comparison_sha256=evidence.presented_comparison_sha256,
            authority_transition_id=AUTHORITY_TRANSITION_ID,
            authority_audit_event_id=audit_event_id,
            receipt_sha256=receipt_sha256,
        )
        repository = _Repository((lease, head))
        repository.receipt = receipt
        clock = _Clock(NOW)
        result = _service(
            repository,
            clock=clock,
            authority_provider=provider,
        ).apply_authority_change(
            presented,
            requested_lease_expires_at=EXPIRES,
            actor="tester",
            trace_id="trace-a",
        )
        self.assertEqual(receipt, result)
        self.assertEqual(
            [(evidence, EXPIRES, "tester", "trace-a", NOW)],
            repository.lifecycle_calls,
        )
        self.assertEqual(1, clock.calls)

    def test_lifecycle_business_rejection_returns_typed_block_after_second_clock(self) -> None:
        binding = _binding()
        lease = _lease(binding=binding)
        head = _head(lease)
        provider = OfflineTrustedAuthorityProvider(
            "offline-provider", {"offline-key-1": VERIFY_KEY_1}
        )
        presented = _presentation(binding=binding, grants=lease.grants)
        repository = _Repository((lease, head))
        block = ToolAuthorizationBlock(
            ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
            ToolAuthorizationInternalReason.BINDING_MISMATCH,
            audit_id=AUDIT_ID,
        )
        repository.receipt = block
        clock = _Clock(NOW, NOW_LATER)
        result = _service(
            repository, clock=clock, authority_provider=provider
        ).apply_authority_change(
            presented,
            requested_lease_expires_at=EXPIRES,
            actor="tester",
            trace_id="trace-a",
        )
        self.assertEqual(block, result)
        self.assertEqual(2, clock.calls)

    def test_lifecycle_rejects_untyped_input_without_repository_access(self) -> None:
        class BadRepository:
            calls = 0

            def _apply_authority_change(self, evidence: object, **kwargs: object) -> object:
                del evidence, kwargs
                self.calls += 1
                raise RuntimeError("secret-repository-token")

        repository = BadRepository()
        clock = _Clock(NOW)
        provider = OfflineTrustedAuthorityProvider(
            "offline-provider", {"offline-key-1": VERIFY_KEY_1}
        )
        with self.assertRaises(ValidationError) as caught:
            _service(
                repository,
                clock=clock,
                authority_provider=provider,
            ).apply_authority_change(
                object(),  # type: ignore[arg-type]
                requested_lease_expires_at=EXPIRES,
                actor="tester",
                trace_id="trace-a",
            )
        self.assertNotIn("secret", str(caught.exception))
        self.assertEqual(0, repository.calls)
        self.assertEqual(0, clock.calls)


if __name__ == "__main__":
    unittest.main()
