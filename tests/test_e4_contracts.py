from __future__ import annotations

import dataclasses
import unittest

from harness_gateway.core.contracts import (
    AuthorityBinding,
    AuthorityHeadKind,
    AuthorityHeadSnapshot,
    AuthorityResourceKind,
    GatewayLocalAuthorizationDecision,
    GatewayLocalAuthorizationFact,
    GatewayLocalOperationKind,
    GatewayLocalWriteKind,
    GatewayLocalWriteReceipt,
    GatewayLocalWriteRequest,
    GatewayLocalWriteResult,
    GatewayLocalWriteResultKind,
    MAX_PROJECT_TASK_CREATE_GRANT_SECONDS,
    MUTATION_FENCE_TOOL_NAME,
    MutationFence,
    MutationReconciliation,
    ProjectAuthorityBinding,
    ProjectTaskCreateGrant,
    ProjectTaskCreateGrantRevocation,
    TaskCapability,
    TaskCapabilityGrant,
    TaskCapabilityLease,
    TaskStatus,
    ToolAuthorizationInternalReason,
    ToolAuthorizationPublicReason,
    ToolInvocationState,
    ToolUnknownReason,
    ValidationError,
    capture_authority_time,
    compute_gateway_local_authorization_fact_sha256,
    compute_gateway_local_write_receipt_sha256,
    compute_gateway_local_write_request_sha256,
    compute_gateway_local_write_result_sha256,
    compute_mutation_fence_sha256,
    compute_mutation_reconciliation_evidence_id_sha256,
    compute_mutation_reconciliation_sha256,
    compute_project_task_create_grant_revocation_sha256,
    compute_project_task_create_grant_sha256,
    compute_task_capability_lease_sha256,
    operation_task_resource_sha256,
)


TASK_ID = "00000000-0000-4000-8000-000000000001"
CREATED_TASK_ID = "00000000-0000-4000-8000-000000000002"
CREATE_INVOCATION_ID = "00000000-0000-4000-8000-000000000101"
TRANSITION_INVOCATION_ID = "00000000-0000-4000-8000-000000000102"
GRANT_ID = "00000000-0000-4000-8000-000000000201"
REVOCATION_ID = "00000000-0000-4000-8000-000000000202"
LEASE_ID = "00000000-0000-4000-8000-000000000301"
LEASE_FAMILY_ID = "00000000-0000-4000-8000-000000000302"
LEASE_RECEIPT_ID = "00000000-0000-4000-8000-000000000303"
HEAD_TRANSITION_ID = "00000000-0000-4000-8000-000000000304"
TASK_EVENT_ID = "00000000-0000-4000-8000-000000000401"
RECEIPT_ID = "00000000-0000-4000-8000-000000000402"
FENCE_ID = "00000000-0000-4000-8000-000000000501"
TERMINAL_TRANSITION_ID = "00000000-0000-4000-8000-000000000502"
RECONCILIATION_ID = "00000000-0000-4000-8000-000000000503"
ISSUED_AT = "2026-08-16T00:00:00.000000Z"
EXPIRES_AT = "2026-08-16T00:10:00.000000Z"


def _project_binding() -> ProjectAuthorityBinding:
    return ProjectAuthorityBinding(
        project_id="project-1",
        stable_principal_binding_id="ingress-v1:principal",
        principal_binding_hmac_key_id="key-1",
        principal_binding_hmac_sha256="1" * 64,
        execution_target_id="coding-tools-vps",
        workspace_root_sha256="2" * 64,
    )


def _task_binding() -> AuthorityBinding:
    project = _project_binding()
    return AuthorityBinding(
        project_id=project.project_id,
        operation_task_id=TASK_ID,
        stable_principal_binding_id=project.stable_principal_binding_id,
        principal_binding_hmac_key_id=project.principal_binding_hmac_key_id,
        principal_binding_hmac_sha256=project.principal_binding_hmac_sha256,
        execution_target_id=project.execution_target_id,
        workspace_root_sha256=project.workspace_root_sha256,
    )


def _task_write_grant() -> TaskCapabilityGrant:
    return TaskCapabilityGrant(
        TaskCapability.TASK_WRITE,
        AuthorityResourceKind.OPERATION_TASK,
        operation_task_resource_sha256(TASK_ID),
    )


def _lease_and_head() -> tuple[TaskCapabilityLease, AuthorityHeadSnapshot]:
    binding = _task_binding()
    grants = (_task_write_grant(),)
    lease_sha = compute_task_capability_lease_sha256(
        lease_version_id=LEASE_ID,
        lease_family_id=LEASE_FAMILY_ID,
        lease_version=1,
        binding=binding,
        grants=grants,
        issued_at=ISSUED_AT,
        not_before=ISSUED_AT,
        expires_at="2026-08-16T01:00:00.000000Z",
        receipt_id=LEASE_RECEIPT_ID,
        previous_lease_sha256=None,
    )
    lease = TaskCapabilityLease(
        lease_version_id=LEASE_ID,
        lease_family_id=LEASE_FAMILY_ID,
        lease_version=1,
        binding=binding,
        grants=grants,
        issued_at=ISSUED_AT,
        not_before=ISSUED_AT,
        expires_at="2026-08-16T01:00:00.000000Z",
        receipt_id=LEASE_RECEIPT_ID,
        previous_lease_sha256=None,
        lease_sha256=lease_sha,
    )
    head = AuthorityHeadSnapshot(
        head_kind=AuthorityHeadKind.ACTIVE,
        selected_lease_version_id=lease.lease_version_id,
        selected_lease_sha256=lease.lease_sha256,
        selected_lease_version=lease.lease_version,
        head_ordinal=0,
        head_transition_id=HEAD_TRANSITION_ID,
        head_transition_sha256="3" * 64,
    )
    return lease, head


def _authority_time():
    return capture_authority_time(ISSUED_AT, high_water_before=None)


def _create_request() -> GatewayLocalWriteRequest:
    values = {
        "local_write_invocation_id": CREATE_INVOCATION_ID,
        "kind": GatewayLocalWriteKind.TASK_CREATE,
        "project_binding": _project_binding(),
        "task_binding": None,
        "arguments_sha256": "4" * 64,
        "arguments_byte_count": 144,
        "arguments_item_count": 5,
        "expected_task_version": None,
        "target_status": None,
        "parent_task_id": None,
        "parent_expected_version": None,
    }
    digest = compute_gateway_local_write_request_sha256(**values)
    return GatewayLocalWriteRequest(**values, request_sha256=digest)


def _create_grant(
    request: GatewayLocalWriteRequest | None = None,
) -> ProjectTaskCreateGrant:
    request = request or _create_request()
    assert request.project_binding is not None
    values = {
        "grant_id": GRANT_ID,
        "binding": request.project_binding,
        "create_invocation_id": request.local_write_invocation_id,
        "create_request_sha256": request.request_sha256,
        "provider_id": "operator-provider",
        "provider_key_id": "operator-key-1",
        "evidence_id_sha256": "5" * 64,
        "nonce_sha256": "6" * 64,
        "authority_time": _authority_time(),
        "issued_at": ISSUED_AT,
        "not_before": ISSUED_AT,
        "expires_at": EXPIRES_AT,
    }
    digest = compute_project_task_create_grant_sha256(**values)
    return ProjectTaskCreateGrant(**values, grant_sha256=digest)


def _transition_request() -> GatewayLocalWriteRequest:
    values = {
        "local_write_invocation_id": TRANSITION_INVOCATION_ID,
        "kind": GatewayLocalWriteKind.TASK_TRANSITION,
        "project_binding": None,
        "task_binding": _task_binding(),
        "arguments_sha256": "7" * 64,
        "arguments_byte_count": 112,
        "arguments_item_count": 4,
        "expected_task_version": 0,
        "target_status": TaskStatus.ACTIVE,
        "parent_task_id": None,
        "parent_expected_version": None,
    }
    digest = compute_gateway_local_write_request_sha256(**values)
    return GatewayLocalWriteRequest(**values, request_sha256=digest)


def _allow_fact(request: GatewayLocalWriteRequest) -> GatewayLocalAuthorizationFact:
    lease, head = _lease_and_head()
    values = {
        "operation_id": request.local_write_invocation_id,
        "operation_kind": GatewayLocalOperationKind.TASK_TRANSITION,
        "wrapper_name": "harness_task_transition",
        "request_sha256": request.request_sha256,
        "binding": _task_binding(),
        "operation_task_version": 0,
        "lease": lease,
        "head": head,
        "required_grants": (_task_write_grant(),),
        "effective_grants": (_task_write_grant(),),
        "missing_grants": (),
        "authority_time": _authority_time(),
        "decision": GatewayLocalAuthorizationDecision.ALLOW,
        "public_reason": None,
        "internal_reason": None,
    }
    digest = compute_gateway_local_authorization_fact_sha256(**values)
    return GatewayLocalAuthorizationFact(**values, fact_sha256=digest)


def _result(
    kind: GatewayLocalWriteResultKind,
    *,
    task_id: str,
    status: TaskStatus,
    version: int,
) -> GatewayLocalWriteResult:
    values = {
        "kind": kind,
        "task_event_id": TASK_EVENT_ID,
        "task_event_sequence": 1,
        "task_id": task_id,
        "task_status": status,
        "task_version": version,
    }
    digest = compute_gateway_local_write_result_sha256(**values)
    return GatewayLocalWriteResult(**values, result_sha256=digest)


def _fence() -> MutationFence:
    values = {
        "fence_id": FENCE_ID,
        "invocation_id": TRANSITION_INVOCATION_ID,
        "request_sha256": "8" * 64,
        "binding": _task_binding(),
        "operation_task_version": 0,
        "tool_binding_sha256": "9" * 64,
        "required_grants_sha256": "c" * 64,
        "required_grants_count": 1,
        "terminal_transition_id": TERMINAL_TRANSITION_ID,
        "terminal_transition_sha256": "a" * 64,
        "outcome_sha256": "b" * 64,
        "unknown_reason": ToolUnknownReason.RESPONSE_TIMEOUT,
        "opened_at": ISSUED_AT,
    }
    digest = compute_mutation_fence_sha256(**values)
    return MutationFence(**values, fence_sha256=digest)


class E4ContractTests(unittest.TestCase):
    def test_project_binding_is_task_free_and_digest_bound(self) -> None:
        binding = _project_binding()
        self.assertNotIn(
            "operation_task_id",
            {field.name for field in dataclasses.fields(ProjectAuthorityBinding)},
        )
        self.assertEqual(64, len(binding.binding_sha256))
        changed = dataclasses.replace(binding, project_id="project-2")
        self.assertNotEqual(binding.binding_sha256, changed.binding_sha256)
        with self.assertRaises(ValidationError):
            dataclasses.replace(binding, execution_target_id="Coding-Tools")

    def test_create_grant_is_exact_one_request_and_half_open_for_600_seconds(self) -> None:
        request = _create_request()
        grant = _create_grant(request)
        self.assertEqual(MAX_PROJECT_TASK_CREATE_GRANT_SECONDS, 600)
        self.assertTrue(grant.is_effective_at(ISSUED_AT))
        self.assertFalse(grant.is_effective_at(EXPIRES_AT))
        with self.assertRaises(ValidationError):
            dataclasses.replace(grant, create_request_sha256="f" * 64)
        with self.assertRaises(ValidationError):
            compute_project_task_create_grant_sha256(
                grant_id=GRANT_ID,
                binding=_project_binding(),
                create_invocation_id=CREATE_INVOCATION_ID,
                create_request_sha256=request.request_sha256,
                provider_id="operator-provider",
                provider_key_id="operator-key-1",
                evidence_id_sha256="5" * 64,
                nonce_sha256="6" * 64,
                authority_time=_authority_time(),
                issued_at=ISSUED_AT,
                not_before=ISSUED_AT,
                expires_at="2026-08-16T00:10:00.000001Z",
            )

    def test_create_grant_revocation_is_digest_only_and_effective_at_equality(self) -> None:
        grant = _create_grant()
        authority_time = capture_authority_time(
            "2026-08-16T00:05:00.000000Z", high_water_before=None
        )
        values = {
            "revocation_id": REVOCATION_ID,
            "grant_id": grant.grant_id,
            "grant_sha256": grant.grant_sha256,
            "binding": grant.binding,
            "provider_id": "operator-provider",
            "provider_key_id": "operator-key-2",
            "evidence_id_sha256": "c" * 64,
            "nonce_sha256": "d" * 64,
            "authority_time": authority_time,
            "revoked_at": authority_time.effective_authority_at,
        }
        digest = compute_project_task_create_grant_revocation_sha256(**values)
        revocation = ProjectTaskCreateGrantRevocation(
            **values, revocation_sha256=digest
        )
        self.assertTrue(
            grant.is_effective_at(
                "2026-08-16T00:04:59.999999Z", revocation=revocation
            )
        )
        self.assertFalse(
            grant.is_effective_at(
                "2026-08-16T00:05:00.000000Z", revocation=revocation
            )
        )
        with self.assertRaises(ValidationError):
            dataclasses.replace(revocation, revoked_at=ISSUED_AT)

    def test_local_operation_vocabulary_and_allow_fact_are_exact(self) -> None:
        self.assertEqual(
            ("task_get", "event_list", "task_transition"),
            tuple(value.value for value in GatewayLocalOperationKind),
        )
        request = _transition_request()
        fact = _allow_fact(request)
        self.assertTrue(fact.allowed)
        self.assertEqual((), fact.missing_grants)
        self.assertEqual(64, len(fact.required_grants_sha256))
        with self.assertRaises(ValidationError):
            compute_gateway_local_authorization_fact_sha256(
                operation_id=request.local_write_invocation_id,
                operation_kind=GatewayLocalOperationKind.TASK_TRANSITION,
                wrapper_name="harness_task_get",
                request_sha256=request.request_sha256,
                binding=fact.binding,
                operation_task_version=fact.operation_task_version,
                lease=fact.lease,
                head=fact.head,
                required_grants=fact.required_grants,
                effective_grants=fact.effective_grants,
                missing_grants=fact.missing_grants,
                authority_time=fact.authority_time,
                decision=fact.decision,
                public_reason=None,
                internal_reason=None,
            )
        with self.assertRaises(ValidationError):
            dataclasses.replace(fact, effective_grants=())

    def test_local_authorization_deny_binds_exact_missing_grants(self) -> None:
        required = (_task_write_grant(),)
        values = {
            "operation_id": TRANSITION_INVOCATION_ID,
            "operation_kind": GatewayLocalOperationKind.TASK_TRANSITION,
            "wrapper_name": "harness_task_transition",
            "request_sha256": "e" * 64,
            "binding": _task_binding(),
            "operation_task_version": 0,
            "lease": None,
            "head": None,
            "required_grants": required,
            "effective_grants": (),
            "missing_grants": required,
            "authority_time": _authority_time(),
            "decision": GatewayLocalAuthorizationDecision.DENY,
            "public_reason": ToolAuthorizationPublicReason.CAPABILITY_REQUIRED,
            "internal_reason": ToolAuthorizationInternalReason.GRANT_MISSING,
        }
        digest = compute_gateway_local_authorization_fact_sha256(**values)
        fact = GatewayLocalAuthorizationFact(**values, fact_sha256=digest)
        self.assertFalse(fact.allowed)
        self.assertEqual(required, fact.missing_grants)
        with self.assertRaises(ValidationError):
            compute_gateway_local_authorization_fact_sha256(
                **{**values, "missing_grants": ()}
            )
        _, head = _lease_and_head()
        with self.assertRaises(ValidationError):
            compute_gateway_local_authorization_fact_sha256(
                **{**values, "head": head}
            )

    def test_local_write_request_enforces_create_transition_xor(self) -> None:
        create = _create_request()
        transition = _transition_request()
        self.assertEqual(create.request_sha256, create.create_request_sha256)
        self.assertNotEqual(create.request_sha256, transition.request_sha256)
        with self.assertRaises(ValidationError):
            compute_gateway_local_write_request_sha256(
                local_write_invocation_id=CREATE_INVOCATION_ID,
                kind=GatewayLocalWriteKind.TASK_CREATE,
                project_binding=_project_binding(),
                task_binding=_task_binding(),
                arguments_sha256="4" * 64,
                arguments_byte_count=144,
                arguments_item_count=5,
                expected_task_version=None,
                target_status=None,
                parent_task_id=None,
                parent_expected_version=None,
            )
        with self.assertRaises(ValidationError):
            compute_gateway_local_write_request_sha256(
                local_write_invocation_id=TRANSITION_INVOCATION_ID,
                kind=GatewayLocalWriteKind.TASK_TRANSITION,
                project_binding=None,
                task_binding=_task_binding(),
                arguments_sha256="7" * 64,
                arguments_byte_count=112,
                arguments_item_count=4,
                expected_task_version=0,
                target_status=TaskStatus.CREATED,
                parent_task_id=None,
                parent_expected_version=None,
            )

    def test_local_write_results_have_closed_tag_status_version_matrix(self) -> None:
        created = _result(
            GatewayLocalWriteResultKind.TASK_CREATED,
            task_id=CREATED_TASK_ID,
            status=TaskStatus.CREATED,
            version=0,
        )
        transitioned = _result(
            GatewayLocalWriteResultKind.TASK_TRANSITIONED,
            task_id=TASK_ID,
            status=TaskStatus.ACTIVE,
            version=1,
        )
        self.assertNotEqual(created.result_sha256, transitioned.result_sha256)
        with self.assertRaises(ValidationError):
            compute_gateway_local_write_result_sha256(
                kind=GatewayLocalWriteResultKind.TASK_CREATED,
                task_event_id=TASK_EVENT_ID,
                task_event_sequence=1,
                task_id=CREATED_TASK_ID,
                task_status=TaskStatus.ACTIVE,
                task_version=0,
            )

    def test_task_create_receipt_binds_exact_grant_request_result_and_event(self) -> None:
        request = _create_request()
        grant = _create_grant(request)
        result = _result(
            GatewayLocalWriteResultKind.TASK_CREATED,
            task_id=CREATED_TASK_ID,
            status=TaskStatus.CREATED,
            version=0,
        )
        values = {
            "receipt_id": RECEIPT_ID,
            "request": request,
            "result": result,
            "authorization_fact": None,
            "create_grant": grant,
            "authority_time": _authority_time(),
            "completed_at": ISSUED_AT,
        }
        digest = compute_gateway_local_write_receipt_sha256(**values)
        receipt = GatewayLocalWriteReceipt(**values, receipt_sha256=digest)
        self.assertEqual(result.task_event_id, receipt.result.task_event_id)
        with self.assertRaises(ValidationError):
            compute_gateway_local_write_receipt_sha256(
                **{**values, "create_grant": None}
            )

    def test_task_transition_receipt_requires_exact_allow_fact(self) -> None:
        request = _transition_request()
        fact = _allow_fact(request)
        result = _result(
            GatewayLocalWriteResultKind.TASK_TRANSITIONED,
            task_id=TASK_ID,
            status=TaskStatus.ACTIVE,
            version=1,
        )
        values = {
            "receipt_id": RECEIPT_ID,
            "request": request,
            "result": result,
            "authorization_fact": fact,
            "create_grant": None,
            "authority_time": fact.authority_time,
            "completed_at": ISSUED_AT,
        }
        digest = compute_gateway_local_write_receipt_sha256(**values)
        receipt = GatewayLocalWriteReceipt(**values, receipt_sha256=digest)
        self.assertEqual(fact.fact_sha256, receipt.authorization_fact.fact_sha256)
        denied_values = {
            "operation_id": request.local_write_invocation_id,
            "operation_kind": GatewayLocalOperationKind.TASK_TRANSITION,
            "wrapper_name": "harness_task_transition",
            "request_sha256": request.request_sha256,
            "binding": _task_binding(),
            "operation_task_version": 0,
            "lease": None,
            "head": None,
            "required_grants": (_task_write_grant(),),
            "effective_grants": (),
            "missing_grants": (_task_write_grant(),),
            "authority_time": _authority_time(),
            "decision": GatewayLocalAuthorizationDecision.DENY,
            "public_reason": ToolAuthorizationPublicReason.CAPABILITY_REQUIRED,
            "internal_reason": ToolAuthorizationInternalReason.GRANT_MISSING,
        }
        denied_digest = compute_gateway_local_authorization_fact_sha256(
            **denied_values
        )
        denied = GatewayLocalAuthorizationFact(
            **denied_values, fact_sha256=denied_digest
        )
        with self.assertRaises(ValidationError):
            compute_gateway_local_authorization_fact_sha256(
                **{
                    **denied_values,
                    "public_reason": (
                        ToolAuthorizationPublicReason.OPERATION_UNAVAILABLE
                    ),
                    "internal_reason": (
                        ToolAuthorizationInternalReason.AUDIT_FAILURE
                    ),
                }
            )
        with self.assertRaises(ValidationError):
            compute_gateway_local_write_receipt_sha256(
                **{**values, "authorization_fact": denied}
            )

    def test_mutation_fence_is_apply_patch_unknown_and_reconciliation_keeps_outcome(self) -> None:
        fence = _fence()
        self.assertEqual(MUTATION_FENCE_TOOL_NAME, fence.tool_name)
        self.assertIs(ToolInvocationState.OUTCOME_UNKNOWN, fence.terminal_state)
        authority_time = capture_authority_time(
            "2026-08-16T00:01:00.000000Z",
            high_water_before=ISSUED_AT,
            previous_version=1,
        )
        evidence_values = {
            "provider_id": "operator-provider",
            "provider_key_id": "operator-key-1",
            "fence_id": fence.fence_id,
            "fence_sha256": fence.fence_sha256,
            "invocation_id": fence.invocation_id,
            "original_outcome_sha256": fence.outcome_sha256,
            "nonce_sha256": "d" * 64,
            "evidence_issued_at": ISSUED_AT,
            "evidence_expires_at": "2026-08-16T00:02:00.000000Z",
        }
        values = {
            "reconciliation_id": RECONCILIATION_ID,
            "fence": fence,
            "provider_id": evidence_values["provider_id"],
            "provider_key_id": evidence_values["provider_key_id"],
            "evidence_id_sha256": (
                compute_mutation_reconciliation_evidence_id_sha256(
                    **evidence_values
                )
            ),
            "nonce_sha256": evidence_values["nonce_sha256"],
            "evidence_issued_at": evidence_values["evidence_issued_at"],
            "evidence_expires_at": evidence_values["evidence_expires_at"],
            "authority_time": authority_time,
            "reconciled_at": "2026-08-16T00:01:00.000000Z",
        }
        digest = compute_mutation_reconciliation_sha256(**values)
        reconciliation = MutationReconciliation(
            **values, reconciliation_sha256=digest
        )
        self.assertEqual(fence.outcome_sha256, reconciliation.original_outcome_sha256)
        self.assertNotIn(
            "replacement_outcome_sha256",
            {field.name for field in dataclasses.fields(MutationReconciliation)},
        )
        with self.assertRaises(ValidationError):
            compute_mutation_reconciliation_sha256(
                **{**values, "reconciled_at": "2026-08-15T23:59:59.999999Z"}
            )


if __name__ == "__main__":
    unittest.main()
