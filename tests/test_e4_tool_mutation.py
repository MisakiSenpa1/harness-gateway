from __future__ import annotations

import hashlib
import tempfile
import unittest

from harness_gateway.authority import AuthorityService
from harness_gateway.core.contracts import (
    AuthorityResourceKind,
    MutationReconciliationEvidence,
    TaskCapability,
    TaskCapabilityGrant,
    ToolAdapterId,
    ToolBinding,
    ToolBrokerError,
    ToolEffect,
    ToolFailureCode,
    ToolAuthorizationBlock,
    ToolAuthorizationPublicReason,
    ToolInvocation,
    ToolInvocationState,
    ToolResult,
    ToolTextContent,
    ToolUnknownReason,
    compute_mutation_reconciliation_evidence_id_sha256,
    operation_task_resource_sha256,
    workspace_root_resource_sha256,
)
from harness_gateway.tools import (
    ToolAdapterOutcomeUnknown,
    ToolAdapterResult,
    ToolBroker,
)
from tests.test_tool_broker import (
    PREPARED_AT,
    TASK_ID,
    _SQLiteBrokerFixture,
)


class _MutationBindingProvider:
    def __init__(self, workspace_root_sha256: str) -> None:
        self._workspace_root_sha256 = workspace_root_sha256

    def resolve(
        self,
        tool_name: str,
        *,
        operation_task_id: str | None = None,
        request: object | None = None,
    ) -> ToolBinding:
        if operation_task_id is None and request is not None:
            operation_task_id = getattr(request, "operation_task_id", None)
        if tool_name != "coding_apply_patch" or not isinstance(
            operation_task_id, str
        ):
            raise ToolBrokerError(ToolFailureCode.INVALID_TOOL)
        return ToolBinding.create(
            adapter_id=ToolAdapterId.CODING_TOOLS_VPS.value,
            tool_name=tool_name,
            effect=ToolEffect.MUTATING,
            execution_target_id="coding-tools-vps",
            required_grants=tuple(
                sorted(
                    (
                        TaskCapabilityGrant(
                            TaskCapability.TASK_READ,
                            AuthorityResourceKind.OPERATION_TASK,
                            operation_task_resource_sha256(operation_task_id),
                        ),
                        TaskCapabilityGrant(
                            TaskCapability.WORKSPACE_WRITE,
                            AuthorityResourceKind.WORKSPACE_ROOT,
                            self._workspace_root_sha256,
                        ),
                    )
                )
            ),
            endpoint_sha256=hashlib.sha256(
                b"https://mcp.oceanode.space/mcp"
            ).hexdigest(),
            profile_id="legacy_2025_11_25",
            protocol_version="2025-11-25",
            catalog_lock_sha256="b" * 64,
            policy_sha256="c" * 64,
            dispatch_claim_seconds=660,
        )


class _ReconciliationProvider:
    def __init__(self, evidence: MutationReconciliationEvidence) -> None:
        self._evidence = evidence

    def present(self, _presented_bytes: bytes) -> object:
        raise ValueError("task authority evidence is unavailable")

    def present_mutation_reconciliation(
        self, presented_bytes: bytes
    ) -> MutationReconciliationEvidence:
        if presented_bytes != b"reconcile":
            raise ValueError("unexpected reconciliation evidence")
        return self._evidence


class _MutationAdapter:
    adapter_id = ToolAdapterId.CODING_TOOLS_VPS

    def __init__(
        self,
        fixture: _SQLiteBrokerFixture,
        *,
        unknown: ToolAdapterOutcomeUnknown | None = None,
    ) -> None:
        self._fixture = fixture
        self._unknown = unknown
        self.call_count = 0

    def dispatch(self, **kwargs: object) -> ToolAdapterResult:
        invocation = kwargs.get("invocation")
        if not isinstance(invocation, ToolInvocation):
            raise AssertionError("mutation adapter did not receive an invocation")
        if (
            not self._fixture.repository.claim_returned
            or self._fixture.storage._require_connection().in_transaction
        ):
            raise AssertionError("mutation adapter entered before dispatch commit")
        durable = self._fixture.storage.read_tool_invocation(
            invocation.invocation_id
        )
        if (
            durable is None
            or durable.invocation.state is not ToolInvocationState.DISPATCHING
        ):
            raise AssertionError("mutation adapter has no durable dispatch claim")
        self.call_count += 1
        if self._unknown is not None:
            raise self._unknown
        return ToolAdapterResult(
            ToolResult(
                content=(ToolTextContent("applied"),),
                is_error=False,
                structured_content_json='{"applied":true}',
            ),
            http_status_class=2,
            json_rpc_id_sha256="f" * 64,
        )


class E4ToolMutationTests(unittest.TestCase):
    def _grants(self, fixture: _SQLiteBrokerFixture) -> tuple[TaskCapabilityGrant, ...]:
        return tuple(
            sorted(
                (
                    TaskCapabilityGrant(
                        TaskCapability.TASK_READ,
                        AuthorityResourceKind.OPERATION_TASK,
                        operation_task_resource_sha256(TASK_ID),
                    ),
                    TaskCapabilityGrant(
                        TaskCapability.WORKSPACE_WRITE,
                        AuthorityResourceKind.WORKSPACE_ROOT,
                        workspace_root_resource_sha256(fixture.workspace_root),
                    ),
                )
            )
        )

    def _broker(
        self,
        fixture: _SQLiteBrokerFixture,
        adapter: _MutationAdapter,
        *,
        enabled: bool,
    ) -> ToolBroker:
        return ToolBroker(
            fixture.repository,
            adapter=adapter,
            binding_provider=_MutationBindingProvider(
                workspace_root_resource_sha256(fixture.workspace_root)
            ),
            authority_service=fixture.authority,
            principal_binding_provider=fixture.principal_provider,
            principal_hasher=fixture.hasher,
            worker_instance_hmac_sha256="a" * 64,
            clock=fixture.clock,
            nonce_factory=lambda: b"n" * 32,
            enable_e4_apply_patch=enabled,
        )

    @staticmethod
    def _request(fixture: _SQLiteBrokerFixture, invocation_id: str):
        return fixture.request(
            invocation_id=invocation_id,
            tool_name="coding_apply_patch",
            arguments_json=(
                '{"patch":"*** Begin Patch\\n*** Update File: README.md\\n'
                '@@\\n-old\\n+new\\n*** End Patch"}'
            ),
        )

    def test_apply_patch_is_default_closed_even_with_a_mutating_binding(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_root:
            fixture = _SQLiteBrokerFixture(
                temporary_root,
                execution_target_id="coding-tools-vps",
                clock_values=(PREPARED_AT,),
            )
            try:
                adapter = _MutationAdapter(fixture)
                with self.assertRaises(ToolBrokerError) as caught:
                    self._broker(fixture, adapter, enabled=False).prepare(
                        self._request(
                            fixture,
                            "00000000-0000-4000-8000-000000004001",
                        )
                    )
                self.assertIs(ToolFailureCode.INVALID_TOOL, caught.exception.code)
                self.assertEqual(0, adapter.call_count)
                self.assertEqual(
                    0,
                    fixture.storage._require_connection()
                    .execute("SELECT count(*) FROM tool_invocations")
                    .fetchone()[0],
                )
            finally:
                fixture.close()

    def test_enabled_apply_patch_is_authorized_and_dispatched_once(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_root:
            fixture = _SQLiteBrokerFixture(
                temporary_root,
                execution_target_id="coding-tools-vps",
                clock_values=(
                    PREPARED_AT,
                    "2026-08-14T00:00:01.000000Z",
                    "2026-08-14T00:00:02.000000Z",
                    "2026-08-14T00:00:03.000000Z",
                ),
            )
            try:
                fixture.issue_grants(self._grants(fixture))
                adapter = _MutationAdapter(fixture)
                broker = self._broker(fixture, adapter, enabled=True)
                request = self._request(
                    fixture, "00000000-0000-4000-8000-000000004002"
                )
                result = broker.dispatch(request)
                self.assertIs(ToolInvocationState.SUCCEEDED, result.invocation.state)
                self.assertTrue(result.result_available)
                self.assertEqual(1, adapter.call_count)
                self.assertIsNone(
                    fixture.storage.read_mutation_fence(request.invocation_id)
                )
                duplicate = broker.dispatch(request)
                self.assertEqual(result.invocation, duplicate.invocation)
                self.assertFalse(duplicate.result_available)
                self.assertEqual(1, adapter.call_count)
            finally:
                fixture.close()

    def test_apply_patch_missing_workspace_write_creates_no_invocation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_root:
            fixture = _SQLiteBrokerFixture(
                temporary_root,
                execution_target_id="coding-tools-vps",
                clock_values=(
                    PREPARED_AT,
                    "2026-08-14T00:00:01.000000Z",
                ),
            )
            try:
                fixture.issue_task_read()
                adapter = _MutationAdapter(fixture)
                result = self._broker(
                    fixture, adapter, enabled=True
                ).dispatch(
                    self._request(
                        fixture,
                        "00000000-0000-4000-8000-000000004006",
                    )
                )
                self.assertIsInstance(result, ToolAuthorizationBlock)
                self.assertIs(
                    ToolAuthorizationPublicReason.CAPABILITY_REQUIRED,
                    result.decision,
                )
                self.assertEqual(0, adapter.call_count)
                self.assertEqual(
                    0,
                    fixture.storage._require_connection()
                    .execute("SELECT count(*) FROM tool_invocations")
                    .fetchone()[0],
                )
            finally:
                fixture.close()

    def test_only_one_nonterminal_mutation_root_is_prepared_per_task(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_root:
            fixture = _SQLiteBrokerFixture(
                temporary_root,
                execution_target_id="coding-tools-vps",
                clock_values=(
                    PREPARED_AT,
                    "2026-08-14T00:00:01.000000Z",
                ),
            )
            try:
                fixture.issue_grants(self._grants(fixture))
                adapter = _MutationAdapter(fixture)
                broker = self._broker(fixture, adapter, enabled=True)
                first = broker.prepare(
                    self._request(
                        fixture,
                        "00000000-0000-4000-8000-000000004007",
                    )
                )
                self.assertIs(
                    ToolInvocationState.PREPARED, first.invocation.state
                )
                with self.assertRaises(ToolBrokerError) as caught:
                    broker.prepare(
                        self._request(
                            fixture,
                            "00000000-0000-4000-8000-000000004008",
                        )
                    )
                self.assertIs(
                    ToolFailureCode.CONCURRENCY_CONFLICT,
                    caught.exception.code,
                )
                self.assertEqual(0, adapter.call_count)
            finally:
                fixture.close()

    def test_unknown_opens_durable_fence_until_separate_reconciliation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_root:
            fixture = _SQLiteBrokerFixture(
                temporary_root,
                execution_target_id="coding-tools-vps",
                clock_values=(
                    PREPARED_AT,
                    "2026-08-14T00:00:01.000000Z",
                    "2026-08-14T00:00:02.000000Z",
                    "2026-08-14T00:00:03.000000Z",
                    "2026-08-14T00:00:04.000000Z",
                    "2026-08-14T00:00:05.000000Z",
                    "2026-08-14T00:00:06.000000Z",
                ),
            )
            try:
                fixture.issue_grants(self._grants(fixture))
                unknown_adapter = _MutationAdapter(
                    fixture,
                    unknown=ToolAdapterOutcomeUnknown(
                        ToolUnknownReason.RESPONSE_TIMEOUT,
                        ToolFailureCode.PROTOCOL_ERROR,
                    ),
                )
                first_id = "00000000-0000-4000-8000-000000004003"
                first = self._broker(
                    fixture, unknown_adapter, enabled=True
                ).dispatch(self._request(fixture, first_id))
                self.assertIs(
                    ToolInvocationState.OUTCOME_UNKNOWN,
                    first.invocation.state,
                )
                fence = fixture.storage.read_mutation_fence(first_id)
                self.assertIsNotNone(fence)
                assert fence is not None

                fixture.storage.reopen_after_uncertain_tool_commit()
                self.assertEqual(
                    fence, fixture.storage.read_mutation_fence(first_id)
                )
                blocked_adapter = _MutationAdapter(fixture)
                with self.assertRaises(ToolBrokerError) as blocked:
                    self._broker(
                        fixture, blocked_adapter, enabled=True
                    ).prepare(
                        self._request(
                            fixture,
                            "00000000-0000-4000-8000-000000004004",
                        )
                    )
                self.assertIs(
                    ToolFailureCode.REPLAY_FORBIDDEN, blocked.exception.code
                )
                self.assertEqual(0, blocked_adapter.call_count)

                evidence_values = {
                    "provider_id": "operator-provider",
                    "provider_key_id": "operator-key-1",
                    "nonce_sha256": "e" * 64,
                    "fence_id": fence.fence_id,
                    "fence_sha256": fence.fence_sha256,
                    "invocation_id": fence.invocation_id,
                    "original_outcome_sha256": fence.outcome_sha256,
                    "evidence_issued_at": PREPARED_AT,
                    "evidence_expires_at": "2026-08-14T00:10:00.000000Z",
                }
                evidence = MutationReconciliationEvidence(
                    **evidence_values,
                    evidence_id_sha256=(
                        compute_mutation_reconciliation_evidence_id_sha256(
                            **evidence_values
                        )
                    ),
                )
                AuthorityService(
                    fixture.storage,
                    clock=lambda: "2026-08-14T00:00:04.000000Z",
                    authority_provider=_ReconciliationProvider(evidence),
                ).reconcile_mutation_fence(b"reconcile")

                succeeding_adapter = _MutationAdapter(fixture)
                second = self._broker(
                    fixture, succeeding_adapter, enabled=True
                ).dispatch(
                    self._request(
                        fixture,
                        "00000000-0000-4000-8000-000000004005",
                    )
                )
                self.assertIs(
                    ToolInvocationState.SUCCEEDED, second.invocation.state
                )
                self.assertEqual(1, succeeding_adapter.call_count)
                self.assertIs(
                    ToolInvocationState.OUTCOME_UNKNOWN,
                    fixture.storage.read_tool_invocation(first_id).invocation.state,
                )
            finally:
                fixture.close()


if __name__ == "__main__":
    unittest.main()
