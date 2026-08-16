from __future__ import annotations

import json
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from harness_gateway.authority import AuthorityService, OfflineTrustedAuthorityProvider
from harness_gateway.core.contracts import (
    AuthorityBinding,
    AuthorityResourceKind,
    GatewayLocalAuthorizationFact,
    GatewayLocalWriteDenial,
    GatewayLocalWriteDenialReason,
    GatewayLocalWriteKind,
    GatewayLocalWriteReceipt,
    GatewayLocalWriteRequest,
    ProjectAuthorityBinding,
    ProjectTaskCreateGrant,
    ProjectTaskCreateGrantEvidence,
    ProjectTaskCreateGrantRevocationEvidence,
    TaskCapability,
    TaskCapabilityGrant,
    TaskStatus,
    ToolBrokerError,
    ToolFailureCode,
    compute_gateway_local_write_request_sha256,
    compute_project_task_create_grant_evidence_id_sha256,
    compute_project_task_create_grant_revocation_evidence_id_sha256,
    operation_task_resource_sha256,
    tool_argument_facts,
    workspace_root_resource_sha256,
)
from harness_gateway.storage import SQLiteStorage
from tests.test_tool_broker import OFFLINE_VERIFY_KEY, _issue_presentation


T0 = "2026-08-16T00:00:00.000000Z"
T1 = "2026-08-16T00:00:01.000000Z"
T2 = "2026-08-16T00:00:02.000000Z"
T3 = "2026-08-16T00:00:03.000000Z"


def _plus(value: str, seconds: int) -> str:
    parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    return (parsed + timedelta(seconds=seconds)).astimezone(timezone.utc).isoformat(
        timespec="microseconds"
    ).replace("+00:00", "Z")


def _argument_facts(value: dict[str, object]) -> tuple[str, int, int]:
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"))
    _, digest, byte_count, item_count = tool_argument_facts(canonical)
    return digest, byte_count, item_count


class _ProjectCreateProvider:
    def __init__(
        self,
        *,
        issue: ProjectTaskCreateGrantEvidence | None = None,
        revocation: ProjectTaskCreateGrantRevocationEvidence | None = None,
    ) -> None:
        self.issue = issue
        self.revocation = revocation

    def present(self, _presented_bytes: bytes) -> object:
        raise ValueError("task authority evidence is unavailable")

    def present_project_task_create_grant(
        self, presented_bytes: bytes
    ) -> ProjectTaskCreateGrantEvidence:
        if presented_bytes != b"issue" or self.issue is None:
            raise ValueError("unexpected create-grant evidence")
        return self.issue

    def present_project_task_create_grant_revocation(
        self, presented_bytes: bytes
    ) -> ProjectTaskCreateGrantRevocationEvidence:
        if presented_bytes != b"revoke" or self.revocation is None:
            raise ValueError("unexpected create-grant revocation evidence")
        return self.revocation


class E4LocalWriteTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        self.database = self.root / "harness.sqlite3"
        self.storage = SQLiteStorage(self.database)
        self.storage.initialize()
        self.project_binding = ProjectAuthorityBinding(
            project_id="project-a",
            stable_principal_binding_id="principal-a",
            principal_binding_hmac_key_id="ingress-key-1",
            principal_binding_hmac_sha256="a" * 64,
            execution_target_id="coding-tools-vps",
            workspace_root_sha256=workspace_root_resource_sha256(
                str(self.workspace.resolve())
            ),
        )

    def tearDown(self) -> None:
        self.storage.close()
        self.temporary.cleanup()

    def _create_request(
        self,
        invocation_id: str = "00000000-0000-4000-8000-000000001001",
        *,
        title: str = "Created task",
        objective: str = "Exercise durable local writes",
    ) -> GatewayLocalWriteRequest:
        digest, byte_count, item_count = _argument_facts(
            {"objective": objective, "title": title, "workspace_root_id": "root-a"}
        )
        values = {
            "local_write_invocation_id": invocation_id,
            "kind": GatewayLocalWriteKind.TASK_CREATE,
            "project_binding": self.project_binding,
            "task_binding": None,
            "arguments_sha256": digest,
            "arguments_byte_count": byte_count,
            "arguments_item_count": item_count,
            "expected_task_version": None,
            "target_status": None,
            "parent_task_id": None,
            "parent_expected_version": None,
        }
        request_sha256 = compute_gateway_local_write_request_sha256(**values)
        return GatewayLocalWriteRequest(**values, request_sha256=request_sha256)

    def _record_grant(
        self,
        request: GatewayLocalWriteRequest,
        *,
        issued_at: str = T0,
        lifetime_seconds: int = 600,
        nonce_sha256: str = "c" * 64,
    ) -> ProjectTaskCreateGrant:
        values = {
            "binding": self.project_binding,
            "create_invocation_id": request.local_write_invocation_id,
            "create_request_sha256": request.request_sha256,
            "provider_id": "operator-provider",
            "provider_key_id": "operator-key-1",
            "nonce_sha256": nonce_sha256,
            "grant_expires_at": _plus(issued_at, lifetime_seconds),
            "evidence_issued_at": issued_at,
            "evidence_expires_at": _plus(issued_at, 300),
        }
        evidence = ProjectTaskCreateGrantEvidence(
            **values,
            evidence_id_sha256=(
                compute_project_task_create_grant_evidence_id_sha256(
                    **values
                )
            ),
        )
        return AuthorityService(
            self.storage,
            clock=lambda: issued_at,
            authority_provider=_ProjectCreateProvider(issue=evidence),
        ).issue_project_task_create_grant(b"issue")

    def test_create_consumes_one_grant_atomically_and_recovers_receipt(self) -> None:
        request = self._create_request()
        self._record_grant(request)
        receipt = self.storage.create_task_with_gateway_receipt(
            request,
            workspace_root_id="root-a",
            workspace_root=str(self.workspace),
            title="Created task",
            objective="Exercise durable local writes",
            actor="ingress:principal-a",
            trace_id=request.local_write_invocation_id,
            trusted_clock=lambda: T1,
        )
        self.assertIsInstance(receipt, GatewayLocalWriteReceipt)
        self.assertIs(TaskStatus.CREATED, receipt.result.task_status)
        task_id = receipt.result.task_id
        self.assertEqual(0, self.storage.get_task(task_id).version)
        self.assertEqual(
            0,
            self.storage._require_connection()
            .execute(
                """
                SELECT count(*) FROM task_capability_lease_versions
                WHERE operation_task_id = ?
                """,
                (task_id,),
            )
            .fetchone()[0],
        )

        duplicate = self.storage.create_task_with_gateway_receipt(
            request,
            workspace_root_id="root-a",
            workspace_root=str(self.workspace),
            title="Created task",
            objective="Exercise durable local writes",
            actor="ingress:principal-a",
            trace_id=request.local_write_invocation_id,
            trusted_clock=lambda: T2,
        )
        self.assertEqual(receipt, duplicate)
        self.assertEqual(
            1,
            self.storage._require_connection()
            .execute("SELECT count(*) FROM gateway_local_write_receipts")
            .fetchone()[0],
        )

        self.storage.close()
        self.storage = SQLiteStorage(self.database)
        self.storage.initialize()
        recovered = self.storage.create_task_with_gateway_receipt(
            request,
            workspace_root_id="root-a",
            workspace_root=str(self.workspace),
            title="Created task",
            objective="Exercise durable local writes",
            actor="ingress:principal-a",
            trace_id=request.local_write_invocation_id,
            trusted_clock=lambda: T3,
        )
        self.assertEqual(receipt, recovered)

        mismatch = self._create_request(objective="Different bytes")
        with self.assertRaises(ToolBrokerError) as caught:
            self.storage.create_task_with_gateway_receipt(
                mismatch,
                workspace_root_id="root-a",
                workspace_root=str(self.workspace),
                title="Created task",
                objective="Different bytes",
                actor="ingress:principal-a",
                trace_id=mismatch.local_write_invocation_id,
                trusted_clock=lambda: T3,
            )
        self.assertIs(ToolFailureCode.IDEMPOTENCY_CONFLICT, caught.exception.code)

    def test_create_rejects_payload_that_differs_from_grant_bound_arguments(self) -> None:
        request = self._create_request(
            title="Authorized title", objective="Authorized objective"
        )
        self._record_grant(request)
        with self.assertRaises(ToolBrokerError) as caught:
            self.storage.create_task_with_gateway_receipt(
                request,
                workspace_root_id="root-a",
                workspace_root=str(self.workspace),
                title="Unauthorized title",
                objective="Unauthorized objective",
                actor="ingress:principal-a",
                trace_id=request.local_write_invocation_id,
                trusted_clock=lambda: T1,
            )
        self.assertIs(
            ToolFailureCode.IDEMPOTENCY_CONFLICT, caught.exception.code
        )
        connection = self.storage._require_connection()
        self.assertEqual(
            (0, 0),
            tuple(
                connection.execute(
                    """
                    SELECT
                      (SELECT count(*) FROM tasks),
                      (SELECT count(*) FROM gateway_local_write_receipts)
                    """
                ).fetchone()
            ),
        )

    def test_concurrent_create_duplicate_commits_one_task_event_and_receipt(self) -> None:
        request = self._create_request(
            "00000000-0000-4000-8000-000000001010"
        )
        self._record_grant(request)
        barrier = threading.Barrier(2)

        def create() -> GatewayLocalWriteReceipt | GatewayLocalWriteDenial:
            with SQLiteStorage(self.database) as storage:
                barrier.wait(timeout=5)
                return storage.create_task_with_gateway_receipt(
                    request,
                    workspace_root_id="root-a",
                    workspace_root=str(self.workspace),
                    title="Created task",
                    objective="Exercise durable local writes",
                    actor="ingress:principal-a",
                    trace_id=request.local_write_invocation_id,
                    trusted_clock=lambda: T1,
                )

        with ThreadPoolExecutor(max_workers=2) as executor:
            outcomes = tuple(executor.map(lambda _index: create(), range(2)))
        self.assertIsInstance(outcomes[0], GatewayLocalWriteReceipt)
        self.assertEqual(outcomes[0], outcomes[1])
        connection = self.storage._require_connection()
        self.assertEqual(
            (1, 1, 1),
            tuple(
                connection.execute(
                    """
                    SELECT
                      (SELECT count(*) FROM tasks),
                      (SELECT count(*) FROM harness_events),
                      (SELECT count(*) FROM gateway_local_write_receipts)
                    """
                ).fetchone()
            ),
        )

    def test_denial_quota_saturation_fails_closed_before_clock_rollback(self) -> None:
        expired_request = self._create_request(
            "00000000-0000-4000-8000-000000001011"
        )
        rollback_request = self._create_request(
            "00000000-0000-4000-8000-000000001012"
        )
        self._record_grant(
            expired_request,
            lifetime_seconds=1,
            nonce_sha256="1" * 64,
        )
        self._record_grant(
            rollback_request,
            nonce_sha256="2" * 64,
        )
        with patch(
            "harness_gateway.storage.sqlite.MAX_GATEWAY_LOCAL_WRITE_DENIALS_PER_PROJECT",
            1,
        ):
            denied = self.storage.create_task_with_gateway_receipt(
                expired_request,
                workspace_root_id="root-a",
                workspace_root=str(self.workspace),
                title="Created task",
                objective="Exercise durable local writes",
                actor="ingress:principal-a",
                trace_id=expired_request.local_write_invocation_id,
                trusted_clock=lambda: T1,
            )
            self.assertIsInstance(denied, GatewayLocalWriteDenial)
            self.assertIs(
                GatewayLocalWriteDenialReason.CREATE_GRANT_EXPIRED,
                denied.reason,
            )
            self.storage.close()
            self.storage = SQLiteStorage(self.database)
            self.storage.initialize()

            clock_calls = 0

            def rollback_clock() -> str:
                nonlocal clock_calls
                clock_calls += 1
                return T0

            with self.assertRaises(ToolBrokerError) as caught:
                self.storage.create_task_with_gateway_receipt(
                    rollback_request,
                    workspace_root_id="root-a",
                    workspace_root=str(self.workspace),
                    title="Created task",
                    objective="Exercise durable local writes",
                    actor="ingress:principal-a",
                    trace_id=rollback_request.local_write_invocation_id,
                    trusted_clock=rollback_clock,
                )
            self.assertIs(ToolFailureCode.QUOTA_EXCEEDED, caught.exception.code)
            self.assertEqual(0, clock_calls)

        connection = self.storage._require_connection()
        self.assertEqual(
            (0, 0, 1),
            tuple(
                connection.execute(
                    """
                    SELECT
                      (SELECT count(*) FROM tasks),
                      (SELECT count(*) FROM gateway_local_write_receipts),
                      (SELECT count(*) FROM gateway_local_write_denials)
                    """
                ).fetchone()
            ),
        )

    def test_revoked_grant_denies_without_partial_task_or_receipt(self) -> None:
        request = self._create_request()
        grant = self._record_grant(request)
        values = {
            "grant_id": grant.grant_id,
            "grant_sha256": grant.grant_sha256,
            "binding": grant.binding,
            "provider_id": "operator-provider",
            "provider_key_id": "operator-key-1",
            "nonce_sha256": "e" * 64,
            "evidence_issued_at": T0,
            "evidence_expires_at": _plus(T0, 300),
        }
        evidence = ProjectTaskCreateGrantRevocationEvidence(
            **values,
            evidence_id_sha256=(
                compute_project_task_create_grant_revocation_evidence_id_sha256(
                    **values
                )
            ),
        )
        AuthorityService(
            self.storage,
            clock=lambda: T1,
            authority_provider=_ProjectCreateProvider(revocation=evidence),
        ).revoke_project_task_create_grant(b"revoke")

        denied = self.storage.create_task_with_gateway_receipt(
            request,
            workspace_root_id="root-a",
            workspace_root=str(self.workspace),
            title="Created task",
            objective="Exercise durable local writes",
            actor="ingress:principal-a",
            trace_id=request.local_write_invocation_id,
            trusted_clock=lambda: T2,
        )
        self.assertIsInstance(denied, GatewayLocalWriteDenial)
        self.assertIs(GatewayLocalWriteDenialReason.CREATE_GRANT_REVOKED, denied.reason)
        self.assertEqual(
            0,
            self.storage._require_connection()
            .execute("SELECT count(*) FROM gateway_local_write_receipts")
            .fetchone()[0],
        )
        self.assertEqual(
            0,
            self.storage._require_connection()
            .execute("SELECT count(*) FROM tasks")
            .fetchone()[0],
        )

    def test_transition_authority_event_and_receipt_commit_together(self) -> None:
        create_request = self._create_request()
        self._record_grant(create_request)
        created = self.storage.create_task_with_gateway_receipt(
            create_request,
            workspace_root_id="root-a",
            workspace_root=str(self.workspace),
            title="Created task",
            objective="Exercise durable local writes",
            actor="ingress:principal-a",
            trace_id=create_request.local_write_invocation_id,
            trusted_clock=lambda: T1,
        )
        self.assertIsInstance(created, GatewayLocalWriteReceipt)
        task_id = created.result.task_id
        task_binding = AuthorityBinding(
            project_id=self.project_binding.project_id,
            operation_task_id=task_id,
            stable_principal_binding_id=(
                self.project_binding.stable_principal_binding_id
            ),
            principal_binding_hmac_key_id=(
                self.project_binding.principal_binding_hmac_key_id
            ),
            principal_binding_hmac_sha256=(
                self.project_binding.principal_binding_hmac_sha256
            ),
            execution_target_id=self.project_binding.execution_target_id,
            workspace_root_sha256=self.project_binding.workspace_root_sha256,
        )
        write_grant = TaskCapabilityGrant(
            TaskCapability.TASK_WRITE,
            AuthorityResourceKind.OPERATION_TASK,
            operation_task_resource_sha256(task_id),
        )
        clock = lambda: T2
        authority = AuthorityService(
            self.storage,
            clock=clock,
            authority_provider=OfflineTrustedAuthorityProvider(
                "offline-provider", {"offline-key-1": OFFLINE_VERIFY_KEY}
            ),
            project_id="project-a",
            principal_binding_resolver=lambda _task_id: task_binding,
        )
        authority.apply_authority_change(
            _issue_presentation(
                task_binding,
                issued_at=T2,
                evidence_expires_at=_plus(T2, 300),
                grants=(write_grant,),
            ),
            requested_lease_expires_at=_plus(T2, 120),
            actor="test-authority",
            trace_id="e4-task-write",
        )
        digest, byte_count, item_count = _argument_facts(
            {
                "expected_operation_task_version": 0,
                "operation_task_id": task_id,
                "target_status": "active",
            }
        )
        values = {
            "local_write_invocation_id": "00000000-0000-4000-8000-000000001004",
            "kind": GatewayLocalWriteKind.TASK_TRANSITION,
            "project_binding": None,
            "task_binding": task_binding,
            "arguments_sha256": digest,
            "arguments_byte_count": byte_count,
            "arguments_item_count": item_count,
            "expected_task_version": 0,
            "target_status": TaskStatus.ACTIVE,
            "parent_task_id": None,
            "parent_expected_version": None,
        }
        request_sha256 = compute_gateway_local_write_request_sha256(**values)
        request = GatewayLocalWriteRequest(**values, request_sha256=request_sha256)
        transitioned = self.storage.transition_task_with_gateway_receipt(
            request,
            actor="ingress:principal-a",
            trace_id=request.local_write_invocation_id,
            authorize=authority.build_gateway_local_authorization_fact,
        )
        self.assertIsInstance(transitioned, GatewayLocalWriteReceipt)
        self.assertIs(TaskStatus.ACTIVE, transitioned.result.task_status)
        self.assertEqual(1, transitioned.result.task_version)
        self.assertTrue(transitioned.authorization_fact.allowed)
        self.storage.close()
        self.storage = SQLiteStorage(self.database)
        self.storage.initialize()
        duplicate = self.storage.transition_task_with_gateway_receipt(
            request,
            actor="ingress:principal-a",
            trace_id=request.local_write_invocation_id,
            authorize=authority.build_gateway_local_authorization_fact,
        )
        self.assertEqual(transitioned, duplicate)

    def test_transition_denial_is_read_first_idempotent(self) -> None:
        create_request = self._create_request(
            "00000000-0000-4000-8000-000000001021"
        )
        self._record_grant(create_request, nonce_sha256="3" * 64)
        created = self.storage.create_task_with_gateway_receipt(
            create_request,
            workspace_root_id="root-a",
            workspace_root=str(self.workspace),
            title="Created task",
            objective="Exercise durable local writes",
            actor="ingress:principal-a",
            trace_id=create_request.local_write_invocation_id,
            trusted_clock=lambda: T1,
        )
        self.assertIsInstance(created, GatewayLocalWriteReceipt)
        task_id = created.result.task_id
        task_binding = AuthorityBinding(
            project_id=self.project_binding.project_id,
            operation_task_id=task_id,
            stable_principal_binding_id=(
                self.project_binding.stable_principal_binding_id
            ),
            principal_binding_hmac_key_id=(
                self.project_binding.principal_binding_hmac_key_id
            ),
            principal_binding_hmac_sha256=(
                self.project_binding.principal_binding_hmac_sha256
            ),
            execution_target_id=self.project_binding.execution_target_id,
            workspace_root_sha256=self.project_binding.workspace_root_sha256,
        )
        digest, byte_count, item_count = _argument_facts(
            {
                "expected_operation_task_version": 0,
                "operation_task_id": task_id,
                "target_status": "active",
            }
        )
        values = {
            "local_write_invocation_id": (
                "00000000-0000-4000-8000-000000001022"
            ),
            "kind": GatewayLocalWriteKind.TASK_TRANSITION,
            "project_binding": None,
            "task_binding": task_binding,
            "arguments_sha256": digest,
            "arguments_byte_count": byte_count,
            "arguments_item_count": item_count,
            "expected_task_version": 0,
            "target_status": TaskStatus.ACTIVE,
            "parent_task_id": None,
            "parent_expected_version": None,
        }
        request = GatewayLocalWriteRequest(
            **values,
            request_sha256=compute_gateway_local_write_request_sha256(**values),
        )
        authority = AuthorityService(
            self.storage,
            clock=lambda: T2,
            project_id="project-a",
            principal_binding_resolver=lambda _task_id: task_binding,
        )
        first = self.storage.transition_task_with_gateway_receipt(
            request,
            actor="ingress:principal-a",
            trace_id=request.local_write_invocation_id,
            authorize=authority.build_gateway_local_authorization_fact,
        )
        self.assertIsInstance(first, GatewayLocalAuthorizationFact)
        self.assertFalse(first.allowed)

        def must_not_reauthorize(**_kwargs: object) -> object:
            raise AssertionError("duplicate denial re-entered authority")

        duplicate = self.storage.transition_task_with_gateway_receipt(
            request,
            actor="ingress:principal-a",
            trace_id=request.local_write_invocation_id,
            authorize=must_not_reauthorize,
        )
        self.assertEqual(first, duplicate)

    def test_transition_rejects_unreachable_status_as_invalid_arguments(self) -> None:
        create_request = self._create_request(
            "00000000-0000-4000-8000-000000001031"
        )
        self._record_grant(create_request, nonce_sha256="4" * 64)
        created = self.storage.create_task_with_gateway_receipt(
            create_request,
            workspace_root_id="root-a",
            workspace_root=str(self.workspace),
            title="Created task",
            objective="Exercise durable local writes",
            actor="ingress:principal-a",
            trace_id=create_request.local_write_invocation_id,
            trusted_clock=lambda: T1,
        )
        self.assertIsInstance(created, GatewayLocalWriteReceipt)
        task_id = created.result.task_id
        task_binding = AuthorityBinding(
            project_id=self.project_binding.project_id,
            operation_task_id=task_id,
            stable_principal_binding_id=(
                self.project_binding.stable_principal_binding_id
            ),
            principal_binding_hmac_key_id=(
                self.project_binding.principal_binding_hmac_key_id
            ),
            principal_binding_hmac_sha256=(
                self.project_binding.principal_binding_hmac_sha256
            ),
            execution_target_id=self.project_binding.execution_target_id,
            workspace_root_sha256=self.project_binding.workspace_root_sha256,
        )
        digest, byte_count, item_count = _argument_facts(
            {
                "expected_operation_task_version": 0,
                "operation_task_id": task_id,
                "target_status": "completed",
            }
        )
        values = {
            "local_write_invocation_id": (
                "00000000-0000-4000-8000-000000001032"
            ),
            "kind": GatewayLocalWriteKind.TASK_TRANSITION,
            "project_binding": None,
            "task_binding": task_binding,
            "arguments_sha256": digest,
            "arguments_byte_count": byte_count,
            "arguments_item_count": item_count,
            "expected_task_version": 0,
            "target_status": TaskStatus.COMPLETED,
            "parent_task_id": None,
            "parent_expected_version": None,
        }
        request = GatewayLocalWriteRequest(
            **values,
            request_sha256=compute_gateway_local_write_request_sha256(**values),
        )
        with self.assertRaises(ToolBrokerError) as caught:
            self.storage.transition_task_with_gateway_receipt(
                request,
                actor="ingress:principal-a",
                trace_id=request.local_write_invocation_id,
                authorize=lambda **_kwargs: (_ for _ in ()).throw(
                    AssertionError("unreachable transition entered authority")
                ),
            )
        self.assertIs(ToolFailureCode.INVALID_ARGUMENTS, caught.exception.code)
        connection = self.storage._require_connection()
        self.assertEqual(
            (0, 1),
            tuple(
                connection.execute(
                    """
                    SELECT
                      (SELECT count(*) FROM gateway_local_operation_authorizations),
                      (SELECT count(*) FROM gateway_local_write_receipts)
                    """
                ).fetchone()
            ),
        )


if __name__ == "__main__":
    unittest.main()
