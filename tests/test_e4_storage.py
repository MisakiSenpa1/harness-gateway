from __future__ import annotations

import tempfile
import unittest
from contextlib import closing
import sqlite3
from pathlib import Path
from uuid import uuid4
from unittest.mock import patch

from harness_gateway.authority import (
    AuthorityService,
    OfflineTrustedAuthorityProvider,
)
from harness_gateway.core.contracts import (
    AuthorityResourceKind,
    GatewayLocalAuthorizationDecision,
    GatewayLocalAuthorizationFact,
    GatewayLocalOperationKind,
    MigrationError,
    ProjectAuthorityBinding,
    ProjectTaskCreateGrantEvidence,
    ProjectTaskCreateGrantRevocationEvidence,
    StorageError,
    TaskCapability,
    TaskCapabilityGrant,
    ToolAuthorizationPublicReason,
    compute_project_task_create_grant_evidence_id_sha256,
    compute_project_task_create_grant_revocation_evidence_id_sha256,
    ToolBrokerError,
    ToolFailureCode,
    operation_task_resource_sha256,
)
from harness_gateway.ingress.contracts import IngressIdentity
from harness_gateway.ingress.service import (
    GatewayProjectBinding,
    IngressPrincipalBindingHasher,
    IngressPrincipalBindingProvider,
)
from harness_gateway.storage import SQLiteStorage
from tests.test_tool_broker import OFFLINE_VERIFY_KEY, _issue_presentation


TASK_ID = "00000000-0000-4000-8000-000000000901"
ISSUED_AT = "2026-08-16T00:00:00.000000Z"
EXPIRES_AT = "2026-08-16T00:00:10.000000Z"


class _MutableClock:
    def __init__(self, value: str) -> None:
        self.value = value
        self.calls = 0

    def __call__(self) -> str:
        self.calls += 1
        return self.value


class _ProjectCreateProvider:
    def __init__(
        self,
        issue: ProjectTaskCreateGrantEvidence,
        revocation: ProjectTaskCreateGrantRevocationEvidence | None = None,
    ) -> None:
        self.issue = issue
        self.revocation = revocation

    def present(self, _presented_bytes: bytes) -> object:
        raise ValueError

    def present_project_task_create_grant(
        self, presented_bytes: bytes
    ) -> ProjectTaskCreateGrantEvidence:
        if presented_bytes != b"issue":
            raise ValueError
        return self.issue

    def present_project_task_create_grant_revocation(
        self, presented_bytes: bytes
    ) -> ProjectTaskCreateGrantRevocationEvidence:
        if presented_bytes != b"revoke" or self.revocation is None:
            raise ValueError
        return self.revocation


class E4StorageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        self.database = self.root / "harness.sqlite3"
        self.storage = SQLiteStorage(self.database)
        self.storage.initialize()
        self.storage._require_connection().execute(
            """
            INSERT INTO tasks (
                task_id, workspace_root, title, objective, parent_task_id,
                status, version, created_at, updated_at
            ) VALUES (?, ?, 'E4 local authority', 'high-water vertical', NULL,
                      'active', 3, ?, ?)
            """,
            (TASK_ID, str(self.workspace.resolve()), ISSUED_AT, ISSUED_AT),
        )
        self.storage._require_connection().commit()
        self.project = GatewayProjectBinding(
            project_id="project-a",
            workspace_root_id="root-a",
            workspace_root=str(self.workspace),
            execution_target_id="coding-tools-vps",
        )
        identity = IngressIdentity(
            issuer="https://issuer.example",
            audience="https://gateway.example/mcp",
            client_id="chatgpt-client",
            project_id="project-a",
            subject="subject-a",
        )
        hasher = IngressPrincipalBindingHasher(
            identity,
            active_key_id="ingress-key-1",
            keys={"ingress-key-1": b"i" * 32},
        )
        self.principal = IngressPrincipalBindingProvider(
            identity, self.project, hasher
        )
        self.clock = _MutableClock(ISSUED_AT)
        self.authority = AuthorityService(
            self.storage,
            clock=self.clock,
            authority_provider=OfflineTrustedAuthorityProvider(
                "offline-provider", {"offline-key-1": OFFLINE_VERIFY_KEY}
            ),
            project_id="project-a",
            principal_binding_resolver=self.principal.binding_for,
        )
        self.required = (
            TaskCapabilityGrant(
                TaskCapability.TASK_READ,
                AuthorityResourceKind.OPERATION_TASK,
                operation_task_resource_sha256(TASK_ID),
            ),
        )
        self.authority.apply_authority_change(
            _issue_presentation(
                self.principal.binding_for(TASK_ID),
                issued_at=ISSUED_AT,
                evidence_expires_at="2026-08-16T00:05:00.000000Z",
                grants=self.required,
            ),
            requested_lease_expires_at=EXPIRES_AT,
            actor="test-authority",
            trace_id="e4-local-authority",
        )

    def tearDown(self) -> None:
        self.storage.close()
        self.temporary.cleanup()

    def authorize(self, wrapper_name: str = "harness_task_get"):
        kind = (
            GatewayLocalOperationKind.TASK_GET
            if wrapper_name == "harness_task_get"
            else GatewayLocalOperationKind.EVENT_LIST
        )
        return self.storage.authorize_gateway_local_operation(
            operation_id=str(uuid4()),
            operation_kind=kind,
            wrapper_name=wrapper_name,
            request_sha256="a" * 64,
            operation_task_id=TASK_ID,
            expected_operation_task_version=3,
            required_grants=self.required,
            authorize=self.authority.build_gateway_local_authorization_fact,
        )

    def test_allow_persists_exact_fact_and_reopens(self) -> None:
        self.clock.value = "2026-08-16T00:00:01.000000Z"
        result = self.authorize()

        self.assertIsInstance(result, GatewayLocalAuthorizationFact)
        self.assertTrue(result.allowed)
        self.assertEqual(3, result.operation_task_version)
        row = self.storage._require_connection().execute(
            "SELECT operation_id, fact_sha256 FROM gateway_local_operation_authorizations"
        ).fetchone()
        self.assertEqual((result.operation_id, result.fact_sha256), tuple(row))
        self.storage.close()
        reopened = SQLiteStorage(self.database)
        reopened.initialize()
        self.assertEqual(
            ("2026-08-16T00:00:01.000000Z", 2),
            reopened.read_authority_time_high_water(),
        )
        reopened.close()

    def test_schema8_authority_time_predecessors_are_not_nullable(self) -> None:
        connection = self.storage._require_connection()
        for table in (
            "project_task_create_grants",
            "project_task_create_grant_revocations",
            "gateway_local_operation_authorizations",
            "gateway_local_write_denials",
            "gateway_local_write_receipts",
            "tool_mutation_reconciliations",
        ):
            columns = {
                row["name"]: row
                for row in connection.execute(f'PRAGMA table_info("{table}")')
            }
            self.assertEqual(
                1,
                columns["authority_time_high_water_before"]["notnull"],
                table,
            )

    def test_expiry_equality_and_clock_rollback_never_revive_read(self) -> None:
        self.clock.value = EXPIRES_AT
        expired = self.authorize()
        self.assertIsInstance(expired, GatewayLocalAuthorizationFact)
        self.assertFalse(expired.allowed)
        self.assertIs(
            ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
            expired.public_reason,
        )

        self.clock.value = "2026-08-16T00:00:09.000000Z"
        rollback = self.authorize("harness_event_list")
        self.assertIsInstance(rollback, GatewayLocalAuthorizationFact)
        self.assertFalse(rollback.allowed)
        self.assertEqual(EXPIRES_AT, rollback.authority_time.effective_authority_at)

        self.storage.close()
        reopened = SQLiteStorage(self.database)
        reopened.initialize()
        authority = AuthorityService(
            reopened,
            clock=self.clock,
            project_id="project-a",
            principal_binding_resolver=self.principal.binding_for,
        )
        after_restart = reopened.authorize_gateway_local_operation(
            operation_id=str(uuid4()),
            operation_kind=GatewayLocalOperationKind.TASK_GET,
            wrapper_name="harness_task_get",
            request_sha256="b" * 64,
            operation_task_id=TASK_ID,
            expected_operation_task_version=3,
            required_grants=self.required,
            authorize=authority.build_gateway_local_authorization_fact,
        )
        self.assertIsInstance(after_restart, GatewayLocalAuthorizationFact)
        self.assertFalse(after_restart.allowed)
        reopened.close()

    def test_fact_write_failure_returns_no_positive_result(self) -> None:
        connection = self.storage._require_connection()
        connection.execute(
            """
            CREATE TRIGGER e4_test_fail_local_fact
            BEFORE INSERT ON gateway_local_operation_authorizations
            BEGIN SELECT RAISE(ABORT, 'test failure'); END
            """
        )
        self.clock.value = "2026-08-16T00:00:01.000000Z"
        with self.assertRaises(StorageError):
            self.authorize()
        self.assertEqual(
            0,
            connection.execute(
                "SELECT count(*) FROM gateway_local_operation_authorizations"
            ).fetchone()[0],
        )
        self.assertEqual((ISSUED_AT, 1), self.storage.read_authority_time_high_water())

    def test_local_authorization_storage_is_hard_bounded(self) -> None:
        self.clock.value = "2026-08-16T00:00:01.000000Z"
        self.authorize()
        with patch(
            "harness_gateway.storage.sqlite.MAX_GATEWAY_LOCAL_AUTHORIZATIONS_PER_TASK",
            1,
        ):
            with self.assertRaises(ToolBrokerError) as caught:
                self.authorize("harness_event_list")
        self.assertIs(ToolFailureCode.QUOTA_EXCEEDED, caught.exception.code)
        self.assertEqual(
            1,
            self.storage._require_connection()
            .execute("SELECT count(*) FROM gateway_local_operation_authorizations")
            .fetchone()[0],
        )

    def test_reopen_rejects_local_authorization_digest_corruption(self) -> None:
        self.clock.value = "2026-08-16T00:00:01.000000Z"
        self.authorize()
        self.storage.close()
        with closing(sqlite3.connect(self.database)) as connection:
            trigger_sql = connection.execute(
                """
                SELECT sql FROM sqlite_schema
                WHERE type = 'trigger'
                  AND name = 'trg_gateway_local_operation_authorizations_no_update'
                """
            ).fetchone()[0]
            connection.execute(
                "DROP TRIGGER trg_gateway_local_operation_authorizations_no_update"
            )
            connection.execute(
                """
                UPDATE gateway_local_operation_authorizations
                SET required_grants_sha256 = ?
                """,
                ("f" * 64,),
            )
            connection.execute(trigger_sql)
            connection.commit()

        reopened = SQLiteStorage(self.database)
        with self.assertRaises(MigrationError):
            reopened.initialize()
        reopened.close()

    def test_reopen_rejects_unexpected_schema8_namespace_object(self) -> None:
        self.storage.close()
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute(
                "CREATE TABLE gateway_local_unexpected (value INTEGER)"
            )
            connection.commit()

        reopened = SQLiteStorage(self.database)
        with self.assertRaises(MigrationError):
            reopened.initialize()
        reopened.close()

    def test_project_create_grant_issue_revoke_and_reopen(self) -> None:
        binding = ProjectAuthorityBinding(
            project_id="project-a",
            stable_principal_binding_id="ingress-v1:project-principal",
            principal_binding_hmac_key_id="ingress-key-1",
            principal_binding_hmac_sha256="3" * 64,
            execution_target_id="coding-tools-vps",
            workspace_root_sha256=self.project.workspace_root_sha256,
        )
        issue_values = {
            "provider_id": "offline-provider",
            "provider_key_id": "offline-key-1",
            "binding": binding,
            "create_invocation_id": str(uuid4()),
            "create_request_sha256": "4" * 64,
            "grant_expires_at": "2026-08-16T00:05:00.000000Z",
            "evidence_issued_at": ISSUED_AT,
            "evidence_expires_at": "2026-08-16T00:04:00.000000Z",
            "nonce_sha256": "5" * 64,
        }
        evidence = ProjectTaskCreateGrantEvidence(
            **issue_values,
            evidence_id_sha256=(
                compute_project_task_create_grant_evidence_id_sha256(
                    **issue_values
                )
            ),
        )
        provider = _ProjectCreateProvider(evidence)
        self.clock.value = "2026-08-16T00:00:01.000000Z"
        service = AuthorityService(
            self.storage,
            clock=self.clock,
            authority_provider=provider,  # type: ignore[arg-type]
        )
        grant = service.issue_project_task_create_grant(b"issue")
        duplicate = service.issue_project_task_create_grant(b"issue")
        self.assertEqual(grant, duplicate)
        self.assertEqual(
            "2026-08-16T00:00:01.000000Z", grant.authority_time.effective_authority_at
        )

        revoke_values = {
            "provider_id": "offline-provider",
            "provider_key_id": "offline-key-1",
            "grant_id": grant.grant_id,
            "grant_sha256": grant.grant_sha256,
            "binding": grant.binding,
            "evidence_issued_at": ISSUED_AT,
            "evidence_expires_at": "2026-08-16T00:04:00.000000Z",
            "nonce_sha256": "6" * 64,
        }
        provider.revocation = ProjectTaskCreateGrantRevocationEvidence(
            **revoke_values,
            evidence_id_sha256=(
                compute_project_task_create_grant_revocation_evidence_id_sha256(
                    **revoke_values
                )
            ),
        )
        self.clock.value = "2026-08-16T00:00:02.000000Z"
        revocation = service.revoke_project_task_create_grant(b"revoke")
        self.assertEqual(grant.grant_id, revocation.grant_id)

        self.storage.close()
        reopened = SQLiteStorage(self.database)
        reopened.initialize()
        self.assertEqual(
            ("2026-08-16T00:00:02.000000Z", 3),
            reopened.read_authority_time_high_water(),
        )
        reopened.close()


if __name__ == "__main__":
    unittest.main()
